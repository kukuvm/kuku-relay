#![forbid(unsafe_code)]
//! Zero-server-trust dual-signature auto-updater for Community Contributed Mode (`kuku-relay`).
//!
//! Security & sovereignty invariants:
//! - `#![forbid(unsafe_code)]` and ZERO subprocess / shell execution.
//! - Private Self-Hosted Mode (`contributed == None`) NEVER invokes any function in this module
//!   and performs zero outbound network requests.
//! - Community Contributed Mode (`contributed == Some`) requires BOTH Cloud Authority Ed25519
//!   signature (+ valid TTL `[issued_at_ms, expires_at_ms)`) AND Air-Gapped Offline Cold Release
//!   Ed25519 signature (`OFFICIAL_OFFLINE_RELEASE_PUBKEY_HEX`) before a single byte is fetched.
//! - Enforces HTTPS public release origin allowlist, manual redirect validation (`<= 4` hops),
//!   per-hop DNS resolution + private/CGNAT/loopback IP rejection + `resolve_to_addrs` pinning,
//!   native binary magic validation, constant-time SHA-256 verification, `.prev` atomic backup,
//!   session-aware graceful drain, and 2-strike startup crash-rollback.

use std::ffi::OsString;
use std::fmt;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use ed25519_dalek::{Signature, VerifyingKey};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Hardcoded air-gapped offline release Ed25519 public key (32 bytes / 64 hex chars).
/// Even if `kuku-cloud` were completely compromised, an update manifest without a valid
/// cold-key signature under this public key is rejected before any network I/O.
pub const OFFICIAL_OFFLINE_RELEASE_PUBKEY_HEX: &str =
    "3560eafd1fe5ec6ae60d4a55062cad37da7a46d1b6b16f9f20e5270c939a022a";

pub const EXPECTED_UPDATE_TRACK: &str = "community_contributed";
pub const MAX_UPDATE_BINARY_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_REDIRECT_HOPS: usize = 4;
pub const MAX_BOOT_ATTEMPTS: u32 = 2;
pub const URGENT_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);
pub const STANDARD_DRAIN_TIMEOUT: Duration = Duration::from_secs(600);
pub const READ_ONLY_BIN_DIR_STATUS: &str = "read_only_bin_dir_run_upgrade_sh";

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedRelayUpdateManifest {
    #[serde(default)]
    pub track: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub arch: String,
    #[serde(default)]
    pub download_url: String,
    #[serde(default, alias = "sha256")]
    pub sha256_hex: String,
    #[serde(default, alias = "size_bytes", alias = "file_size")]
    pub file_size_bytes: u64,
    #[serde(default)]
    pub issued_at_ms: u64,
    #[serde(default)]
    pub expires_at_ms: u64,
    #[serde(default, alias = "urgent")]
    pub urgent_security: bool,
    #[serde(default)]
    pub signature_hex: String,
    #[serde(default)]
    pub release_signature_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingRelayUpdate {
    pub version: String,
    pub sha256_hex: String,
    #[serde(default)]
    pub boot_attempts: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateRejectReason {
    InvalidTrack,
    InvalidFileSize,
    InvalidSha256Format,
    ExpiredOrNotYetValid,
    InvalidAuthoritySignature,
    MissingOfflineReleaseSignature,
    InvalidOfflineReleaseSignature,
    ArchMismatch,
    NotNewerVersion,
    BlacklistedSha256,
    UntrustedDownloadOrigin(&'static str),
    ReadOnlyBinDir,
}

impl UpdateRejectReason {
    pub fn status_code_str(&self) -> &'static str {
        match self {
            Self::InvalidTrack => "rejected_invalid_track",
            Self::InvalidFileSize => "rejected_invalid_file_size",
            Self::InvalidSha256Format => "rejected_invalid_sha256",
            Self::ExpiredOrNotYetValid => "rejected_manifest_ttl",
            Self::InvalidAuthoritySignature => "rejected_authority_signature",
            Self::MissingOfflineReleaseSignature => "rejected_missing_release_signature",
            Self::InvalidOfflineReleaseSignature => "rejected_offline_release_signature",
            Self::ArchMismatch => "rejected_arch_mismatch",
            Self::NotNewerVersion => "idle_up_to_date",
            Self::BlacklistedSha256 => "rejected_blacklisted_sha256",
            Self::UntrustedDownloadOrigin(_) => "rejected_untrusted_origin",
            Self::ReadOnlyBinDir => READ_ONLY_BIN_DIR_STATUS,
        }
    }
}

impl fmt::Display for UpdateRejectReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTrack => write!(f, "update track must be '{EXPECTED_UPDATE_TRACK}'"),
            Self::InvalidFileSize => write!(f, "update file_size_bytes out of 1..=64MiB bounds"),
            Self::InvalidSha256Format => write!(f, "update sha256_hex must be 64 hex chars"),
            Self::ExpiredOrNotYetValid => write!(f, "update manifest outside [issued_at_ms, expires_at_ms)"),
            Self::InvalidAuthoritySignature => write!(f, "cloud authority Ed25519 signature invalid"),
            Self::MissingOfflineReleaseSignature => {
                write!(f, "offline cold-key release_signature_hex is missing")
            }
            Self::InvalidOfflineReleaseSignature => {
                write!(f, "offline cold-key Ed25519 release signature invalid")
            }
            Self::ArchMismatch => write!(f, "update manifest architecture does not match host"),
            Self::NotNewerVersion => write!(f, "update manifest version is not newer than current build"),
            Self::BlacklistedSha256 => write!(f, "update sha256_hex is blacklisted due to prior crash rollback"),
            Self::UntrustedDownloadOrigin(msg) => write!(f, "untrusted download URL: {msg}"),
            Self::ReadOnlyBinDir => write!(f, "{READ_ONLY_BIN_DIR_STATUS}"),
        }
    }
}

#[inline]
pub fn normalize_version_str(raw: &str) -> &str {
    let trimmed = raw.trim();
    trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .filter(|rest| rest.as_bytes().first().is_some_and(|b| b.is_ascii_digit()))
        .unwrap_or(trimmed)
}

/// Parses a 3-segment (`X.Y.Z` -> `[X, Y, Z, 0]`) or 4-segment (`X.Y.Z.BBBB` -> `[X, Y, Z, BBBB]`)
/// numeric version string into a comparable 4-tuple.
pub fn parse_semver_4(raw: &str) -> Option<[u64; 4]> {
    let clean = normalize_version_str(raw);
    if clean.is_empty() {
        return None;
    }
    let mut out = [0u64; 4];
    let mut count = 0usize;
    for seg in clean.split('.') {
        if count >= 4 || seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        out[count] = seg.parse::<u64>().ok()?;
        count += 1;
    }
    if !(3..=4).contains(&count) {
        return None;
    }
    Some(out)
}

/// Strictly compares 4-segment `X.Y.Z.BBBB` (or 3-segment `X.Y.Z`) versions, returning `true`
/// if and only if `candidate` is strictly greater than `current`.
pub fn is_newer_semver(candidate: &str, current: &str) -> bool {
    let (Some(cand), Some(curr)) = (parse_semver_4(candidate), parse_semver_4(current)) else {
        return false;
    };
    cand > curr
}

pub fn versions_equal(a: &str, b: &str) -> bool {
    match (parse_semver_4(a), parse_semver_4(b)) {
        (Some(va), Some(vb)) => va == vb,
        _ => {
            let ca = normalize_version_str(a);
            let cb = normalize_version_str(b);
            !ca.is_empty() && ca == cb
        }
    }
}

pub fn canonical_arch_for(os: &str, arch: &str) -> Option<&'static str> {
    match (os, arch) {
        ("linux", "x86_64") => Some("linux-x86_64"),
        ("linux", "aarch64") => Some("linux-aarch64"),
        ("macos", "aarch64") => Some("darwin-arm64"),
        ("macos", "x86_64") => Some("darwin-x86_64"),
        ("windows", "x86_64") => Some("windows-x86_64"),
        _ => None,
    }
}

pub fn current_relay_arch() -> Option<&'static str> {
    canonical_arch_for(std::env::consts::OS, std::env::consts::ARCH)
}

pub fn hex_decode_exact<const N: usize>(raw: &str) -> Option<[u8; N]> {
    fn nibble(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }
    let clean = raw.trim().as_bytes();
    if clean.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    for (i, pair) in clean.chunks_exact(2).enumerate() {
        let hi = nibble(pair[0])?;
        let lo = nibble(pair[1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

pub fn verify_ed25519_signature_hex(
    pubkey_hex: &str,
    message: &[u8],
    sig_hex: &str,
) -> Result<(), &'static str> {
    let pk_bytes = hex_decode_exact::<32>(pubkey_hex).ok_or("invalid Ed25519 public key hex")?;
    let sig_bytes = hex_decode_exact::<64>(sig_hex).ok_or("invalid Ed25519 signature hex")?;
    let vk = VerifyingKey::from_bytes(&pk_bytes).map_err(|_| "malformed Ed25519 verifying key")?;
    let sig = Signature::from_bytes(&sig_bytes);
    vk.verify_strict(message, &sig)
        .map_err(|_| "Ed25519 signature verification failed")
}

pub fn build_authority_update_message(manifest: &SignedRelayUpdateManifest) -> String {
    let ver = manifest.version.trim();
    let arch = manifest.arch.trim();
    let url = manifest.download_url.trim();
    let sha_lower = manifest.sha256_hex.trim().to_ascii_lowercase();
    let urgent = u8::from(manifest.urgent_security);
    format!(
        "kuku-relay-update-v2:community_contributed:{ver}:{arch}:{url}:{sha_lower}:{}:{}:{}:{urgent}",
        manifest.file_size_bytes, manifest.issued_at_ms, manifest.expires_at_ms
    )
}

pub fn build_offline_release_message(manifest: &SignedRelayUpdateManifest) -> String {
    let clean_ver = normalize_version_str(&manifest.version);
    let arch_lower = manifest.arch.trim().to_ascii_lowercase();
    let sha_lower = manifest.sha256_hex.trim().to_ascii_lowercase();
    format!(
        "kuku-relay-release-v2:community_contributed:{clean_ver}:{arch_lower}:{sha_lower}:{}",
        manifest.file_size_bytes
    )
}

pub fn is_allowed_public_release_host(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() || h.starts_with('[') || h.parse::<IpAddr>().is_ok() {
        return false;
    }
    if matches!(
        h.as_str(),
        "downloads.kukuvm.com"
            | "github.com"
            | "objects.githubusercontent.com"
            | "release-assets.githubusercontent.com"
    ) {
        return true;
    }
    h.strip_suffix(".githubusercontent.com")
        .is_some_and(|sub| {
            !sub.is_empty()
                && !sub.starts_with('.')
                && !sub.ends_with('.')
                && sub
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        })
}

/// Returns `true` iff `ip` is a globally routable public unicast IP (rejecting loopback, RFC1918,
/// link-local/IMDS, CGNAT `100.64.0.0/10`, ULA `fc00::/7`, multicast, broadcast, and unspecified).
pub fn is_public_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            if v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || oct[0] == 0
                || oct[0] >= 240
                || (oct[0] == 100 && (oct[1] & 0xC0) == 64)
            {
                return false;
            }
            true
        }
        IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return is_public_routable_ip(IpAddr::V4(mapped_v4));
            }
            let seg = v6.segments();
            if v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || (seg[0] & 0xffc0) == 0xfec0
                || (seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0)
            {
                return false;
            }
            true
        }
    }
}

pub fn validate_release_download_url(
    raw_url: &str,
    allow_test_loopback: bool,
) -> Result<reqwest::Url, UpdateRejectReason> {
    let clean = raw_url.trim();
    if clean.is_empty() {
        return Err(UpdateRejectReason::UntrustedDownloadOrigin(
            "download_url is empty",
        ));
    }
    let parsed = reqwest::Url::parse(clean)
        .map_err(|_| UpdateRejectReason::UntrustedDownloadOrigin("malformed URL"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(UpdateRejectReason::UntrustedDownloadOrigin(
            "userinfo credentials forbidden",
        ));
    }
    if parsed.fragment().is_some() {
        return Err(UpdateRejectReason::UntrustedDownloadOrigin(
            "URL fragments forbidden",
        ));
    }
    let Some(host) = parsed.host_str() else {
        return Err(UpdateRejectReason::UntrustedDownloadOrigin("missing host"));
    };

    #[cfg(test)]
    if allow_test_loopback
        && parsed.scheme() == "http"
        && matches!(host, "127.0.0.1" | "localhost")
    {
        return Ok(parsed);
    }
    #[cfg(not(test))]
    let _ = allow_test_loopback;

    if parsed.scheme() != "https" {
        return Err(UpdateRejectReason::UntrustedDownloadOrigin(
            "https:// scheme is required",
        ));
    }
    if !is_allowed_public_release_host(host) {
        return Err(UpdateRejectReason::UntrustedDownloadOrigin(
            "hostname is not in the public release origin allowlist",
        ));
    }
    Ok(parsed)
}

pub fn probe_dir_writable(dir: &Path) -> bool {
    let mut rnd = [0u8; 8];
    rand::rng().fill_bytes(&mut rnd);
    let probe_path = dir.join(format!(
        ".kuku-relay-write-probe.{}.{}",
        std::process::id(),
        crate::hex_encode(&rnd)
    ));
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe_path)
    {
        Ok(f) => {
            drop(f);
            let _ = std::fs::remove_file(&probe_path);
            true
        }
        Err(_) => false,
    }
}

pub(crate) struct ManifestVerifyContext<'a> {
    pub authority_pubkey_hex: &'a str,
    pub offline_release_pubkey_hex: &'a str,
    pub current_version: &'a str,
    pub expected_arch: &'a str,
    pub blacklisted_sha256: &'a [String],
    pub now_ms: u64,
    pub allow_test_loopback: bool,
}

/// Executes Gates 1..=5 of pre-download manifest verification using the hardcoded
/// `OFFICIAL_OFFLINE_RELEASE_PUBKEY_HEX` air-gapped cold release key.
pub fn verify_signed_update_manifest(
    manifest: &SignedRelayUpdateManifest,
    authority_pubkey_hex: &str,
    current_version: &str,
    expected_arch: &str,
    blacklisted_sha256: &[String],
    now_ms: u64,
) -> Result<reqwest::Url, UpdateRejectReason> {
    verify_signed_update_manifest_with_ctx(
        manifest,
        &ManifestVerifyContext {
            authority_pubkey_hex,
            offline_release_pubkey_hex: OFFICIAL_OFFLINE_RELEASE_PUBKEY_HEX,
            current_version,
            expected_arch,
            blacklisted_sha256,
            now_ms,
            allow_test_loopback: false,
        },
    )
}

pub(crate) fn verify_signed_update_manifest_with_ctx(
    manifest: &SignedRelayUpdateManifest,
    ctx: &ManifestVerifyContext<'_>,
) -> Result<reqwest::Url, UpdateRejectReason> {
    // Gate 1: Track must strictly equal `"community_contributed"`.
    if manifest.track.trim() != EXPECTED_UPDATE_TRACK {
        return Err(UpdateRejectReason::InvalidTrack);
    }
    if manifest.file_size_bytes == 0 || manifest.file_size_bytes > MAX_UPDATE_BINARY_BYTES {
        return Err(UpdateRejectReason::InvalidFileSize);
    }
    let sha_lower = manifest.sha256_hex.trim().to_ascii_lowercase();
    if sha_lower.len() != 64 || !sha_lower.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(UpdateRejectReason::InvalidSha256Format);
    }

    // Gate 2: Cloud Authority Ed25519 signature & TTL (`now_ms in [issued_at_ms, expires_at_ms)`).
    if manifest.expires_at_ms <= manifest.issued_at_ms
        || ctx.now_ms < manifest.issued_at_ms
        || ctx.now_ms >= manifest.expires_at_ms
    {
        return Err(UpdateRejectReason::ExpiredOrNotYetValid);
    }
    let auth_msg = build_authority_update_message(manifest);
    if verify_ed25519_signature_hex(
        ctx.authority_pubkey_hex,
        auth_msg.as_bytes(),
        &manifest.signature_hex,
    )
    .is_err()
    {
        return Err(UpdateRejectReason::InvalidAuthoritySignature);
    }

    // Gate 3: Mandatory Air-Gapped Offline Cold Release Ed25519 signature.
    if manifest.release_signature_hex.trim().is_empty() {
        return Err(UpdateRejectReason::MissingOfflineReleaseSignature);
    }
    let rel_msg = build_offline_release_message(manifest);
    if verify_ed25519_signature_hex(
        ctx.offline_release_pubkey_hex,
        rel_msg.as_bytes(),
        &manifest.release_signature_hex,
    )
    .is_err()
    {
        return Err(UpdateRejectReason::InvalidOfflineReleaseSignature);
    }

    // Gate 4: Host architecture match, strict 4-segment semver upgrade, and rollback blacklist.
    let arch_lower = manifest.arch.trim().to_ascii_lowercase();
    if ctx.expected_arch.is_empty() || arch_lower != ctx.expected_arch.to_ascii_lowercase() {
        return Err(UpdateRejectReason::ArchMismatch);
    }
    if !is_newer_semver(&manifest.version, ctx.current_version) {
        return Err(UpdateRejectReason::NotNewerVersion);
    }
    if ctx
        .blacklisted_sha256
        .iter()
        .any(|b| b.trim().eq_ignore_ascii_case(&sha_lower))
    {
        return Err(UpdateRejectReason::BlacklistedSha256);
    }

    // Gate 5: Transparent Public Origin Allowlist.
    validate_release_download_url(&manifest.download_url, ctx.allow_test_loopback)
}

/// Validates that the first 4 bytes of a downloaded binary match the native executable header
/// for `arch_lower` (ELF `\x7FELF`, Mach-O, or PE `MZ` — never `#!` scripts or `<` HTML).
pub fn is_valid_native_binary_magic(first4: &[u8], arch_lower: &str) -> bool {
    if first4.len() < 4 || first4.starts_with(b"#!") || first4[0] == b'<' {
        return false;
    }
    if arch_lower.starts_with("linux-") {
        first4[..4] == *b"\x7FELF"
    } else if arch_lower.starts_with("darwin-") {
        matches!(
            &first4[..4],
            [0xFE, 0xED, 0xFA, 0xCF]
                | [0xCF, 0xFA, 0xED, 0xFE]
                | [0xFE, 0xED, 0xFA, 0xCE]
                | [0xCE, 0xFA, 0xED, 0xFE]
                | [0xCA, 0xFE, 0xBA, 0xBE]
                | [0xBE, 0xBA, 0xFE, 0xCA]
        )
    } else if arch_lower.starts_with("windows-") {
        first4[0] == b'M' && first4[1] == b'Z'
    } else {
        false
    }
}

pub fn prev_binary_path(exe_path: &Path) -> PathBuf {
    let mut os: OsString = exe_path.as_os_str().to_owned();
    os.push(".prev");
    PathBuf::from(os)
}

async fn open_dns_pinned_release_response(
    initial_url: reqwest::Url,
    allow_test_loopback: bool,
) -> Result<reqwest::Response, String> {
    let mut current_url = initial_url;
    for hop in 0..=MAX_REDIRECT_HOPS {
        let checked_url = validate_release_download_url(current_url.as_str(), allow_test_loopback)
            .map_err(|e| e.to_string())?;
        let host = checked_url
            .host_str()
            .ok_or_else(|| "download URL missing host".to_owned())?
            .to_owned();
        let port = checked_url
            .port_or_known_default()
            .ok_or_else(|| "download URL missing port".to_owned())?;

        let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(|e| format!("DNS resolution failed for '{host}': {e}"))?
            .collect();
        if resolved.is_empty() {
            return Err(format!("DNS resolution returned 0 addresses for '{host}'"));
        }

        #[cfg(test)]
        let skip_public_ip_gate = allow_test_loopback && matches!(host.as_str(), "127.0.0.1" | "localhost");
        #[cfg(not(test))]
        let skip_public_ip_gate = false;

        if !skip_public_ip_gate && resolved.iter().any(|sa| !is_public_routable_ip(sa.ip())) {
            return Err(format!(
                "anti-SSRF blocked non-public resolved IP for '{host}'"
            ));
        }

        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(180));
        if host.parse::<IpAddr>().is_err() {
            builder = builder.resolve_to_addrs(&host, &resolved);
        }
        let client = builder
            .build()
            .map_err(|e| format!("failed to build DNS-pinned HTTP client: {e}"))?;

        let resp = client
            .get(checked_url.clone())
            .send()
            .await
            .map_err(|e| format!("download request failed at hop {hop}: {e}"))?;

        if resp.status().is_redirection() {
            if hop >= MAX_REDIRECT_HOPS {
                return Err(format!("download exceeded max redirect hops ({MAX_REDIRECT_HOPS})"));
            }
            let loc = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| "redirect response missing Location header".to_owned())?;
            current_url = checked_url
                .join(loc)
                .map_err(|e| format!("invalid redirect Location URL: {e}"))?;
            continue;
        }

        if !resp.status().is_success() {
            return Err(format!("download returned HTTP {}", resp.status()));
        }
        return Ok(resp);
    }
    Err("redirect loop exhausted".into())
}

/// Downloads, magic-checks, SHA-256-verifies, backs up `<target_exe>.prev`, persists `pending_update`,
/// and atomically swaps `target_exe` on the same filesystem.
pub(crate) async fn download_and_stage_atomic_swap<F>(
    validated_url: reqwest::Url,
    manifest: &SignedRelayUpdateManifest,
    target_exe: &Path,
    allow_test_loopback: bool,
    persist_pending_fn: F,
) -> Result<(), String>
where
    F: FnOnce(PendingRelayUpdate) -> Result<(), String>,
{
    let bin_dir = target_exe
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| "target executable has no parent directory".to_owned())?;

    let mut resp = open_dns_pinned_release_response(validated_url, allow_test_loopback).await?;
    if let Some(cl) = resp.content_length()
        && (cl != manifest.file_size_bytes || cl > MAX_UPDATE_BINARY_BYTES)
    {
        return Err(format!(
            "Content-Length ({cl}) mismatches signed file_size_bytes ({})",
            manifest.file_size_bytes
        ));
    }

    let mut rnd = [0u8; 8];
    rand::rng().fill_bytes(&mut rnd);
    let tmp_path = bin_dir.join(format!(
        ".kuku-relay.update.{}.{}.tmp",
        std::process::id(),
        crate::hex_encode(&rnd)
    ));

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o700);
    }
    let mut tmp_file = opts
        .open(&tmp_path)
        .map_err(|e| format!("failed to open temp binary '{}': {e}", tmp_path.display()))?;

    let arch_lower = manifest.arch.trim().to_ascii_lowercase();
    let expected_sha_lower = manifest.sha256_hex.trim().to_ascii_lowercase();

    let stream_res = async {
        let mut hasher = Sha256::new();
        let mut total_written = 0u64;
        let mut magic_buf = Vec::with_capacity(4);
        let mut magic_checked = false;

        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| format!("download stream read error: {e}"))?
        {
            if chunk.is_empty() {
                continue;
            }
            total_written = total_written.saturating_add(chunk.len() as u64);
            if total_written > manifest.file_size_bytes || total_written > MAX_UPDATE_BINARY_BYTES {
                return Err("downloaded payload exceeded signed file_size_bytes".to_owned());
            }
            if !magic_checked {
                let need = 4usize.saturating_sub(magic_buf.len());
                let take = need.min(chunk.len());
                magic_buf.extend_from_slice(&chunk[..take]);
                if magic_buf.len() == 4 {
                    if !is_valid_native_binary_magic(&magic_buf, &arch_lower) {
                        return Err(
                            "downloaded payload failed native binary magic check".to_owned()
                        );
                    }
                    magic_checked = true;
                }
            }
            hasher.update(&chunk);
            tmp_file
                .write_all(&chunk)
                .map_err(|e| format!("write temp binary failed: {e}"))?;
        }

        if !magic_checked || total_written != manifest.file_size_bytes {
            return Err(format!(
                "downloaded size ({total_written}) mismatches signed file_size_bytes ({})",
                manifest.file_size_bytes
            ));
        }

        let actual_sha = crate::hex_encode(&hasher.finalize());
        if !crate::constant_time_eq(actual_sha.as_bytes(), expected_sha_lower.as_bytes()) {
            return Err("downloaded binary SHA-256 digest mismatch".to_owned());
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tmp_file
                .set_permissions(std::fs::Permissions::from_mode(0o755))
                .map_err(|e| format!("chmod 0755 temp binary failed: {e}"))?;
        }
        tmp_file
            .sync_all()
            .map_err(|e| format!("fsync temp binary failed: {e}"))?;
        drop(tmp_file);

        // Atomically stage `<target_exe>.prev` backup before swapping `target_exe`.
        if target_exe.is_file() {
            let prev_path = prev_binary_path(target_exe);
            let prev_tmp = bin_dir.join(format!(
                ".kuku-relay.prev.{}.{}.tmp",
                std::process::id(),
                crate::hex_encode(&rnd)
            ));
            if let Err(e) = std::fs::copy(target_exe, &prev_tmp) {
                let _ = std::fs::remove_file(&prev_tmp);
                return Err(format!("backup current binary to .prev failed: {e}"));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&prev_tmp, std::fs::Permissions::from_mode(0o755));
            }
            if let Ok(pf) = std::fs::File::open(&prev_tmp) {
                let _ = pf.sync_all();
            }
            if let Err(e) = std::fs::rename(&prev_tmp, &prev_path) {
                let _ = std::fs::remove_file(&prev_tmp);
                return Err(format!("atomic rename .prev backup failed: {e}"));
            }
        }

        let clean_ver = normalize_version_str(&manifest.version).to_owned();
        persist_pending_fn(PendingRelayUpdate {
            version: clean_ver,
            sha256_hex: expected_sha_lower,
            boot_attempts: 0,
        })?;

        std::fs::rename(&tmp_path, target_exe)
            .map_err(|e| format!("atomic rename update binary failed: {e}"))?;

        #[cfg(unix)]
        if let Ok(dir_fd) = std::fs::File::open(bin_dir) {
            let _ = dir_fd.sync_all();
        }

        Ok(())
    }
    .await;

    if stream_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    stream_res
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartupUpdateAction {
    ContinueNormal,
    RolledBackAndExit {
        failed_version: String,
        failed_sha256: String,
    },
}

/// Evaluates the 2-strike startup crash-rollback guard at process entry.
/// Returns `(action, state_mutated)` so the caller can persist updated `ContributedRelayConfig`.
pub fn evaluate_startup_pending_update(
    cfg: &mut crate::ContributedRelayConfig,
    current_version: &str,
    current_exe_path: &Path,
) -> Result<(StartupUpdateAction, bool), String> {
    let Some(mut pending) = cfg.pending_update.take() else {
        return Ok((StartupUpdateAction::ContinueNormal, false));
    };

    if !versions_equal(&pending.version, current_version) {
        // Binary version changed out-of-band (e.g. admin ran `upgrade.sh`); clear stale pending guard.
        return Ok((StartupUpdateAction::ContinueNormal, true));
    }

    pending.boot_attempts = pending.boot_attempts.saturating_add(1);
    if pending.boot_attempts <= MAX_BOOT_ATTEMPTS {
        cfg.pending_update = Some(pending);
        return Ok((StartupUpdateAction::ContinueNormal, true));
    }

    // Strike 3 (`boot_attempts > 2`): atomically restore `<current_exe>.prev -> current_exe`,
    // blacklist `pending.sha256_hex`, record `rolled_back_from_v...`, and signal clean exit `0`.
    let prev_path = prev_binary_path(current_exe_path);
    if !prev_path.is_file() {
        let failed_ver = normalize_version_str(&pending.version).to_owned();
        let failed_sha = pending.sha256_hex.trim().to_ascii_lowercase();
        if !failed_sha.is_empty()
            && !cfg
                .blacklisted_update_sha256
                .iter()
                .any(|s| s.eq_ignore_ascii_case(&failed_sha))
        {
            cfg.blacklisted_update_sha256.push(failed_sha);
        }
        cfg.last_update_status = Some(format!("rollback_missing_prev_from_v{failed_ver}"));
        return Err(format!(
            "rollback requested after {} failed boots of v{failed_ver}, but {} does not exist",
            pending.boot_attempts,
            prev_path.display()
        ));
    }

    let bin_dir = current_exe_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut rnd = [0u8; 8];
    rand::rng().fill_bytes(&mut rnd);
    let rollback_tmp = bin_dir.join(format!(
        ".kuku-relay.rollback.{}.{}.tmp",
        std::process::id(),
        crate::hex_encode(&rnd)
    ));

    let restored = if std::fs::copy(&prev_path, &rollback_tmp).is_ok() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&rollback_tmp, std::fs::Permissions::from_mode(0o755));
        }
        if let Ok(rf) = std::fs::File::open(&rollback_tmp) {
            let _ = rf.sync_all();
        }
        match std::fs::rename(&rollback_tmp, current_exe_path) {
            Ok(()) => Ok(()),
            Err(e) => {
                let _ = std::fs::remove_file(&rollback_tmp);
                std::fs::rename(&prev_path, current_exe_path)
                    .map_err(|e2| format!("rollback rename failed ({e}; fallback: {e2})"))
            }
        }
    } else {
        let _ = std::fs::remove_file(&rollback_tmp);
        std::fs::rename(&prev_path, current_exe_path)
            .map_err(|e| format!("rollback direct rename failed: {e}"))
    };
    restored?;

    #[cfg(unix)]
    if let Ok(dir_fd) = std::fs::File::open(bin_dir) {
        let _ = dir_fd.sync_all();
    }

    let failed_version = normalize_version_str(&pending.version).to_owned();
    let failed_sha256 = pending.sha256_hex.trim().to_ascii_lowercase();
    if !failed_sha256.is_empty()
        && !cfg
            .blacklisted_update_sha256
            .iter()
            .any(|s| s.eq_ignore_ascii_case(&failed_sha256))
    {
        if cfg.blacklisted_update_sha256.len() >= 32 {
            cfg.blacklisted_update_sha256.remove(0);
        }
        cfg.blacklisted_update_sha256.push(failed_sha256.clone());
    }
    cfg.last_update_status = Some(format!("rolled_back_from_v{failed_version}"));
    cfg.pending_update = None;

    Ok((
        StartupUpdateAction::RolledBackAndExit {
            failed_version,
            failed_sha256,
        },
        true,
    ))
}

/// Marks a pending update as healthy once the listener survives `30s` or completes its first
/// healthy cloud heartbeat, clearing `pending_update` and setting `updated_to_v<ver>`.
pub fn promote_pending_update_healthy(
    cfg: &mut crate::ContributedRelayConfig,
    current_version: &str,
) -> Option<String> {
    let pending = cfg.pending_update.as_ref()?;
    if !versions_equal(&pending.version, current_version) {
        cfg.pending_update = None;
        return None;
    }
    let clean_ver = normalize_version_str(current_version);
    let status = format!("updated_to_v{clean_ver}");
    cfg.pending_update = None;
    cfg.last_update_status = Some(status.clone());
    Some(status)
}
