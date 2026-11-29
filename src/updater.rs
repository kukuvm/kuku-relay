//! Zero-RCE Cryptographically Verified Binary Self-Updater for `kuku-relay`.
//!
//! Security invariants:
//! 1. **Zero Shell / Subprocess Execution**: Never invokes `/bin/sh`, `bash`, or `std::process::Command`.
//! 2. **Pinned Ed25519 Authority Verification First**: Verifies `SignedRelayUpdateManifest` against
//!    `OFFICIAL_AUTHORITY_PUBKEY_HEX` before issuing any HTTP request.
//! 3. **Strict Anti-Downgrade SemVer Gate**: Rejects `candidate <= current_version`.
//! 4. **HTTPS + Anti-SSRF URL & Redirect Gate**: Rejects `http://`, loopback, link-local/metadata
//!    (`169.254.0.0/16`), and RFC1918 private IPs on initial URL and every redirect hop.
//! 5. **Bounded Stream + SHA-256 + ELF/Mach-O Header Check**: Enforces exact byte size (`<= 64 MiB`),
//!    native binary magic bytes (rejecting scripts/HTML/archives), and SHA-256 digest before atomic
//!    `rename(2)` over the executable path.

use std::fs::{self, File};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use kuku_proto::{SignedRelayUpdateManifest, hex_encode, is_newer_semver};
use sha2::{Digest, Sha256};

use crate::now_epoch_ms;

pub const MAX_UPDATE_BINARY_BYTES: u64 = 64 * 1024 * 1024;

pub fn current_relay_arch() -> &'static str {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        return "linux-x86_64";
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        return "linux-aarch64";
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        return "darwin-arm64";
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        return "darwin-x86_64";
    }
    #[cfg(not(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "x86_64"),
    )))]
    {
        std::env::consts::ARCH
    }
}

/// Validates that `bytes` begins with a 64-bit ELF or Mach-O binary magic header
/// (explicitly rejecting `#!/...` shell scripts, HTML, JSON, or archives).
pub fn is_valid_native_binary_magic(bytes: &[u8]) -> bool {
    if bytes.len() < 4 {
        return false;
    }
    let m = [bytes[0], bytes[1], bytes[2], bytes[3]];
    matches!(
        m,
        [0x7F, b'E', b'L', b'F']
            | [0xCF, 0xFA, 0xED, 0xFE]
            | [0xFE, 0xED, 0xFA, 0xCF]
            | [0xCA, 0xFE, 0xBA, 0xBE]
    )
}

pub fn validate_update_download_url(
    url: &str,
    allow_test_http_loopback: bool,
) -> Result<(), String> {
    let trimmed = url.trim();
    let rest = if let Some(r) = trimmed.strip_prefix("https://") {
        r
    } else if allow_test_http_loopback
        && (trimmed.starts_with("http://127.0.0.1:") || trimmed.starts_with("http://[::1]:"))
    {
        trimmed.strip_prefix("http://").unwrap_or(trimmed)
    } else {
        return Err("relay update download_url must use https://".into());
    };

    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = if let Some(after_bracket) = authority.strip_prefix('[') {
        after_bracket.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    }
    .trim()
    .to_ascii_lowercase();

    if host.is_empty() || host == "0.0.0.0" {
        return Err("relay update URL missing valid host".into());
    }
    if !allow_test_http_loopback && (host == "localhost" || host.ends_with(".localhost")) {
        return Err("relay update URL cannot target localhost".into());
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                if v4.is_unspecified() || v4.is_link_local() || v4.is_multicast() {
                    return Err("relay update URL targets disallowed IPv4 range".into());
                }
                if !allow_test_http_loopback && (v4.is_loopback() || v4.is_private()) {
                    return Err("relay update URL cannot target private/loopback IPv4".into());
                }
            }
            IpAddr::V6(v6) => {
                if v6.is_unspecified() || v6.is_unicast_link_local() || v6.is_multicast() {
                    return Err("relay update URL targets disallowed IPv6 range".into());
                }
                if !allow_test_http_loopback && (v6.is_loopback() || v6.is_unique_local()) {
                    return Err("relay update URL cannot target private/loopback IPv6".into());
                }
            }
        }
    }
    Ok(())
}

pub fn verify_manifest_for_node(
    manifest: &SignedRelayUpdateManifest,
    authority_pubkey_hex: &str,
    current_version: &str,
    expected_arch: &str,
    now_ms: u64,
    allow_test_http_loopback: bool,
) -> Result<(), String> {
    manifest.verify_with_authority_pubkey(authority_pubkey_hex, now_ms)?;
    if manifest.arch.trim() != expected_arch {
        return Err(format!(
            "relay update arch mismatch (expected {expected_arch}, got {})",
            manifest.arch.trim()
        ));
    }
    if !is_newer_semver(&manifest.version, current_version) {
        return Err(format!(
            "relay update version '{}' is not newer than current '{}'",
            manifest.version, current_version
        ));
    }
    validate_update_download_url(&manifest.download_url, allow_test_http_loopback)?;
    Ok(())
}

fn constant_time_eq_hex(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Downloads, streams, and cryptographically verifies a signed relay binary into `target_exe`
/// via same-directory atomic `rename(2)`.
pub async fn download_and_install_signed_update(
    manifest: &SignedRelayUpdateManifest,
    authority_pubkey_hex: &str,
    current_version: &str,
    expected_arch: &str,
    target_exe: &Path,
    allow_test_http_loopback: bool,
) -> Result<PathBuf, String> {
    verify_manifest_for_node(
        manifest,
        authority_pubkey_hex,
        current_version,
        expected_arch,
        now_epoch_ms(),
        allow_test_http_loopback,
    )?;

    let parent_dir = target_exe
        .parent()
        .ok_or_else(|| "target executable has no parent directory".to_owned())?;
    let tmp_path = parent_dir.join(format!(
        ".kuku-relay-upd-{}.tmp",
        uuid::Uuid::new_v4().simple()
    ));

    let allow_loopback = allow_test_http_loopback;
    let redirect_policy = reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() >= 4 {
            return attempt.error("too many update redirects");
        }
        let next_url = attempt.url().as_str();
        if let Err(reason) = validate_update_download_url(next_url, allow_loopback) {
            return attempt.error(reason);
        }
        attempt.follow()
    });

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(90))
        .connect_timeout(Duration::from_secs(10))
        .redirect(redirect_policy)
        .user_agent("kuku-relay-updater/1.0")
        .build()
        .map_err(|e| format!("failed to build updater HTTP client: {e}"))?;

    let mut resp = client
        .get(manifest.download_url.trim())
        .send()
        .await
        .map_err(|e| format!("update binary download failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("update binary HTTP {}", resp.status().as_u16()));
    }

    let write_res: Result<(), String> = async {
        let mut out = File::create(&tmp_path)
            .map_err(|e| format!("cannot create staging binary {}: {e}", tmp_path.display()))?;
        let mut hasher = Sha256::new();
        let mut total: u64 = 0;
        let mut header_buf = Vec::with_capacity(8);

        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| format!("stream read error during update: {e}"))?
        {
            if chunk.is_empty() {
                continue;
            }
            total = total.saturating_add(chunk.len() as u64);
            if total > manifest.file_size_bytes || total > MAX_UPDATE_BINARY_BYTES {
                return Err(format!(
                    "update binary exceeded declared size ({} > {})",
                    total, manifest.file_size_bytes
                ));
            }
            if header_buf.len() < 4 {
                let need = (4 - header_buf.len()).min(chunk.len());
                header_buf.extend_from_slice(&chunk[..need]);
                if header_buf.len() == 4 && !is_valid_native_binary_magic(&header_buf) {
                    return Err("rejected non-ELF/Mach-O update payload (script/HTML blocked)".into());
                }
            }
            hasher.update(&chunk);
            out.write_all(&chunk)
                .map_err(|e| format!("failed writing staged update: {e}"))?;
        }

        if total != manifest.file_size_bytes {
            return Err(format!(
                "update binary truncated (expected {} bytes, got {total})",
                manifest.file_size_bytes
            ));
        }
        if !is_valid_native_binary_magic(&header_buf) {
            return Err("rejected non-ELF/Mach-O update payload".into());
        }

        let actual_sha = hex_encode(&hasher.finalize());
        let expected_sha = manifest.sha256_hex.trim().to_ascii_lowercase();
        if !constant_time_eq_hex(&actual_sha, &expected_sha) {
            return Err(format!(
                "update binary SHA-256 mismatch (expected {expected_sha}, got {actual_sha})"
            ));
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755))
                .map_err(|e| format!("chmod 0755 failed on staged update: {e}"))?;
        }
        out.sync_all()
            .map_err(|e| format!("fsync failed on staged update: {e}"))?;
        drop(out);

        fs::rename(&tmp_path, target_exe).map_err(|e| {
            format!(
                "atomic rename {} -> {} failed: {e}",
                tmp_path.display(),
                target_exe.display()
            )
        })?;
        Ok(())
    }
    .await;

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res?;
    Ok(target_exe.to_path_buf())
}
