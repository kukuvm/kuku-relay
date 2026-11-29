//! Shared wire contracts for `KuKu Cloud` (Account, 7-day `DeviceMeshLease`, WSS Signaling,
//! Rate-Limited Relay, Release Catalog, and Admin/Site integration).
//!
//! Shared identically between `crates/kuku-remote`, `apps/kuku-remote`, `apps/kukuvm`, and
//! `services/kuku-cloud` (`docs/08` §8 & `docs/09`).

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{AndroidApkFlavor, EntitlementPolicy, RemoteNodeKind, RemoteTargetSummary};

pub const CLOUD_DEFAULT_HTTP_PORT: u16 = 17680;
pub const DEFAULT_OFFICIAL_CLOUD_URL: &str = "https://api.kukuvm.com";
pub const RELAY_DEFAULT_NODE_PORT: u16 = 17690;
pub const CLOUD_LEASE_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1000;
pub const MIN_SELF_HOSTED_ACCESS_KEY_LEN: usize = 8;

/// Validates that a customer self-hosted node Access Key is non-empty and at least 8 characters.
/// Self-hosted nodes strictly reject unauthenticated / keyless connections (`安全第一`).
pub fn validate_self_hosted_access_key(raw: Option<&str>) -> Result<String, String> {
    let clean = raw.map(str::trim).unwrap_or("");
    if clean.is_empty() {
        return Err("自建节点必须配置连接密钥（Access Key），未携带密钥的连接一律拒绝".into());
    }
    if clean.len() < MIN_SELF_HOSTED_ACCESS_KEY_LEN {
        return Err(format!(
            "自建节点连接密钥（Access Key）长度不能少于 {MIN_SELF_HOSTED_ACCESS_KEY_LEN} 位"
        ));
    }
    Ok(clean.to_owned())
}

/// Parses `"v1.2.3"`, `"1.2.3-rc1"`, or 4-part `"0.1.8.0009"` into `(major, minor, patch)`.
pub fn parse_semver_triple(raw: &str) -> Option<(u32, u32, u32)> {
    let (maj, min, pat, _) = parse_version_quad(raw)?;
    Some((maj, min, pat))
}

/// Parses 3-part SemVer (`"0.1.8"`) or 4-part KuKu build version (`"0.1.8.0009"`) into `(major, minor, patch, build)`.
pub fn parse_version_quad(raw: &str) -> Option<(u32, u32, u32, u32)> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    let core = trimmed.split(['-', '+']).next()?.trim();
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next()?.parse::<u32>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u32>().ok()?;
    let build = match parts.next() {
        Some(b) => b.parse::<u32>().ok()?,
        None => 0,
    };
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch, build))
}

/// Returns `true` iff `candidate` is strictly newer than `current` (supports both `X.Y.Z` and `X.Y.Z.BBBB`).
pub fn is_newer_semver(candidate: &str, current: &str) -> bool {
    match (parse_version_quad(candidate), parse_version_quad(current)) {
        (Some(cand), Some(cur)) => cand > cur,
        _ => false,
    }
}

/// Ed25519-signed immutable binary update manifest pushed from `KuKu Cloud` to Official Relay Nodes.
///
/// Zero-RCE & anti-tamper guarantees:
/// - Ed25519 signature under `OFFICIAL_AUTHORITY_PUBKEY_HEX` covers `version`, `arch`, `download_url`,
///   `sha256_hex`, `file_size_bytes`, `issued_at_ms`, and `expires_at_ms` BEFORE a single byte is fetched.
/// - Strict monotonic SemVer gate (`is_newer_semver`) blocks rollback/downgrade attacks.
/// - Relay nodes enforce HTTPS, cap download size (`<= 64 MiB`), verify SHA-256 + ELF/Mach-O magic,
///   and atomically rename over `current_exe()` without ever invoking `/bin/sh` or `Command`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRelayUpdateManifest {
    pub version: String,
    pub arch: String,
    pub download_url: String,
    pub sha256_hex: String,
    pub file_size_bytes: u64,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub signature_hex: String,
}

impl SignedRelayUpdateManifest {
    pub fn canonical_payload(&self) -> String {
        format!(
            "kuku-relay-update-v1:{}:{}:{}:{}:{}:{}:{}",
            self.version.trim(),
            self.arch.trim(),
            self.download_url.trim(),
            self.sha256_hex.trim().to_ascii_lowercase(),
            self.file_size_bytes,
            self.issued_at_ms,
            self.expires_at_ms,
        )
    }

    pub fn sign_with_secret_hex(&mut self, authority_secret_hex: &str) -> Result<(), String> {
        let seed = hex_decode_32(authority_secret_hex)?;
        let signing = SigningKey::from_bytes(&seed);
        let sig = signing.sign(self.canonical_payload().as_bytes());
        self.signature_hex = hex_encode(&sig.to_bytes());
        Ok(())
    }

    pub fn verify_with_authority_pubkey(
        &self,
        authority_pubkey_hex: &str,
        now_ms: u64,
    ) -> Result<(), String> {
        if now_ms < self.issued_at_ms || now_ms >= self.expires_at_ms {
            return Err("relay update manifest expired or not yet valid".into());
        }
        if self.file_size_bytes < 4096 || self.file_size_bytes > 64 * 1024 * 1024 {
            return Err("relay update binary size out of allowed bounds (4 KiB ..= 64 MiB)".into());
        }
        let clean_sha = self.sha256_hex.trim();
        if clean_sha.len() != 64 || !clean_sha.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err("relay update sha256_hex must be 64 hex chars".into());
        }
        let pk_bytes = hex_decode_32(authority_pubkey_hex)?;
        let sig_bytes = hex_decode_64(&self.signature_hex)?;
        let verifying =
            VerifyingKey::from_bytes(&pk_bytes).map_err(|e| format!("bad authority pubkey: {e}"))?;
        let signature = Signature::from_bytes(&sig_bytes);
        verifying
            .verify(self.canonical_payload().as_bytes(), &signature)
            .map_err(|e| format!("invalid relay update Ed25519 signature: {e}"))
    }
}

/// Transport path actually selected when pairing two KRP endpoints (`docs/08` §5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TransportPathKind {
    #[default]
    DirectP2p,
    OfficialRelay,
    SelfHostedRelay,
}

/// Cryptographic distinction between Official Managed Relay Nodes and Customer Self-Hosted Nodes.
/// Self-hosted nodes are NEVER managed by or reported to Official Cloud.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayNodeOwnership {
    OfficialManaged,
    CustomerSelfHosted,
}

/// Ed25519-attested Official Managed Relay Node descriptor issued by `KuKu Cloud`.
/// Any customer-deployed node lacks Official Authority's Ed25519 private signature and is
/// cryptographically classified as self-hosted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfficialRelayNodeCert {
    pub node_id: String,
    pub display_name: String,
    pub region: String,
    pub ws_url: String,
    pub node_pubkey_hex: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub signature_hex: String,
}

impl OfficialRelayNodeCert {
    pub fn canonical_payload(&self) -> String {
        format!(
            "kuku-official-relay-v1:{}:{}:{}:{}:{}:{}:{}",
            self.node_id,
            self.display_name,
            self.region,
            self.ws_url,
            self.node_pubkey_hex,
            self.issued_at_ms,
            self.expires_at_ms
        )
    }

    pub fn sign_with_secret_hex(&mut self, authority_secret_hex: &str) -> Result<(), String> {
        let seed = hex_decode_32(authority_secret_hex)?;
        let signing = SigningKey::from_bytes(&seed);
        let sig = signing.sign(self.canonical_payload().as_bytes());
        self.signature_hex = hex_encode(&sig.to_bytes());
        Ok(())
    }

    pub fn verify_with_authority_pubkey(
        &self,
        authority_pubkey_hex: &str,
        now_ms: u64,
    ) -> Result<(), String> {
        if now_ms < self.issued_at_ms || now_ms >= self.expires_at_ms {
            return Err("official relay certificate expired or not yet valid".into());
        }
        let pk_bytes = hex_decode_32(authority_pubkey_hex)?;
        let sig_bytes = hex_decode_64(&self.signature_hex)?;
        let verifying =
            VerifyingKey::from_bytes(&pk_bytes).map_err(|e| format!("bad authority pubkey: {e}"))?;
        let signature = Signature::from_bytes(&sig_bytes);
        verifying
            .verify(self.canonical_payload().as_bytes(), &signature)
            .map_err(|e| format!("invalid official relay Ed25519 signature: {e}"))
    }
}

/// Pure client-local configuration for a customer's self-hosted `kuku-relay-node`.
/// Stored strictly on client/host disk; NEVER uploaded to, read by, or synchronized with `KuKu Cloud`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfHostedRelayNode {
    pub id: String,
    pub name: String,
    pub ws_url: String,
    #[serde(default)]
    pub access_token: Option<String>,
    /// Optional Ed25519 public key pin (`hex`), matching RustDesk self-hosted key verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_pubkey_hex: Option<String>,
}

/// Deterministic privacy-safe account fingerprint (`sha256(user_id)[..16 hex]`) for LAN beacons.
pub fn account_hint_for_user(user_id: &str) -> String {
    let digest = Sha256::digest(user_id.as_bytes());
    hex_encode(&digest[..8])
}

/// Derives a deterministic RustDesk-style 9-digit numeric Peer ID (`100000000..999999999`)
/// from a persistent UUID/device_id.
pub fn derive_peer_code(device_id: &str) -> String {
    let digest = Sha256::digest(device_id.trim().as_bytes());
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&digest[..8]);
    let val = u64::from_le_bytes(bytes);
    let code = 100_000_000 + (val % 900_000_000);
    format!("{code:09}")
}

/// Formats a 9-digit Peer ID with spaces (`384 920 174`) for human-friendly display.
pub fn format_peer_code(code: &str) -> String {
    let digits: String = code.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    if digits.len() == 9 && digits.chars().all(|c| c.is_ascii_digit()) {
        format!("{} {} {}", &digits[0..3], &digits[3..6], &digits[6..9])
    } else {
        code.trim().to_owned()
    }
}

/// Strips spaces/hyphens from a typed Peer ID / room code (`"384 920 174"` -> `"384920174"`).
pub fn normalize_peer_code(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect()
}

/// Domain-separated shared-key authorization scope for zero-login Private Cloud nodes.
/// Matching Node Access Keys yield matching scope IDs without transmitting the raw key in KRP LAN beacons.
pub fn private_node_scope_id(access_key: Option<&str>) -> String {
    let clean = access_key.unwrap_or("").trim();
    let mac = hmac_sha256_hex(b"kuku-private-cloud-scope-v1", clean.as_bytes());
    format!("private:{}", &mac[..32])
}

/// Normalizes user-entered Private Cloud server strings (`ip:port`, `host`, `http(s)://...`, `ws(s)://...`)
/// into a canonical WebSocket base URL (`ws://...` or `wss://...`).
pub fn normalize_private_node_ws_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err("private cloud node address cannot be empty".into());
    }
    let with_scheme = if let Some(rest) = trimmed.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        format!("ws://{rest}")
    } else if trimmed.starts_with("wss://") || trimmed.starts_with("ws://") {
        trimmed.to_owned()
    } else if trimmed.contains("://") {
        return Err("unsupported node URL scheme (use ws://, wss://, http://, https://, or host:port)".into());
    } else {
        // Check if bare authority specifies an explicit port (supporting `[::1]:port` and `host:port`).
        let host_part = trimmed.split('/').next().unwrap_or(trimmed);
        let has_port = if let Some(after_bracket) = host_part.strip_prefix('[') {
            after_bracket.contains("]:")
        } else {
            host_part.contains(':')
        };
        if has_port {
            format!("ws://{trimmed}")
        } else {
            format!("ws://{trimmed}:{RELAY_DEFAULT_NODE_PORT}")
        }
    };
    Ok(with_scheme.trim_end_matches('/').to_owned())
}

/// Converts a `ws://` or `wss://` relay base URL into its `http://` / `https://` sibling base URL.
pub fn ws_to_http_base(ws_url: &str) -> String {
    let trimmed = ws_url.trim().trim_end_matches('/');
    if let Some(rest) = trimmed.strip_prefix("wss://") {
        format!("https://{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("ws://") {
        format!("http://{rest}")
    } else if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_owned()
    } else {
        format!("http://{trimmed}")
    }
}

/// Zero-login presence payload sent by a Host Agent to a self-hosted `kuku-relay` node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfHostedPeerAnnounce {
    pub device_id: String,
    pub peer_code: String,
    pub display_name: String,
    pub os_platform: String,
    pub node_kind: RemoteNodeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apk_flavor: Option<AndroidApkFlavor>,
    pub krp_port: u16,
    #[serde(default)]
    pub lan_addrs: Vec<String>,
    pub requires_pin: bool,
    #[serde(default)]
    pub targets: Vec<RemoteTargetSummary>,
}

/// Zero-login peer entry returned by `GET /v1/self-hosted/peers` on a `kuku-relay` node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfHostedPeerSummary {
    pub device_id: String,
    pub peer_code: String,
    pub display_name: String,
    pub os_platform: String,
    pub node_kind: RemoteNodeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apk_flavor: Option<AndroidApkFlavor>,
    pub online: bool,
    pub krp_port: u16,
    #[serde(default)]
    pub lan_addrs: Vec<String>,
    #[serde(default)]
    pub wan_addrs: Vec<String>,
    pub requires_pin: bool,
    #[serde(default)]
    pub targets: Vec<RemoteTargetSummary>,
    pub last_seen_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfHostedPeersResponse {
    pub peers: Vec<SelfHostedPeerSummary>,
}

/// Computes `HMAC-SHA256(secret, message)` hex without C OpenSSL bindings (matching Node.js `node:crypto`).
pub fn hmac_sha256_hex(secret: &[u8], message: &[u8]) -> String {
    let mut key_block = [0u8; 64];
    if secret.len() > 64 {
        let hashed = Sha256::digest(secret);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..secret.len()].copy_from_slice(secret);
    }

    let mut o_pad = [0x5cu8; 64];
    let mut i_pad = [0x36u8; 64];
    for i in 0..64 {
        o_pad[i] ^= key_block[i];
        i_pad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(i_pad);
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(o_pad);
    outer.update(inner_hash);
    hex_encode(&outer.finalize())
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_decode_vec(hex: &str) -> Result<Vec<u8>, String> {
    let clean = hex.trim();
    if !clean.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    let bytes = clean.as_bytes();
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex char '{}'", b as char)),
    }
}

fn hex_decode_32(hex: &str) -> Result<[u8; 32], String> {
    let v = hex_decode_vec(hex)?;
    v.try_into()
        .map_err(|_| "expected 32-byte hex string".to_owned())
}

fn hex_decode_64(hex: &str) -> Result<[u8; 64], String> {
    let v = hex_decode_vec(hex)?;
    v.try_into()
        .map_err(|_| "expected 64-byte hex string".to_owned())
}

/// 7-day offline mutual-trust certificate issued by `KuKu Cloud` for LAN direct connections
/// even when WAN internet is unavailable (`docs/08` §8.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceMeshLease {
    pub lease_id: String,
    pub user_id: String,
    pub email: String,
    pub device_id: String,
    pub node_kind: RemoteNodeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apk_flavor: Option<AndroidApkFlavor>,
    pub display_name: String,
    pub os_platform: String,
    pub public_key_hex: String,
    pub policy: EntitlementPolicy,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub signature_hex: String,
}

impl DeviceMeshLease {
    /// Returns true if the lease has not expired at `now_ms`.
    pub fn is_valid_at(&self, now_ms: u64) -> bool {
        now_ms >= self.issued_at_ms && now_ms < self.expires_at_ms && !self.signature_hex.is_empty()
    }

    /// Canonical deterministic signing payload verified by `KuKu Cloud` and mesh peers.
    pub fn canonical_signing_payload(&self) -> String {
        format!(
            "kuku-lease-v2:{}:{}:{}:{}:{:?}:{:?}:{}:{}:{}:{}:{}:{}:{}:{}:{}",
            self.lease_id,
            self.user_id,
            self.email,
            self.device_id,
            self.node_kind,
            self.apk_flavor,
            self.public_key_hex,
            self.policy.plan_id,
            self.policy.max_lan_fps,
            self.policy.max_wan_fps,
            self.policy.relay_rate_limit_kbps,
            self.policy.max_bound_nodes,
            self.policy.max_apk_upload_mb,
            self.issued_at_ms,
            self.expires_at_ms
        )
    }

    /// Signs the lease with Cloud Authority's 32-byte Ed25519 private key.
    pub fn sign_with_secret_hex(&mut self, authority_secret_hex: &str) -> Result<(), String> {
        let seed = hex_decode_32(authority_secret_hex)?;
        let signing = SigningKey::from_bytes(&seed);
        let sig = signing.sign(self.canonical_signing_payload().as_bytes());
        self.signature_hex = hex_encode(&sig.to_bytes());
        Ok(())
    }

    /// Cryptographically verifies expiry and Ed25519 signature against Cloud Authority's public key.
    pub fn verify_with_authority_pubkey(
        &self,
        authority_pubkey_hex: &str,
        now_ms: u64,
    ) -> Result<(), String> {
        if now_ms < self.issued_at_ms || now_ms >= self.expires_at_ms {
            return Err("device mesh lease expired or not yet valid".into());
        }
        let pk_bytes = hex_decode_32(authority_pubkey_hex)?;
        let sig_bytes = hex_decode_64(&self.signature_hex)?;
        let verifying =
            VerifyingKey::from_bytes(&pk_bytes).map_err(|e| format!("bad authority pubkey: {e}"))?;
        let signature = Signature::from_bytes(&sig_bytes);
        verifying
            .verify(self.canonical_signing_payload().as_bytes(), &signature)
            .map_err(|e| format!("invalid device mesh lease Ed25519 signature: {e}"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudLoginRequest {
    pub email: String,
    #[serde(default)]
    pub password: String,
    pub device_id: String,
    pub device_name: String,
    pub os_platform: String,
    pub node_kind: RemoteNodeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apk_flavor: Option<AndroidApkFlavor>,
    #[serde(default)]
    pub public_key_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudRegisterRequest {
    pub email: String,
    pub password: String,
    #[serde(default)]
    pub display_name: String,
    pub device_id: String,
    pub device_name: String,
    pub os_platform: String,
    pub node_kind: RemoteNodeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apk_flavor: Option<AndroidApkFlavor>,
    #[serde(default)]
    pub public_key_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudLoginResponse {
    pub user_id: String,
    pub email: String,
    pub display_name: String,
    pub access_token: String,
    #[serde(default)]
    pub refresh_token: String,
    pub policy: EntitlementPolicy,
    pub lease: DeviceMeshLease,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudRefreshRequest {
    pub refresh_token: String,
    pub device_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudChangePasswordRequest {
    pub current_password: String,
    pub new_password: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudForgotPasswordRequest {
    pub email: String,
    #[serde(default)]
    pub locale: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudForgotPasswordResponse {
    pub ok: bool,
    pub cooldown_secs: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudResetPasswordRequest {
    pub email: String,
    pub code: String,
    pub new_password: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicChangelogEntry {
    pub version: String,
    pub date: String,
    /// `"all"` | `"kuku-remote"` | `"kukuvm"`
    pub product: String,
    pub title_zh: String,
    pub title_en: String,
    #[serde(default)]
    pub items_zh: Vec<String>,
    #[serde(default)]
    pub items_en: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedbackScreenshotUpload {
    pub file_name: String,
    pub content_type: String,
    pub data_base64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FeedbackSystemDiagnostics {
    #[serde(default)]
    pub os_platform: String,
    #[serde(default)]
    pub os_version: String,
    #[serde(default)]
    pub cpu_arch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_gb: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screen_info: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra_summary: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudFeedbackSubmitRequest {
    /// `"kuku-remote"` | `"kukuvm"`
    pub product: String,
    /// `"bug"` | `"connection"` | `"performance"` | `"feature"` | `"other"`
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub title: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_info: Option<FeedbackSystemDiagnostics>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact_email: Option<String>,
    #[serde(default)]
    pub screenshots: Vec<FeedbackScreenshotUpload>,
    /// Explicit list of optional metadata keys the user consented to share:
    /// `"app_version"`, `"system_info"`, `"contact_email"`, `"screenshots"`.
    #[serde(default)]
    pub consented_fields: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudFeedbackSubmitResponse {
    pub feedback_id: String,
    pub lookup_token: String,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudFeedbackLookupTicket {
    pub feedback_id: String,
    pub lookup_token: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudFeedbackLookupRequest {
    pub tickets: Vec<CloudFeedbackLookupTicket>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudFeedbackReplyPublic {
    pub reply_id: String,
    pub responder_name: String,
    pub body_text: String,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudFeedbackStatusItem {
    pub feedback_id: String,
    pub product: String,
    pub category: String,
    pub description_excerpt: String,
    pub status: String,
    pub screenshot_count: usize,
    pub created_at_ms: u64,
    #[serde(default)]
    pub replies: Vec<CloudFeedbackReplyPublic>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudDeleteAccountRequest {
    pub password: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshDeviceRegistration {
    pub device_id: String,
    pub display_name: String,
    pub os_platform: String,
    pub node_kind: RemoteNodeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apk_flavor: Option<AndroidApkFlavor>,
    #[serde(default)]
    pub public_key_hex: String,
    pub krp_port: u16,
    #[serde(default)]
    pub lan_addrs: Vec<String>,
    #[serde(default)]
    pub wan_addrs: Vec<String>,
    pub requires_pin: bool,
    #[serde(default)]
    pub targets: Vec<RemoteTargetSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshNodeSummary {
    pub device_id: String,
    pub user_id: String,
    pub display_name: String,
    pub os_platform: String,
    pub node_kind: RemoteNodeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apk_flavor: Option<AndroidApkFlavor>,
    pub online: bool,
    pub krp_port: u16,
    #[serde(default)]
    pub lan_addrs: Vec<String>,
    #[serde(default)]
    pub wan_addrs: Vec<String>,
    pub requires_pin: bool,
    #[serde(default)]
    pub targets: Vec<RemoteTargetSummary>,
    pub last_seen_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayNodeRttProbe {
    pub node_id: String,
    pub rtt_ms: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelaySessionRequest {
    pub target_device_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_relay_node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub node_rtts: Vec<RelayNodeRttProbe>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_node_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelaySessionTicket {
    pub session_id: String,
    pub target_device_id: String,
    pub relay_ws_url: String,
    pub controller_token: String,
    pub host_token: String,
    pub policy: EntitlementPolicy,
    pub created_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_node_id: Option<String>,
    #[serde(default)]
    pub official_verified: bool,
    /// Top ranked standby Official Relay certificates returned by `KuKu Cloud` so clients can
    /// warm secondary candidates and fail over in <200ms without an extra directory round-trip.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub standby_candidates: Vec<OfficialRelayNodeCert>,
}

impl RelaySessionTicket {
    pub fn controller_ws_url(&self) -> String {
        let sep = if self.relay_ws_url.contains('?') { '&' } else { '?' };
        format!(
            "{}{sep}role=controller&token={}",
            self.relay_ws_url, self.controller_token
        )
    }

    pub fn host_ws_url(&self) -> String {
        let sep = if self.relay_ws_url.contains('?') { '&' } else { '?' };
        format!("{}{sep}role=host&token={}", self.relay_ws_url, self.host_token)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DeviceTrustMode {
    #[default]
    Trusted,
    Temporary,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudQrCreateRequest {
    pub device_id: String,
    pub device_name: String,
    pub os_platform: String,
    pub node_kind: RemoteNodeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apk_flavor: Option<AndroidApkFlavor>,
    #[serde(default)]
    pub public_key_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudQrCreateResponse {
    pub qr_id: String,
    pub secret: String,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudQrConfirmRequest {
    pub trust_mode: DeviceTrustMode,
    #[serde(default = "default_temp_idle_timeout_mins")]
    pub idle_timeout_mins: u32,
}

fn default_temp_idle_timeout_mins() -> u32 {
    30
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudQrStatusResponse {
    /// `"pending" | "scanned" | "confirmed" | "expired"`
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scanner_email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scanner_name: Option<String>,
    #[serde(default)]
    pub trust_mode: DeviceTrustMode,
    #[serde(default = "default_temp_idle_timeout_mins")]
    pub idle_timeout_mins: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login: Option<CloudLoginResponse>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudRemoteDeviceSignOutRequest {
    pub caller_platform: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudPolicyRefreshResponse {
    pub user_id: String,
    pub policy: EntitlementPolicy,
    pub lease: DeviceMeshLease,
}

/// Persistent WebSocket envelope on `kuku-cloud` `/v1/signal` (`docs/08` §3 & `docs/09` §2.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload", rename_all = "snake_case")]
pub enum SignalEnvelope {
    AuthenticateSession {
        access_token: String,
        #[serde(default)]
        controller_device_id: String,
    },
    RegisterDevice {
        access_token: String,
        registration: MeshDeviceRegistration,
    },
    Registered {
        device_id: String,
        policy: EntitlementPolicy,
        nodes: Vec<MeshNodeSummary>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        network_profile: Option<crate::policy::DynamicNetworkProfile>,
    },
    Heartbeat {
        device_id: String,
        targets: Vec<RemoteTargetSummary>,
    },
    DirectorySnapshot {
        nodes: Vec<MeshNodeSummary>,
    },
    RelayOpen {
        session_id: String,
        host_device_id: String,
        relay_ws_url: String,
        host_token: String,
        policy: EntitlementPolicy,
        #[serde(default)]
        is_self_hosted: bool,
    },
    /// Ephemeral client-to-host custom self-hosted relay trigger forwarded purely in RAM by signaling.
    /// `KuKu Cloud` NEVER stores, logs, inspects, or dials `relay_ws_url`.
    EphemeralSelfHostedBridge {
        target_device_id: String,
        session_id: String,
        relay_ws_url: String,
        host_token: String,
    },
    /// RustDesk `hbbs`-inspired WAN/LAN P2P hole-punch negotiation (same-account devices ONLY).
    PunchHoleRequest {
        target_device_id: String,
        session_id: String,
        controller_addrs: Vec<String>,
    },
    PunchHoleOffer {
        session_id: String,
        controller_device_id: String,
        peer_addrs: Vec<String>,
    },
    PunchHoleReady {
        target_device_id: String,
        session_id: String,
        host_addrs: Vec<String>,
    },
    PolicyUpdated {
        policy: EntitlementPolicy,
    },
    /// Hot-reloaded transport, P2P race & QoS profile broadcast live to all connected devices.
    NetworkProfileUpdated {
        network_profile: crate::policy::DynamicNetworkProfile,
    },
    /// Pushed by `KuKu Cloud` when a mobile phone signs out a desktop device's account remotely.
    RemoteAccountSignOut {
        target_device_id: String,
        #[serde(default)]
        reason: String,
    },
    Error {
        code: String,
        message: String,
    },
}
