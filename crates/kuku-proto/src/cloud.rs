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
pub const RELAY_DEFAULT_NODE_PORT: u16 = 17690;
pub const CLOUD_LEASE_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1000;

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
            "{}:{}:{}:{}:{}:{}:{}",
            self.lease_id,
            self.user_id,
            self.device_id,
            self.public_key_hex,
            self.policy.plan_id,
            self.issued_at_ms,
            self.expires_at_ms
        )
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
pub struct CloudLoginResponse {
    pub user_id: String,
    pub email: String,
    pub display_name: String,
    pub access_token: String,
    pub policy: EntitlementPolicy,
    pub lease: DeviceMeshLease,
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
pub struct RelaySessionRequest {
    pub target_device_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_relay_node_id: Option<String>,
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
    RegisterDevice {
        access_token: String,
        registration: MeshDeviceRegistration,
    },
    Registered {
        device_id: String,
        policy: EntitlementPolicy,
        nodes: Vec<MeshNodeSummary>,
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
    Error {
        code: String,
        message: String,
    },
}
