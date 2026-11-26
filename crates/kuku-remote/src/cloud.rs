//! `KuKu Cloud` Mesh Client, 7-Day Offline `DeviceMeshLease` Cache, WSS Signaling & Token-Bucket
//! Rate Limiter (`docs/08` §5.1 & §8.1–§8.2).

use std::fs;
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use kuku_proto::{
    CloudLoginRequest, CloudLoginResponse, CloudPolicyRefreshResponse, DeviceMeshLease,
    EntitlementPolicy, MeshDeviceRegistration, MeshNodeSummary, OfficialRelayNodeCert,
    RelaySessionRequest, RelaySessionTicket, RemoteNodeKind, SelfHostedRelayNode,
    SignalEnvelope, TransportPathKind,
};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;
use tokio::sync::watch;

use crate::server::{RemoteHostBackend, connect_host_to_relay_ws};
use crate::ws::{WsFrame, client_ws_connect, try_pop_ws_frame, write_ws_frame};

pub fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Token-bucket byte rate limiter enforcing `EntitlementPolicy::relay_rate_limit_kbps`
/// (`docs/08` §5.1 Tier 2).
#[derive(Debug)]
pub struct RelayRateLimiter {
    bytes_per_sec: f64,
    burst_bytes: f64,
    available: f64,
    last_refill: Instant,
}

impl RelayRateLimiter {
    pub fn from_kbps(kbps: u32) -> Self {
        let bps = (kbps.max(64) as f64) * 1000.0 / 8.0;
        let burst = (bps * 0.5).max(32.0 * 1024.0);
        Self {
            bytes_per_sec: bps,
            burst_bytes: burst,
            available: burst,
            last_refill: Instant::now(),
        }
    }

    pub fn update_kbps(&mut self, kbps: u32) {
        self.bytes_per_sec = (kbps.max(64) as f64) * 1000.0 / 8.0;
        self.burst_bytes = (self.bytes_per_sec * 0.5).max(32.0 * 1024.0);
        if self.available > self.burst_bytes {
            self.available = self.burst_bytes;
        }
    }

    /// Computes how long the caller should wait before sending `bytes_len` bytes, advancing the bucket.
    pub fn consume(&mut self, bytes_len: usize) -> Duration {
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(self.last_refill).as_secs_f64();
        self.last_refill = now;
        self.available = (self.available + elapsed * self.bytes_per_sec).min(self.burst_bytes);

        let cost = bytes_len as f64;
        self.available -= cost;
        if self.available >= 0.0 {
            Duration::ZERO
        } else {
            let deficit = -self.available;
            Duration::from_secs_f64((deficit / self.bytes_per_sec).min(2.0))
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedCloudSession {
    pub cloud_base_url: String,
    pub access_token: String,
    pub lease: DeviceMeshLease,
}

pub fn save_cloud_session(dir: &Path, session: &PersistedCloudSession) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = dir.join("cloud_session.json");
    let json = serde_json::to_string_pretty(session).map_err(|e| e.to_string())?;
    fs::write(path, json).map_err(|e| e.to_string())
}

pub fn load_cloud_session(dir: &Path) -> Option<PersistedCloudSession> {
    let raw = fs::read_to_string(dir.join("cloud_session.json")).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn clear_cloud_session(dir: &Path) {
    let _ = fs::remove_file(dir.join("cloud_session.json"));
}

/// Saves customer self-hosted relay nodes strictly on local disk (`self_hosted_relays.json`).
/// Never transmitted to or managed by `KuKu Cloud`.
pub fn save_self_hosted_relays(dir: &Path, nodes: &[SelfHostedRelayNode]) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = dir.join("self_hosted_relays.json");
    let json = serde_json::to_string_pretty(nodes).map_err(|e| e.to_string())?;
    fs::write(path, json).map_err(|e| e.to_string())
}

/// Reads customer self-hosted relay nodes stored strictly on local disk.
pub fn load_self_hosted_relays(dir: &Path) -> Vec<SelfHostedRelayNode> {
    fs::read_to_string(dir.join("self_hosted_relays.json"))
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

/// Optional zero-Cloud standby self-hosted relay configuration saved locally on a Host
/// (`standby_self_hosted.json`). Never transmitted to or managed by `KuKu Cloud`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StandbySelfHostedConfig {
    pub ws_url: String,
    pub room_id: String,
    #[serde(default)]
    pub access_token: Option<String>,
}

pub fn save_standby_self_hosted(dir: &Path, cfg: &StandbySelfHostedConfig) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = dir.join("standby_self_hosted.json");
    let json = serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())?;
    fs::write(path, json).map_err(|e| e.to_string())
}

pub fn load_standby_self_hosted(dir: &Path) -> Option<StandbySelfHostedConfig> {
    let raw = fs::read_to_string(dir.join("standby_self_hosted.json")).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn clear_standby_self_hosted(dir: &Path) {
    let _ = fs::remove_file(dir.join("standby_self_hosted.json"));
}

/// Keeps a host persistently standby on a customer self-hosted `kuku-relay-node` room
/// without requiring any `KuKu Cloud` account, signaling, or telemetry.
pub fn spawn_standby_self_hosted_relay(
    cfg: StandbySelfHostedConfig,
    backend: Arc<dyn RemoteHostBackend>,
) -> watch::Sender<bool> {
    let (shut_tx, mut shut_rx) = watch::channel(false);
    let clean_ws = cfg.ws_url.trim().trim_end_matches('/').to_owned();
    let clean_room = cfg.room_id.trim().to_owned();
    let token = cfg
        .access_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("selfhosted")
        .to_owned();

    crate::spawn_detached("kuku-self-hosted-standby", async move {
        let host_url = format!("{clean_ws}/v1/relay/{clean_room}?role=host&token={token}");
        loop {
            if *shut_rx.borrow() {
                break;
            }
            tokio::select! {
                _ = shut_rx.changed() => {
                    if *shut_rx.borrow() {
                        break;
                    }
                }
                _ = connect_host_to_relay_ws(&host_url, Arc::clone(&backend), None) => {}
            }
            if *shut_rx.borrow() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1200)).await;
        }
    });
    shut_tx
}

/// Directly pairs a controller with a host waiting on a customer's self-hosted relay room
/// (zero `KuKu Cloud` account required; unlimited bandwidth).
pub async fn connect_self_hosted_room(
    ws_url: &str,
    room_id: &str,
    access_token: Option<&str>,
    client_name: &str,
    client_platform: &str,
    security_pin: Option<String>,
) -> Result<Arc<crate::client::KrpRemoteClient>, String> {
    let clean_ws = ws_url.trim().trim_end_matches('/');
    let clean_room = room_id.trim();
    if !(clean_ws.starts_with("ws://") || clean_ws.starts_with("wss://")) {
        return Err("self-hosted relay URL must start with ws:// or wss://".into());
    }
    if clean_room.is_empty() {
        return Err("self-hosted room_id cannot be empty".into());
    }
    let token = access_token
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("selfhosted");
    let ctrl_url = format!("{clean_ws}/v1/relay/{clean_room}?role=controller&token={token}");
    crate::client::KrpRemoteClient::connect_via_relay_with_kind(
        &ctrl_url,
        TransportPathKind::SelfHostedRelay,
        client_name,
        client_platform,
        security_pin,
        None,
    )
    .await
}

/// Converts `http(s)://host:port` to `ws(s)://host:port/v1/signal`.
pub fn http_base_to_ws_signal(base_url: &str) -> String {
    let trimmed = base_url.trim().trim_end_matches('/');
    if let Some(rest) = trimmed.strip_prefix("https://") {
        format!("wss://{rest}/v1/signal")
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        format!("ws://{rest}/v1/signal")
    } else {
        format!("ws://{trimmed}/v1/signal")
    }
}

/// Async REST client talking to `services/kuku-cloud`.
#[derive(Clone)]
pub struct CloudClient {
    base_url: String,
    http: reqwest::Client,
}

impl CloudClient {
    pub fn new(base_url: &str) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            base_url: base_url.trim().trim_end_matches('/').to_owned(),
            http,
        }
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub async fn login(&self, req: &CloudLoginRequest) -> Result<CloudLoginResponse, String> {
        let resp = self
            .http
            .post(format!("{}/v1/auth/login", self.base_url))
            .json(req)
            .send()
            .await
            .map_err(|e| format!("cloud login request failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(format!("cloud login failed ({status}): {text}"));
        }
        resp.json::<CloudLoginResponse>()
            .await
            .map_err(|e| format!("invalid cloud login response: {e}"))
    }

    pub async fn refresh_policy(
        &self,
        access_token: &str,
        device_id: &str,
    ) -> Result<CloudPolicyRefreshResponse, String> {
        let resp = self
            .http
            .get(format!("{}/v1/mesh/policy?device_id={device_id}", self.base_url))
            .bearer_auth(access_token)
            .send()
            .await
            .map_err(|e| format!("cloud policy refresh failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(format!("cloud policy refresh rejected ({status}): {text}"));
        }
        resp.json::<CloudPolicyRefreshResponse>()
            .await
            .map_err(|e| format!("invalid cloud policy JSON: {e}"))
    }

    pub async fn register_device(
        &self,
        access_token: &str,
        reg: &MeshDeviceRegistration,
    ) -> Result<MeshNodeSummary, String> {
        let resp = self
            .http
            .post(format!("{}/v1/mesh/devices/register", self.base_url))
            .bearer_auth(access_token)
            .json(reg)
            .send()
            .await
            .map_err(|e| format!("device register failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(format!("device register failed ({status}): {text}"));
        }
        resp.json::<MeshNodeSummary>()
            .await
            .map_err(|e| format!("invalid node summary JSON: {e}"))
    }

    pub async fn list_nodes(&self, access_token: &str) -> Result<Vec<MeshNodeSummary>, String> {
        let resp = self
            .http
            .get(format!("{}/v1/mesh/nodes", self.base_url))
            .bearer_auth(access_token)
            .send()
            .await
            .map_err(|e| format!("list mesh nodes failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(format!("list mesh nodes rejected ({status}): {text}"));
        }
        resp.json::<Vec<MeshNodeSummary>>()
            .await
            .map_err(|e| format!("invalid mesh node list: {e}"))
    }

    pub async fn open_relay_session(
        &self,
        access_token: &str,
        target_device_id: &str,
    ) -> Result<RelaySessionTicket, String> {
        self.open_relay_session_with_node(access_token, target_device_id, None)
            .await
    }

    pub async fn open_relay_session_with_node(
        &self,
        access_token: &str,
        target_device_id: &str,
        preferred_relay_node_id: Option<&str>,
    ) -> Result<RelaySessionTicket, String> {
        let resp = self
            .http
            .post(format!("{}/v1/mesh/relay/session", self.base_url))
            .bearer_auth(access_token)
            .json(&RelaySessionRequest {
                target_device_id: target_device_id.to_owned(),
                preferred_relay_node_id: preferred_relay_node_id.map(str::to_owned),
            })
            .send()
            .await
            .map_err(|e| format!("open relay session failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(format!("open relay session rejected ({status}): {text}"));
        }
        resp.json::<RelaySessionTicket>()
            .await
            .map_err(|e| format!("invalid relay session ticket: {e}"))
    }

    /// Queries `KuKu Cloud` `/v1/rendezvous/whoami` to discover this host/controller's observed public WAN IP.
    pub async fn whoami(&self) -> Result<String, String> {
        #[derive(Deserialize)]
        struct WhoAmIBody {
            #[serde(default)]
            observed_ip: String,
        }
        let resp = self
            .http
            .get(format!("{}/v1/rendezvous/whoami", self.base_url))
            .send()
            .await
            .map_err(|e| format!("whoami request failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("whoami status {}", resp.status()));
        }
        let body = resp
            .json::<WhoAmIBody>()
            .await
            .map_err(|e| format!("invalid whoami JSON: {e}"))?;
        let clean = body.observed_ip.trim().to_owned();
        if clean.is_empty() {
            return Err("empty observed_ip".into());
        }
        Ok(clean)
    }

    pub async fn fetch_authority_pubkey(&self) -> Result<String, String> {
        let resp = self
            .http
            .get(format!("{}/v1/mesh/authority-pubkey", self.base_url))
            .send()
            .await
            .map_err(|e| format!("fetch authority pubkey failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("authority pubkey status {}", resp.status()));
        }
        let body: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
        body["authority_pubkey_hex"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| "missing authority_pubkey_hex".into())
    }

    /// Lists Official Managed Relay Nodes and verifies every node's Ed25519 certificate
    /// locally against `authority_pubkey_hex` so forged/unsigned nodes are rejected client-side.
    pub async fn list_official_relay_nodes(
        &self,
        access_token: &str,
    ) -> Result<(String, Vec<OfficialRelayNodeCert>), String> {
        #[derive(Deserialize)]
        struct RelayNodesBody {
            authority_pubkey_hex: String,
            nodes: Vec<OfficialRelayNodeCert>,
        }
        let resp = self
            .http
            .get(format!("{}/v1/mesh/relay/nodes", self.base_url))
            .bearer_auth(access_token)
            .send()
            .await
            .map_err(|e| format!("list official relay nodes failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("list official relay nodes status {}", resp.status()));
        }
        let parsed = resp
            .json::<RelayNodesBody>()
            .await
            .map_err(|e| format!("invalid official relay list: {e}"))?;
        let now = now_epoch_ms();
        let verified = parsed
            .nodes
            .into_iter()
            .filter(|cert| cert.verify_with_authority_pubkey(&parsed.authority_pubkey_hex, now).is_ok())
            .collect();
        Ok((parsed.authority_pubkey_hex, verified))
    }

    /// Asks `KuKu Cloud` `/v1/signal` to forward `SignalEnvelope::EphemeralSelfHostedBridge`
    /// purely in RAM to `target_device_id`. Cloud never persists `relay_ws_url` or `host_token`.
    #[allow(clippy::too_many_arguments)]
    pub async fn bridge_via_self_hosted_signal(
        &self,
        access_token: &str,
        self_device_id: &str,
        self_device_name: &str,
        self_os: &str,
        target_device_id: &str,
        session_id: &str,
        relay_ws_url: &str,
        host_token: &str,
    ) -> Result<(), String> {
        let sig_url = http_base_to_ws_signal(&self.base_url);
        let (mut stream, _) = client_ws_connect(&sig_url, "/v1/signal")
            .await
            .map_err(|e| format!("signal connect failed: {e}"))?;
        let reg = serde_json::to_string(&SignalEnvelope::RegisterDevice {
            access_token: access_token.to_owned(),
            registration: MeshDeviceRegistration {
                device_id: self_device_id.to_owned(),
                display_name: self_device_name.to_owned(),
                os_platform: self_os.to_owned(),
                node_kind: RemoteNodeKind::MacOsDesktop,
                apk_flavor: None,
                public_key_hex: String::new(),
                krp_port: 0,
                lan_addrs: vec![],
                wan_addrs: vec![],
                requires_pin: false,
                targets: vec![],
            },
        })
        .map_err(|e| e.to_string())?;
        write_ws_frame(&mut stream, 0x1, reg.as_bytes(), true)
            .await
            .map_err(|e| e.to_string())?;
        let mut tmp = [0u8; 4096];
        let _ = tokio::time::timeout(Duration::from_millis(800), stream.read(&mut tmp)).await;

        let bridge = serde_json::to_string(&SignalEnvelope::EphemeralSelfHostedBridge {
            target_device_id: target_device_id.to_owned(),
            session_id: session_id.to_owned(),
            relay_ws_url: relay_ws_url.to_owned(),
            host_token: host_token.to_owned(),
        })
        .map_err(|e| e.to_string())?;
        write_ws_frame(&mut stream, 0x1, bridge.as_bytes(), true)
            .await
            .map_err(|e| e.to_string())?;
        let _ = write_ws_frame(&mut stream, 0x8, &[], true).await;
        Ok(())
    }

    /// Sends a RustDesk `hbbs`-inspired `PunchHoleRequest` to retrieve host LAN + WAN addresses
    /// for same-account direct P2P traversal before falling back to Relay.
    pub async fn request_punch_hole_addrs(
        &self,
        access_token: &str,
        self_device_id: &str,
        self_device_name: &str,
        self_os: &str,
        target_device_id: &str,
        controller_addrs: Vec<String>,
    ) -> Result<Vec<String>, String> {
        let sig_url = http_base_to_ws_signal(&self.base_url);
        let (mut stream, mut rx_buf) = client_ws_connect(&sig_url, "/v1/signal")
            .await
            .map_err(|e| format!("signal connect failed: {e}"))?;
        let reg = serde_json::to_string(&SignalEnvelope::RegisterDevice {
            access_token: access_token.to_owned(),
            registration: MeshDeviceRegistration {
                device_id: self_device_id.to_owned(),
                display_name: self_device_name.to_owned(),
                os_platform: self_os.to_owned(),
                node_kind: RemoteNodeKind::MacOsDesktop,
                apk_flavor: None,
                public_key_hex: String::new(),
                krp_port: 0,
                lan_addrs: vec![],
                wan_addrs: vec![],
                requires_pin: false,
                targets: vec![],
            },
        })
        .map_err(|e| e.to_string())?;
        write_ws_frame(&mut stream, 0x1, reg.as_bytes(), true)
            .await
            .map_err(|e| e.to_string())?;

        let punch = serde_json::to_string(&SignalEnvelope::PunchHoleRequest {
            target_device_id: target_device_id.to_owned(),
            session_id: uuid::Uuid::new_v4().to_string(),
            controller_addrs,
        })
        .map_err(|e| e.to_string())?;
        write_ws_frame(&mut stream, 0x1, punch.as_bytes(), true)
            .await
            .map_err(|e| e.to_string())?;

        let mut chunk = [0u8; 4096];
        let res = tokio::time::timeout(Duration::from_millis(600), async {
            loop {
                while let Some(frame) = try_pop_ws_frame(&mut rx_buf).map_err(|e| e.to_string())? {
                    if let WsFrame::Text(t) = frame {
                        if let Ok(env) = serde_json::from_str::<SignalEnvelope>(&t) {
                            match env {
                                SignalEnvelope::PunchHoleReady { host_addrs, .. } => {
                                    return Ok::<Vec<String>, String>(host_addrs);
                                }
                                SignalEnvelope::Error { message, .. } => {
                                    return Err(message);
                                }
                                _ => {}
                            }
                        }
                    }
                }
                let n = stream.read(&mut chunk).await.map_err(|e| e.to_string())?;
                if n == 0 {
                    return Ok(Vec::new());
                }
                rx_buf.extend_from_slice(&chunk[..n]);
            }
        })
        .await
        .unwrap_or_else(|_| Ok(Vec::new()));
        let _ = write_ws_frame(&mut stream, 0x8, &[], true).await;
        res
    }
}

async fn verify_self_hosted_pubkey_if_pinned(sh: &SelfHostedRelayNode) -> Result<(), String> {
    let Some(ref expected) = sh.server_pubkey_hex else {
        return Ok(());
    };
    let clean_expected = expected.trim().to_ascii_lowercase();
    if clean_expected.is_empty() {
        return Ok(());
    }
    let http_base = sh
        .ws_url
        .trim()
        .trim_end_matches('/')
        .replacen("wss://", "https://", 1)
        .replacen("ws://", "http://", 1);
    let resp = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
        .map_err(|e| e.to_string())?
        .get(format!("{http_base}/v1/rendezvous/whoami"))
        .send()
        .await
        .map_err(|e| format!("self-hosted relay pubkey check failed: {e}"))?;
    let body: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
    let got = body["node_pubkey_hex"]
        .as_str()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if got != clean_expected {
        return Err(format!(
            "self-hosted relay public key mismatch (expected {clean_expected}, got {got})"
        ));
    }
    Ok(())
}

/// Measures HTTP/HTTPS `/healthz` round-trip latency (ms) to a `kuku-relay` node (`ws://` or `wss://`).
pub async fn measure_relay_rtt_ms(ws_url: &str) -> Option<u32> {
    let trimmed = ws_url.trim().trim_end_matches('/');
    let http_base = if let Some(rest) = trimmed.strip_prefix("wss://") {
        format!("https://{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("ws://") {
        format!("http://{rest}")
    } else {
        format!("http://{trimmed}")
    };
    let cli = reqwest::Client::builder()
        .timeout(Duration::from_millis(900))
        .build()
        .ok()?;
    let t0 = std::time::Instant::now();
    let resp = cli.get(format!("{http_base}/healthz")).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    Some(t0.elapsed().as_millis().min(u32::MAX as u128) as u32)
}

/// Fetches all verified official relay nodes from `KuKu Cloud`, probes them concurrently, and
/// returns the lowest-latency (nearest) reachable node alongside its measured RTT in milliseconds.
pub async fn select_nearest_official_relay_node(
    cloud: &CloudClient,
    access_token: &str,
) -> Option<(OfficialRelayNodeCert, u32)> {
    let (_auth, certs) = cloud.list_official_relay_nodes(access_token).await.ok()?;
    if certs.is_empty() {
        return None;
    }
    let mut probes = tokio::task::JoinSet::new();
    for cert in certs {
        probes.spawn(async move {
            let rtt = measure_relay_rtt_ms(&cert.ws_url).await?;
            Some((cert, rtt))
        });
    }
    let mut best: Option<(OfficialRelayNodeCert, u32)> = None;
    while let Some(res) = probes.join_next().await {
        if let Ok(Some((cert, rtt))) = res {
            if best.as_ref().is_none_or(|(_, b_rtt)| rtt < *b_rtt) {
                best = Some((cert, rtt));
            }
        }
    }
    best
}

/// Connects to a target `MeshNodeSummary` using strict same-account isolation & RustDesk-style P2P priority:
/// 0. Rejects cross-account targets (`self_user_id != Some(node.user_id)`).
/// 1. Concurrent P2P / LAN + WAN Hole-Punch direct TCP race -> `TransportPathKind::DirectP2p` (`0 B` relay).
/// 2. Customer Self-Hosted `kuku-relay` (optional Ed25519 keypin verified) -> `TransportPathKind::SelfHostedRelay`.
/// 3. Nearest (lowest-RTT) Official Managed Rust `kuku-relay` / Cloud Relay -> `TransportPathKind::OfficialRelay`.
#[allow(clippy::too_many_arguments)]
pub async fn smart_connect_mesh_node(
    cloud: Option<&CloudClient>,
    access_token: Option<&str>,
    self_user_id: Option<&str>,
    self_device_id: &str,
    self_device_name: &str,
    self_os: &str,
    node: &MeshNodeSummary,
    security_pin: Option<String>,
    preferred_self_hosted: Option<&SelfHostedRelayNode>,
    preferred_official_node_id: Option<&str>,
) -> Result<(Arc<crate::client::KrpRemoteClient>, TransportPathKind), String> {
    if let Some(caller_uid) = self_user_id {
        if !node.user_id.is_empty() && caller_uid != node.user_id {
            return Err(
                "cross-account control is disabled: target device belongs to another KuKu account"
                    .into(),
            );
        }
    }

    // 1. Collect all LAN + WAN + PunchHole direct candidates concurrently (fastest path without relay!)
    let mut direct_addrs: Vec<String> = Vec::new();
    for a in node.lan_addrs.iter().chain(node.wan_addrs.iter()) {
        if !a.is_empty() && !a.ends_with(":0") && !direct_addrs.contains(a) {
            direct_addrs.push(a.clone());
        }
    }
    if let (Some(c), Some(tok)) = (cloud, access_token.filter(|s| !s.trim().is_empty())) {
        let controller_addrs = match tokio::time::timeout(Duration::from_millis(450), c.whoami()).await {
            Ok(Ok(ip)) => vec![format!("{ip}:0")],
            _ => Vec::new(),
        };
        if let Ok(extra) = c
            .request_punch_hole_addrs(
                tok,
                self_device_id,
                self_device_name,
                self_os,
                &node.device_id,
                controller_addrs,
            )
            .await
        {
            for a in extra {
                if !a.is_empty() && !a.ends_with(":0") && !direct_addrs.contains(&a) {
                    direct_addrs.push(a);
                }
            }
        }
    }

    if !direct_addrs.is_empty() {
        let mut set = tokio::task::JoinSet::new();
        for addr in direct_addrs {
            let cname = self_device_name.to_owned();
            let cos = self_os.to_owned();
            let pin_c = security_pin.clone();
            let tok_c = access_token.map(str::to_owned);
            let uid_c = self_user_id.map(str::to_owned);
            set.spawn(async move {
                tokio::time::timeout(
                    Duration::from_millis(900),
                    crate::client::KrpRemoteClient::connect_with_account(
                        &addr, &cname, &cos, pin_c, tok_c, uid_c,
                    ),
                )
                .await
            });
        }
        while let Some(res) = set.join_next().await {
            if let Ok(Ok(Ok(client))) = res {
                set.abort_all();
                return Ok((client, TransportPathKind::DirectP2p));
            }
        }
    }

    // 2. Customer Self-Hosted Relay fallback (optional Ed25519 pubkey pinning)
    if let Some(sh) = preferred_self_hosted {
        verify_self_hosted_pubkey_if_pinned(sh).await?;
        let session_id = uuid::Uuid::new_v4().to_string();
        let relay_ws_url = format!("{}/v1/relay/{session_id}", sh.ws_url.trim_end_matches('/'));
        let room_token = sh
            .access_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("selfhosted")
            .to_owned();
        if let (Some(c), Some(tok)) = (cloud, access_token.filter(|s| !s.trim().is_empty())) {
            let _ = c
                .bridge_via_self_hosted_signal(
                    tok,
                    self_device_id,
                    self_device_name,
                    self_os,
                    &node.device_id,
                    &session_id,
                    &relay_ws_url,
                    &room_token,
                )
                .await;
        }
        let ctrl_url = format!("{relay_ws_url}?role=controller&token={room_token}");
        let client = crate::client::KrpRemoteClient::connect_via_relay_with_account(
            &ctrl_url,
            TransportPathKind::SelfHostedRelay,
            self_device_name,
            self_os,
            security_pin,
            access_token.map(str::to_owned),
            self_user_id.map(str::to_owned),
        )
        .await?;
        return Ok((client, TransportPathKind::SelfHostedRelay));
    }

    // 3. Nearest Official Managed Rust Relay / Cloud Relay fallback (auto latency-probed)
    let (Some(c), Some(tok)) = (cloud, access_token.filter(|s| !s.trim().is_empty())) else {
        return Err("direct P2P unreachable and no Cloud session or self-hosted relay configured".into());
    };
    let auto_nearest_id: Option<String> = match preferred_official_node_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(explicit) => Some(explicit.to_owned()),
        None => select_nearest_official_relay_node(c, tok)
            .await
            .map(|(cert, _rtt)| cert.node_id),
    };
    let ticket = c
        .open_relay_session_with_node(tok, &node.device_id, auto_nearest_id.as_deref())
        .await?;
    let client = crate::client::KrpRemoteClient::connect_via_relay_with_account(
        &ticket.controller_ws_url(),
        TransportPathKind::OfficialRelay,
        self_device_name,
        self_os,
        security_pin,
        Some(tok.to_owned()),
        self_user_id.map(str::to_owned),
    )
    .await?;
    Ok((client, TransportPathKind::OfficialRelay))
}

/// Live runtime handle returned by [`spawn_cloud_mesh_agent`].
pub struct CloudMeshHandle {
    pub nodes: Arc<RwLock<Vec<MeshNodeSummary>>>,
    pub policy: Arc<RwLock<EntitlementPolicy>>,
    pub connected: Arc<std::sync::atomic::AtomicBool>,
    shutdown_tx: watch::Sender<bool>,
}

impl CloudMeshHandle {
    pub fn snapshot_nodes(&self) -> Vec<MeshNodeSummary> {
        self.nodes.read().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn current_policy(&self) -> EntitlementPolicy {
        self.policy.read().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn is_online(&self) -> bool {
        self.connected.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Connects a local host (`KuKuVM` or Android Agent) or controller to `KuKu Cloud` `/v1/signal`:
/// - Registers device capabilities & LAN addresses,
/// - Keeps live node directory and `EntitlementPolicy` synchronized,
/// - Automatically dials reverse Relay tunnels when `SignalEnvelope::RelayOpen` arrives.
pub fn spawn_cloud_mesh_agent(
    cloud_base_url: String,
    access_token: String,
    registration: MeshDeviceRegistration,
    initial_policy: EntitlementPolicy,
    host_backend: Option<Arc<dyn RemoteHostBackend>>,
) -> CloudMeshHandle {
    let nodes = Arc::new(RwLock::new(Vec::new()));
    let policy = Arc::new(RwLock::new(initial_policy));
    let connected = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let nodes_task = Arc::clone(&nodes);
    let policy_task = Arc::clone(&policy);
    let connected_task = Arc::clone(&connected);

    crate::spawn_detached("kuku-cloud-signal", async move {
        let ws_url = http_base_to_ws_signal(&cloud_base_url);
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            if let Ok((stream, mut rx_buf)) = client_ws_connect(&ws_url, "/v1/signal").await {
                let (mut reader, mut writer) = stream.into_split();
                let mut reg_now = registration.clone();
                if let Some(ref b) = host_backend {
                    reg_now.targets = b.list_targets();
                    reg_now.requires_pin = b.requires_pin();
                }
                if reg_now.krp_port > 0 {
                    if let Ok(Ok(pub_ip)) = tokio::time::timeout(
                        Duration::from_millis(800),
                        CloudClient::new(&cloud_base_url).whoami(),
                    )
                    .await
                    {
                        let cand = format!("{pub_ip}:{}", reg_now.krp_port);
                        if !reg_now.wan_addrs.contains(&cand) {
                            reg_now.wan_addrs.push(cand);
                        }
                    }
                }
                let reg_msg = SignalEnvelope::RegisterDevice {
                    access_token: access_token.clone(),
                    registration: reg_now.clone(),
                };
                if let Ok(json) = serde_json::to_string(&reg_msg) {
                    if write_ws_frame(&mut writer, 0x1, json.as_bytes(), true)
                        .await
                        .is_err()
                    {
                        tokio::time::sleep(Duration::from_secs(2)).await;
                        continue;
                    }
                }

                let mut chunk = [0u8; 8192];
                let mut hb_interval = tokio::time::interval(Duration::from_secs(10));
                hb_interval.tick().await;

                loop {
                    while let Ok(Some(ws_frame)) = try_pop_ws_frame(&mut rx_buf) {
                        match ws_frame {
                            WsFrame::Close => {
                                connected_task.store(false, std::sync::atomic::Ordering::SeqCst);
                                break;
                            }
                            WsFrame::Ping(p) => {
                                let _ = write_ws_frame(&mut writer, 0xA, &p, true).await;
                            }
                            WsFrame::Text(txt) => {
                                if let Ok(env) = serde_json::from_str::<SignalEnvelope>(&txt) {
                                    match env {
                                        SignalEnvelope::Registered { policy: p, nodes: n, .. } => {
                                            connected_task.store(true, std::sync::atomic::Ordering::SeqCst);
                                            if let Ok(mut pg) = policy_task.write() {
                                                *pg = p;
                                            }
                                            if let Ok(mut ng) = nodes_task.write() {
                                                *ng = n;
                                            }
                                        }
                                        SignalEnvelope::DirectorySnapshot { nodes: n } => {
                                            if let Ok(mut ng) = nodes_task.write() {
                                                *ng = n;
                                            }
                                        }
                                        SignalEnvelope::PolicyUpdated { policy: p } => {
                                            if let Ok(mut pg) = policy_task.write() {
                                                *pg = p;
                                            }
                                        }
                                        SignalEnvelope::RelayOpen {
                                            relay_ws_url,
                                            host_token,
                                            policy: session_policy,
                                            is_self_hosted,
                                            ..
                                        } => {
                                            if let Some(ref b) = host_backend {
                                                let sep = if relay_ws_url.contains('?') { '&' } else { '?' };
                                                let host_url = format!("{relay_ws_url}{sep}role=host&token={host_token}");
                                                let backend_clone = Arc::clone(b);
                                                let effective_policy = if is_self_hosted {
                                                    None
                                                } else {
                                                    Some(session_policy)
                                                };
                                                tokio::spawn(async move {
                                                    let _ = connect_host_to_relay_ws(
                                                        &host_url,
                                                        backend_clone,
                                                        effective_policy,
                                                    )
                                                    .await;
                                                });
                                            }
                                        }
                                        SignalEnvelope::PunchHoleOffer { peer_addrs, .. } => {
                                            // RustDesk `hbbs`-style host NAT pinhole opening probe
                                            for addr_str in peer_addrs {
                                                if let Ok(sock_addr) = addr_str.parse::<std::net::SocketAddr>() {
                                                    if sock_addr.port() == 0 {
                                                        continue;
                                                    }
                                                    tokio::spawn(async move {
                                                        if let Ok(udp) = tokio::net::UdpSocket::bind("0.0.0.0:0").await {
                                                            let _ = udp.send_to(b"KUKU_PUNCH_V1", sock_addr).await;
                                                        }
                                                        let _ = tokio::time::timeout(
                                                            Duration::from_millis(450),
                                                            tokio::net::TcpStream::connect(sock_addr),
                                                        )
                                                        .await;
                                                    });
                                                }
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                            }
                            _ => {}
                        }
                    }

                    tokio::select! {
                        biased;
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() {
                                let _ = write_ws_frame(&mut writer, 0x8, &[], true).await;
                                connected_task.store(false, std::sync::atomic::Ordering::SeqCst);
                                return;
                            }
                        }
                        _ = hb_interval.tick() => {
                            let targets = host_backend
                                .as_ref()
                                .map(|b| b.list_targets())
                                .unwrap_or_default();
                            let hb = SignalEnvelope::Heartbeat {
                                device_id: reg_now.device_id.clone(),
                                targets,
                            };
                            if let Ok(json) = serde_json::to_string(&hb) {
                                if write_ws_frame(&mut writer, 0x1, json.as_bytes(), true).await.is_err() {
                                    connected_task.store(false, std::sync::atomic::Ordering::SeqCst);
                                    break;
                                }
                            }
                        }
                        read_res = reader.read(&mut chunk) => {
                            match read_res {
                                Ok(0) | Err(_) => {
                                    connected_task.store(false, std::sync::atomic::Ordering::SeqCst);
                                    break;
                                }
                                Ok(n) => rx_buf.extend_from_slice(&chunk[..n]),
                            }
                        }
                    }
                }
            }

            if *shutdown_rx.borrow() {
                break;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    });

    CloudMeshHandle {
        nodes,
        policy,
        connected,
        shutdown_tx,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limiter_enforces_narrowed_relay_quota() {
        let mut limiter = RelayRateLimiter::from_kbps(1_500);
        // Drain the burst (~93.75 KB)
        let _ = limiter.consume(120 * 1024);
        let delay = limiter.consume(30 * 1024);
        assert!(
            delay > Duration::from_millis(100),
            "sending past 1500 kbps burst must pace outbound packets, got {delay:?}"
        );
    }

    #[test]
    fn converts_http_url_to_ws_signal() {
        assert_eq!(
            http_base_to_ws_signal("http://127.0.0.1:17680/"),
            "ws://127.0.0.1:17680/v1/signal"
        );
        assert_eq!(
            http_base_to_ws_signal("https://cloud.kukuvm.com"),
            "wss://cloud.kukuvm.com/v1/signal"
        );
    }

    #[test]
    fn self_hosted_relays_persist_locally_without_cloud_sync() {
        let dir = std::env::temp_dir().join(format!("kuku-sh-test-{}", uuid::Uuid::new_v4()));
        let sample = vec![SelfHostedRelayNode {
            id: "home-nas".into(),
            name: "Home NAS Relay".into(),
            ws_url: "ws://192.168.1.50:17690".into(),
            access_token: Some("my-secret".into()),
            server_pubkey_hex: None,
        }];
        save_self_hosted_relays(&dir, &sample).unwrap();
        let loaded = load_self_hosted_relays(&dir);
        assert_eq!(loaded, sample);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn standby_self_hosted_persists_locally_and_clears() {
        let dir = std::env::temp_dir().join(format!("kuku-standby-sh-{}", uuid::Uuid::new_v4()));
        let cfg = StandbySelfHostedConfig {
            ws_url: "ws://192.168.1.99:17690".into(),
            room_id: "mac-home-room".into(),
            access_token: Some("room-secret".into()),
        };
        save_standby_self_hosted(&dir, &cfg).unwrap();
        assert_eq!(load_standby_self_hosted(&dir), Some(cfg));
        clear_standby_self_hosted(&dir);
        assert_eq!(load_standby_self_hosted(&dir), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn smart_connect_prefers_p2p_direct_before_relays() {
        use std::path::PathBuf;
        use std::sync::Mutex;
        use kuku_proto::{RemoteTargetSummary, TargetCapabilities};
        struct DummyHost {
            packets: Arc<Mutex<Vec<kuku_proto::KrpInputPacket>>>,
            owner_uid: Option<String>,
        }
        impl RemoteHostBackend for DummyHost {
            fn host_identity(&self) -> (String, String, String) {
                ("h-1".into(), "Local Mac".into(), "macos".into())
            }
            fn requires_pin(&self) -> bool { false }
            fn verify_pin(&self, _: Option<&str>) -> bool { true }
            fn bound_account_user_id(&self) -> Option<String> { self.owner_uid.clone() }
            fn staging_dir(&self) -> PathBuf { std::env::temp_dir() }
            fn list_targets(&self) -> Vec<RemoteTargetSummary> {
                vec![RemoteTargetSummary {
                    id: "vm-01".into(),
                    name: "VM".into(),
                    status: "running".into(),
                    resolution: (1280, 720),
                    refresh_rate: 60,
                    android_api: Some(34),
                    capabilities: TargetCapabilities::for_kukuvm_instance(false, 60),
                    battery_percent: None,
                }]
            }
            fn start_target(&self, _: &str) -> Result<(), String> { Ok(()) }
            fn stop_target(&self, _: &str) -> Result<(), String> { Ok(()) }
            fn clone_target(&self, _: &str, _: Option<&str>) -> Result<String, String> { Ok("vm-02".into()) }
            fn list_apps(&self, _: &str) -> Result<Vec<kuku_proto::RemoteAppEntry>, String> { Ok(vec![]) }
            fn launch_app(&self, _: &str, _: &str, _: bool, _: Option<&str>) -> Result<String, String> { Ok("ok".into()) }
            fn install_staged_package(&self, _: &str, _: &Path, _: bool) -> Result<(Option<String>, String), String> { Ok((None, "ok".into())) }
            fn latest_frame_seq(&self, _: &str) -> Option<u32> { Some(1) }
            fn latest_rgba_frame(&self, _: &str) -> Option<(u32, u32, u32, u16, Arc<Vec<u8>>)> { None }
            fn dispatch_input(&self, _: &str, pkt: kuku_proto::KrpInputPacket) -> Result<(), String> {
                self.packets.lock().unwrap().push(pkt);
                Ok(())
            }
        }

        let pkts = Arc::new(Mutex::new(Vec::new()));
        let (shut_tx, shut_rx) = watch::channel(false);
        let bound_port = crate::server::spawn_krp_host_server(
            "127.0.0.1:0",
            Arc::new(DummyHost {
                packets: Arc::clone(&pkts),
                owner_uid: Some("u-1".into()),
            }),
            shut_rx,
        )
        .unwrap();
        let node = MeshNodeSummary {
            device_id: "h-1".into(),
            user_id: "u-1".into(),
            display_name: "Local Mac".into(),
            os_platform: "macos".into(),
            node_kind: RemoteNodeKind::KukuVmInstance,
            apk_flavor: None,
            online: true,
            krp_port: bound_port,
            // Include one dead port AND the real local port -> P2P race picks real port
            lan_addrs: vec!["127.0.0.1:9".into(), format!("127.0.0.1:{bound_port}")],
            wan_addrs: vec![],
            requires_pin: false,
            targets: vec![],
            last_seen_ms: 0,
        };
        let bogus_sh = SelfHostedRelayNode {
            id: "unused".into(),
            name: "Should Not Be Used".into(),
            ws_url: "ws://127.0.0.1:9".into(),
            access_token: None,
            server_pubkey_hex: None,
        };
        // Cross-account caller u-attacker MUST be rejected!
        let cross_err = smart_connect_mesh_node(
            None,
            None,
            Some("u-attacker"),
            "ctrl-bad",
            "Tester",
            "macos",
            &node,
            None,
            Some(&bogus_sh),
            None,
        )
        .await
        .err()
        .unwrap();
        assert!(cross_err.contains("cross-account"));

        // Direct TCP handshake from mismatched account MUST also be rejected on host!
        let direct_cross_err = crate::client::KrpRemoteClient::connect_with_account(
            &format!("127.0.0.1:{bound_port}"),
            "Attacker",
            "macos",
            None,
            None,
            Some("u-attacker".into()),
        )
        .await
        .err()
        .unwrap();
        assert!(direct_cross_err.contains("cross-account"));

        // Matching owner u-1 succeeds via Direct P2P!
        let (client, kind) = smart_connect_mesh_node(
            None,
            None,
            Some("u-1"),
            "ctrl-1",
            "Tester",
            "macos",
            &node,
            None,
            Some(&bogus_sh),
            None,
        )
        .await
        .unwrap();
        assert_eq!(kind, TransportPathKind::DirectP2p);
        assert_eq!(client.transport_kind, TransportPathKind::DirectP2p);
        assert!(!client.via_relay);
        client.subscribe_stream("vm-01", 60).await.unwrap();
        client.send_hid_key(0x28, true).unwrap();
        client.send_text_commit("Hello KuKu").unwrap();
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(pkts.lock().unwrap().len(), 2);
        client.disconnect();
        let _ = shut_tx.send(true);
    }

    #[tokio::test]
    async fn measure_relay_rtt_probes_live_healthz_and_rejects_unreachable() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = tokio::io::AsyncReadExt::read(&mut s, &mut buf).await;
                    let _ = tokio::io::AsyncWriteExt::write_all(
                        &mut s,
                        b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}",
                    )
                    .await;
                });
            }
        });
        let rtt = measure_relay_rtt_ms(&format!("ws://127.0.0.1:{port}")).await;
        assert!(rtt.is_some(), "live relay /healthz probe should succeed");
        let dead = measure_relay_rtt_ms("ws://127.0.0.1:9").await;
        assert!(dead.is_none(), "unreachable relay port must return None");
        srv.abort();
    }
}
