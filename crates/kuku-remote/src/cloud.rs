//! `KuKu Cloud` Mesh Client, 7-Day Offline `DeviceMeshLease` Cache, WSS Signaling & Token-Bucket
//! Rate Limiter (`docs/08` §5.1 & §8.1–§8.2).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use kuku_proto::{
    AndroidApkFlavor, CloudChangePasswordRequest, CloudDeleteAccountRequest,
    CloudFeedbackLookupRequest, CloudFeedbackLookupTicket, CloudFeedbackStatusItem,
    CloudFeedbackSubmitRequest, CloudFeedbackSubmitResponse, CloudForgotPasswordRequest,
    CloudForgotPasswordResponse, CloudLoginRequest, CloudLoginResponse, CloudPolicyRefreshResponse,
    CloudQrConfirmRequest, CloudQrCreateRequest, CloudQrCreateResponse, CloudQrStatusResponse,
    CloudRefreshRequest, CloudRegisterRequest, CloudRemoteDeviceSignOutRequest,
    CloudResetPasswordRequest, DeviceMeshLease, EntitlementPolicy, MeshDeviceRegistration,
    MeshNodeSummary, OfficialRelayNodeCert, PublicChangelogEntry, RelayNodeRttProbe,
    RelaySessionRequest,
    RelaySessionTicket, RemoteNodeKind, SelfHostedPeerAnnounce, SelfHostedPeersResponse,
    SelfHostedRelayNode, SignalEnvelope, TransportPathKind, derive_peer_code, percent_encode,
    private_node_scope_id, ws_to_http_base,
};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;
use tokio::sync::{mpsc, oneshot, watch};

use crate::server::{
    RemoteHostBackend, connect_host_to_relay_ws, connect_host_to_relay_ws_with_paired_notify,
};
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
    #[serde(default)]
    pub refresh_token: String,
    pub lease: DeviceMeshLease,
}

fn write_private_json_atomic<T: Serialize + ?Sized>(
    dir: &Path,
    filename: &str,
    value: &T,
) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let json = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    let tmp = dir.join(format!("{filename}.{}.tmp", uuid::Uuid::new_v4().simple()));
    let dst = dir.join(filename);
    fs::write(&tmp, json).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, &dst).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        e.to_string()
    })
}

pub fn save_cloud_session(dir: &Path, session: &PersistedCloudSession) -> Result<(), String> {
    write_private_json_atomic(dir, "cloud_session.json", session)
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
    write_private_json_atomic(dir, "self_hosted_relays.json", nodes)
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
    #[serde(default)]
    pub room_id: String,
    #[serde(default)]
    pub access_token: Option<String>,
}

pub fn save_standby_self_hosted(dir: &Path, cfg: &StandbySelfHostedConfig) -> Result<(), String> {
    write_private_json_atomic(dir, "standby_self_hosted.json", cfg)
}

pub fn load_standby_self_hosted(dir: &Path) -> Option<StandbySelfHostedConfig> {
    let raw = fs::read_to_string(dir.join("standby_self_hosted.json")).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn clear_standby_self_hosted(dir: &Path) {
    let _ = fs::remove_file(dir.join("standby_self_hosted.json"));
}

#[derive(Debug, Clone)]
pub struct PrivateNodeAnnounceMeta {
    pub node_kind: RemoteNodeKind,
    pub apk_flavor: Option<AndroidApkFlavor>,
    pub krp_port: u16,
}

impl Default for PrivateNodeAnnounceMeta {
    fn default() -> Self {
        Self {
            node_kind: RemoteNodeKind::KukuVmInstance,
            apk_flavor: None,
            krp_port: 0,
        }
    }
}

/// Validates reachability & access key against a RustDesk-style self-hosted `kuku-relay` node.
pub async fn probe_private_node_connection(
    ws_url: &str,
    access_token: Option<&str>,
) -> Result<(), String> {
    let clean_key = kuku_proto::validate_self_hosted_access_key(access_token)?;
    let http_base = ws_to_http_base(ws_url);
    let client = build_cloud_http_client(Duration::from_secs(4));
    let url = format!(
        "{http_base}/v1/self-hosted/peers?token={}",
        percent_encode(&clean_key)
    );
    let req = client
        .get(url)
        .timeout(Duration::from_secs(4))
        .header("x-kuku-relay-key", &clean_key);
    let resp = req
        .send()
        .await
        .map_err(|e| format!("无法连接自建私有节点 ({ws_url}): {e}"))?;
    if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
        return Err("自建私有节点密钥错误（Access Key 不匹配）".into());
    }
    if resp.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
        return Err("密钥错误尝试过于频繁，已被节点临时限流，请稍后再试".into());
    }
    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        return Err(CloudClient::extract_err_message(status, &text));
    }
    Ok(())
}

static PRIVATE_PEERS_CACHE: OnceLock<RwLock<HashMap<(String, String), (Vec<MeshNodeSummary>, Instant)>>> =
    OnceLock::new();

fn private_peers_cache_key(ws_url: &str, access_token: Option<&str>) -> (String, String) {
    (
        ws_url.trim().trim_end_matches('/').to_owned(),
        access_token.map(str::trim).unwrap_or("").to_owned(),
    )
}

/// Returns recently fetched Private Cloud peers from in-memory cache (`<= 30s`) for 0ms Peer ID routing.
pub fn cached_private_node_peers(
    ws_url: &str,
    access_token: Option<&str>,
) -> Option<Vec<MeshNodeSummary>> {
    let key = private_peers_cache_key(ws_url, access_token);
    PRIVATE_PEERS_CACHE
        .get_or_init(|| RwLock::new(HashMap::new()))
        .read()
        .ok()
        .and_then(|g| {
            g.get(&key)
                .filter(|(_, ts)| ts.elapsed() < Duration::from_secs(30))
                .map(|(list, _)| list.clone())
        })
}

/// Queries all online peers currently registered on a RustDesk-style self-hosted `kuku-relay` node
/// using only the node URL & shared Access Key (zero login required).
pub async fn list_private_node_peers(
    ws_url: &str,
    access_token: Option<&str>,
) -> Result<Vec<MeshNodeSummary>, String> {
    let clean_key = kuku_proto::validate_self_hosted_access_key(access_token)?;
    let http_base = ws_to_http_base(ws_url);
    let client = build_cloud_http_client(Duration::from_secs(5));
    let url = format!(
        "{http_base}/v1/self-hosted/peers?token={}",
        percent_encode(&clean_key)
    );
    let req = client
        .get(url)
        .timeout(Duration::from_secs(5))
        .header("x-kuku-relay-key", &clean_key);
    let resp = req
        .send()
        .await
        .map_err(|e| format!("private node peer list failed: {e}"))?;
    if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
        return Err("自建私有节点密钥错误（Access Key 不匹配）".into());
    }
    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        return Err(CloudClient::extract_err_message(status, &text));
    }
    let parsed = resp
        .json::<SelfHostedPeersResponse>()
        .await
        .map_err(|e| format!("invalid self-hosted peers payload: {e}"))?;
    let scope_id = private_node_scope_id(Some(&clean_key));
    let peers: Vec<MeshNodeSummary> = parsed
        .peers
        .into_iter()
        .map(|p| MeshNodeSummary {
            device_id: p.device_id,
            user_id: scope_id.clone(),
            display_name: p.display_name,
            os_platform: p.os_platform,
            node_kind: p.node_kind,
            apk_flavor: p.apk_flavor,
            online: p.online,
            krp_port: p.krp_port,
            lan_addrs: p.lan_addrs,
            wan_addrs: p.wan_addrs,
            requires_pin: p.requires_pin,
            targets: p.targets,
            last_seen_ms: p.last_seen_ms,
        })
        .collect();
    if let Ok(mut guard) = PRIVATE_PEERS_CACHE
        .get_or_init(|| RwLock::new(HashMap::new()))
        .write()
    {
        guard.insert(
            private_peers_cache_key(ws_url, access_token),
            (peers.clone(), Instant::now()),
        );
    }
    Ok(peers)
}

/// Keeps a host persistently standby on a customer self-hosted `kuku-relay` node AND periodically
/// announces its Peer ID & targets to `/v1/self-hosted/announce` without any login/account.
pub fn spawn_private_node_standby_worker(
    cfg: StandbySelfHostedConfig,
    meta: PrivateNodeAnnounceMeta,
    backend: Arc<dyn RemoteHostBackend>,
) -> watch::Sender<bool> {
    let (shut_tx, mut shut_rx) = watch::channel(false);
    let clean_ws = cfg.ws_url.trim().trim_end_matches('/').to_owned();
    let http_base = ws_to_http_base(&clean_ws);
    let (host_id, _, _) = backend.host_identity();
    let peer_code = derive_peer_code(&host_id);
    let clean_room = if cfg.room_id.trim().is_empty() {
        peer_code.clone()
    } else {
        cfg.room_id.trim().to_owned()
    };
    let Ok(ws_token) = kuku_proto::validate_self_hosted_access_key(cfg.access_token.as_deref()) else {
        tracing::warn!("refusing to start self-hosted standby worker without a valid Access Key");
        return shut_tx;
    };
    let clean_key = Some(ws_token.clone());

    // 1. Standby WebSocket relay listener on `{peer_code}` with warm standby replenishment:
    //    the instant a standby socket pairs with an incoming controller, immediately spawn the next
    //    pre-authenticated standby socket so rapid/multi-window connects never wait on cold pairing.
    let backend_ws = Arc::clone(&backend);
    let mut shut_rx_ws = shut_rx.clone();
    let ws_token_encoded = percent_encode(&ws_token);
    let slots = Arc::new(tokio::sync::Semaphore::new(24));
    crate::spawn_detached("kuku-self-hosted-standby", async move {
        let host_url = format!("{clean_ws}/v1/relay/{clean_room}?role=host&token={ws_token_encoded}");
        loop {
            if *shut_rx_ws.borrow() {
                break;
            }
            let permit = tokio::select! {
                _ = shut_rx_ws.changed() => {
                    break;
                }
                res = Arc::clone(&slots).acquire_owned() => match res {
                    Ok(p) => p,
                    Err(_) => break,
                }
            };
            let (paired_tx, paired_rx) = tokio::sync::oneshot::channel::<()>();
            let (done_tx, mut done_rx) = tokio::sync::oneshot::channel::<Result<(), String>>();
            let u = host_url.clone();
            let b = Arc::clone(&backend_ws);
            crate::spawn_detached("kuku-self-hosted-slot", async move {
                let _permit = permit;
                let res =
                    connect_host_to_relay_ws_with_paired_notify(&u, b, None, Some(paired_tx)).await;
                let _ = done_tx.send(res);
            });
            let mut retry_delay_ms = 0u64;
            tokio::select! {
                _ = shut_rx_ws.changed() => {
                    if *shut_rx_ws.borrow() {
                        break;
                    }
                }
                _ = paired_rx => {
                    // Paired and active: loop immediately without delay to keep a warm standby socket ready.
                }
                res = &mut done_rx => {
                    retry_delay_ms = if matches!(res, Ok(Ok(()))) { 50 } else { 180 };
                }
            }
            if *shut_rx_ws.borrow() {
                break;
            }
            if retry_delay_ms > 0 {
                tokio::select! {
                    _ = shut_rx_ws.changed() => break,
                    _ = tokio::time::sleep(Duration::from_millis(retry_delay_ms)) => {}
                }
            }
        }
    });

    // 2. Periodic zero-account presence announce to `/v1/self-hosted/announce`
    crate::spawn_detached("kuku-self-hosted-announce", async move {
        let client = build_cloud_http_client(Duration::from_secs(6));
        let mut iv = tokio::time::interval(Duration::from_secs(12));
        loop {
            tokio::select! {
                _ = shut_rx.changed() => {
                    if *shut_rx.borrow() {
                        break;
                    }
                }
                _ = iv.tick() => {
                    let (device_id, display_name, os_platform) = backend.host_identity();
                    let lan_addrs = if meta.krp_port > 0 {
                        crate::discovery::detect_local_lan_ips(meta.krp_port)
                    } else {
                        Vec::new()
                    };
                    let body = SelfHostedPeerAnnounce {
                        peer_code: derive_peer_code(&device_id),
                        device_id,
                        display_name,
                        os_platform,
                        node_kind: meta.node_kind,
                        apk_flavor: meta.apk_flavor,
                        krp_port: meta.krp_port,
                        lan_addrs,
                        requires_pin: backend.requires_pin(),
                        targets: backend.list_targets(),
                    };
                    let announce_url = match clean_key {
                        Some(ref k) => format!("{http_base}/v1/self-hosted/announce?token={}", percent_encode(k)),
                        None => format!("{http_base}/v1/self-hosted/announce"),
                    };
                    let mut req = client.post(announce_url).timeout(Duration::from_secs(6)).json(&body);
                    if let Some(ref k) = clean_key {
                        req = req.header("x-kuku-relay-key", k);
                    }
                    let _ = req.send().await;
                }
            }
        }
    });

    shut_tx
}

/// Keeps a host persistently standby on a customer self-hosted `kuku-relay-node` room
/// without requiring any `KuKu Cloud` account, signaling, or telemetry.
pub fn spawn_standby_self_hosted_relay(
    cfg: StandbySelfHostedConfig,
    backend: Arc<dyn RemoteHostBackend>,
) -> watch::Sender<bool> {
    spawn_private_node_standby_worker(cfg, PrivateNodeAnnounceMeta::default(), backend)
}

/// Directly pairs a controller with a host waiting on a customer's self-hosted relay room / Peer ID
/// (zero `KuKu Cloud` account required; unlimited bandwidth).
pub async fn connect_self_hosted_room(
    ws_url: &str,
    room_id: &str,
    access_token: Option<&str>,
    client_name: &str,
    client_platform: &str,
    security_pin: Option<String>,
) -> Result<Arc<crate::client::KrpRemoteClient>, String> {
    let clean_ws = kuku_proto::normalize_private_node_ws_url(ws_url)?;
    let clean_room = kuku_proto::normalize_peer_code(room_id);
    if clean_room.is_empty() {
        return Err("远端设备识别码 / 房间号不能为空".into());
    }
    let clean_key = kuku_proto::validate_self_hosted_access_key(access_token)?;
    let encoded_token = percent_encode(&clean_key);
    let ctrl_url = format!("{clean_ws}/v1/relay/{clean_room}?role=controller&token={encoded_token}");
    let scope_uid = private_node_scope_id(Some(&clean_key));
    crate::client::KrpRemoteClient::connect_via_relay_with_account(
        &ctrl_url,
        TransportPathKind::SelfHostedRelay,
        client_name,
        client_platform,
        security_pin,
        None,
        Some(scope_uid),
    )
    .await
}

/// Blocks SSRF against loopback, cloud-metadata (`169.254.0.0/16`), and (for Official Cloud tickets)
/// internal RFC1918 LAN addresses when connected to a public `KuKu Cloud` server.
fn is_ssrf_internal_ws_target(ws_url: &str, is_self_hosted: bool) -> bool {
    let trimmed = ws_url.trim();
    let without_scheme = trimmed
        .strip_prefix("wss://")
        .or_else(|| trimmed.strip_prefix("ws://"))
        .unwrap_or(trimmed);
    let authority = without_scheme.split(['/', '?']).next().unwrap_or("");
    let host = if let Some(after_bracket) = authority.strip_prefix('[') {
        after_bracket.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    }
    .trim()
    .to_ascii_lowercase();

    if host.is_empty() || host == "localhost" || host.ends_with(".localhost") || host == "0.0.0.0" {
        return true;
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        match ip {
            std::net::IpAddr::V4(v4) => {
                if v4.is_loopback() || v4.is_unspecified() || v4.is_link_local() || v4.is_multicast() {
                    return true;
                }
                if !is_self_hosted && v4.is_private() {
                    return true;
                }
            }
            std::net::IpAddr::V6(v6) => {
                if v6.is_loopback() || v6.is_unspecified() || v6.is_unicast_link_local() || v6.is_multicast() {
                    return true;
                }
                if !is_self_hosted && v6.is_unique_local() {
                    return true;
                }
            }
        }
    }
    false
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

static SHARED_HTTP_CLIENT: OnceLock<RwLock<reqwest::Client>> = OnceLock::new();
static DIRECT_HTTP_CLIENT: OnceLock<RwLock<reqwest::Client>> = OnceLock::new();
static PREFER_DIRECT_HTTP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static WHOAMI_CACHE: OnceLock<RwLock<Option<(String, String, Instant)>>> = OnceLock::new();
static NEAREST_RELAY_CACHE: OnceLock<
    RwLock<Option<(String, OfficialRelayNodeCert, u32, Instant)>>,
> = OnceLock::new();
static SELF_HOSTED_PUBKEY_CACHE: OnceLock<RwLock<Option<(String, String, Instant)>>> =
    OnceLock::new();

fn make_http_client_inner(bypass_proxy: bool) -> reqwest::Client {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .connect_timeout(Duration::from_millis(2600))
        .pool_max_idle_per_host(4)
        .pool_idle_timeout(Duration::from_secs(6))
        .tcp_nodelay(true)
        .user_agent("KuKuRemote/0.1.8");
    if bypass_proxy {
        builder = builder.no_proxy();
    }
    if let Ok(tls) = crate::ws::rustls_http_client_config() {
        builder = builder.tls_backend_preconfigured(tls);
    }
    builder.build().unwrap_or_else(|_| reqwest::Client::new())
}

fn make_fresh_http_client() -> reqwest::Client {
    make_http_client_inner(false)
}

fn make_fresh_direct_http_client() -> reqwest::Client {
    make_http_client_inner(true)
}

fn shared_http_client() -> reqwest::Client {
    let lock = SHARED_HTTP_CLIENT.get_or_init(|| RwLock::new(make_fresh_http_client()));
    lock.read()
        .map(|g| g.clone())
        .unwrap_or_else(|_| make_fresh_http_client())
}

fn direct_http_client() -> reqwest::Client {
    let lock = DIRECT_HTTP_CLIENT.get_or_init(|| RwLock::new(make_fresh_direct_http_client()));
    lock.read()
        .map(|g| g.clone())
        .unwrap_or_else(|_| make_fresh_direct_http_client())
}

fn build_cloud_http_client(_timeout: Duration) -> reqwest::Client {
    if PREFER_DIRECT_HTTP.load(std::sync::atomic::Ordering::Relaxed) {
        direct_http_client()
    } else {
        shared_http_client()
    }
}

/// Flushes pooled HTTP/TLS keep-alive sockets, stale `/v1/signal` brokers, and WAN IP / Relay RTT
/// caches immediately after an OS network switch (e.g. Android 5G <-> Wi-Fi roaming) so reconnect
/// attempts dial over the newly active interface without hanging on blackholed sockets.
pub fn reset_network_transports() {
    PREFER_DIRECT_HTTP.store(false, std::sync::atomic::Ordering::Relaxed);
    if let Some(lock) = SHARED_HTTP_CLIENT.get() {
        if let Ok(mut g) = lock.write() {
            *g = make_fresh_http_client();
        }
    }
    if let Some(lock) = DIRECT_HTTP_CLIENT.get() {
        if let Ok(mut g) = lock.write() {
            *g = make_fresh_direct_http_client();
        }
    }
    if let Some(w) = WHOAMI_CACHE.get() {
        if let Ok(mut g) = w.write() {
            *g = None;
        }
    }
    if let Some(n) = NEAREST_RELAY_CACHE.get() {
        if let Ok(mut g) = n.write() {
            *g = None;
        }
    }
    if let Some(ne) = NEAREST_RELAY_EMPTY_CACHE.get() {
        if let Ok(mut g) = ne.write() {
            *g = None;
        }
    }
    if let Some(rt) = RELAY_RTT_TABLE_CACHE.get() {
        if let Ok(mut g) = rt.write() {
            *g = None;
        }
    }
    if let Some(br) = ACTIVE_SIGNAL_BROKERS.get() {
        if let Ok(mut g) = br.write() {
            g.clear();
        }
    }
    crate::preflight::invalidate_udp_preflight_cache();
}

/// Async REST client talking to `services/kuku-cloud`.
#[derive(Clone)]
pub struct CloudClient {
    base_url: String,
    http: reqwest::Client,
    direct_http: reqwest::Client,
}

impl CloudClient {
    pub fn new(base_url: &str) -> Self {
        Self {
            base_url: base_url.trim().trim_end_matches('/').to_owned(),
            http: shared_http_client(),
            direct_http: direct_http_client(),
        }
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Executes `build_req` with automatic Windows/OS broken-proxy fallback:
    /// if the system-proxy client fails to connect or times out (e.g. closed Clash / v2rayN port
    /// left in Windows `Internet Settings`), immediately retries over `direct_http` (`no_proxy()`)
    /// and caches `PREFER_DIRECT_HTTP` so subsequent calls succeed in 0ms without proxy stalls.
    async fn send_resilient<F>(&self, build_req: F) -> Result<reqwest::Response, reqwest::Error>
    where
        F: Fn(&reqwest::Client) -> reqwest::RequestBuilder,
    {
        if PREFER_DIRECT_HTTP.load(std::sync::atomic::Ordering::Relaxed) {
            return match build_req(&self.direct_http).send().await {
                Ok(resp) => Ok(resp),
                Err(e) if e.is_connect() || e.is_timeout() => {
                    match build_req(&self.http).send().await {
                        Ok(resp) => {
                            PREFER_DIRECT_HTTP.store(false, std::sync::atomic::Ordering::Relaxed);
                            Ok(resp)
                        }
                        Err(_) => Err(e),
                    }
                }
                Err(e) => Err(e),
            };
        }
        match build_req(&self.http).send().await {
            Ok(resp) => Ok(resp),
            Err(e) if e.is_connect() || e.is_timeout() => {
                match build_req(&self.direct_http).send().await {
                    Ok(resp) => {
                        PREFER_DIRECT_HTTP.store(true, std::sync::atomic::Ordering::Relaxed);
                        Ok(resp)
                    }
                    Err(_) => Err(e),
                }
            }
            Err(e) => Err(e),
        }
    }

    fn extract_err_message(status: reqwest::StatusCode, text: &str) -> String {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(text) {
            if let Some(m) = v.get("error").or_else(|| v.get("message")).and_then(|s| s.as_str()) {
                if !m.trim().is_empty() {
                    return m.to_owned();
                }
            }
        }
        if text.trim().is_empty() {
            format!("HTTP {status}")
        } else {
            format!("HTTP {status}: {text}")
        }
    }

    pub async fn register(&self, req: &CloudRegisterRequest) -> Result<CloudLoginResponse, String> {
        let url = format!("{}/v1/auth/register", self.base_url);
        let resp = self
            .send_resilient(|c| c.post(&url).json(req))
            .await
            .map_err(|e| format!("cloud register request failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::extract_err_message(status, &text));
        }
        resp.json::<CloudLoginResponse>()
            .await
            .map_err(|e| format!("invalid cloud register response: {e}"))
    }

    pub async fn login(&self, req: &CloudLoginRequest) -> Result<CloudLoginResponse, String> {
        let url = format!("{}/v1/auth/login", self.base_url);
        let resp = self
            .send_resilient(|c| c.post(&url).json(req))
            .await
            .map_err(|e| format!("cloud login request failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::extract_err_message(status, &text));
        }
        resp.json::<CloudLoginResponse>()
            .await
            .map_err(|e| format!("invalid cloud login response: {e}"))
    }

    pub async fn refresh_session(
        &self,
        refresh_token: &str,
        device_id: &str,
    ) -> Result<CloudLoginResponse, String> {
        let url = format!("{}/v1/auth/refresh", self.base_url);
        let body = CloudRefreshRequest {
            refresh_token: refresh_token.to_owned(),
            device_id: device_id.to_owned(),
        };
        let resp = self
            .send_resilient(|c| c.post(&url).json(&body))
            .await
            .map_err(|e| format!("cloud session refresh failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::extract_err_message(status, &text));
        }
        resp.json::<CloudLoginResponse>()
            .await
            .map_err(|e| format!("invalid cloud refresh response: {e}"))
    }

    pub async fn logout(&self, access_token: &str, refresh_token: Option<&str>) -> Result<(), String> {
        let resp = self
            .http
            .post(format!("{}/v1/auth/logout", self.base_url))
            .bearer_auth(access_token)
            .json(&serde_json::json!({ "refresh_token": refresh_token.unwrap_or("") }))
            .send()
            .await
            .map_err(|e| format!("cloud logout failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::extract_err_message(status, &text));
        }
        Ok(())
    }

    pub async fn change_password(
        &self,
        access_token: &str,
        current_password: &str,
        new_password: &str,
    ) -> Result<(), String> {
        let resp = self
            .http
            .post(format!("{}/v1/auth/change-password", self.base_url))
            .bearer_auth(access_token)
            .json(&CloudChangePasswordRequest {
                current_password: current_password.to_owned(),
                new_password: new_password.to_owned(),
            })
            .send()
            .await
            .map_err(|e| format!("change password failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::extract_err_message(status, &text));
        }
        Ok(())
    }

    pub async fn request_password_reset(
        &self,
        email: &str,
        locale: &str,
    ) -> Result<CloudForgotPasswordResponse, String> {
        let resp = self
            .http
            .post(format!("{}/v1/auth/password/forgot", self.base_url))
            .json(&CloudForgotPasswordRequest {
                email: email.trim().to_owned(),
                locale: locale.trim().to_owned(),
            })
            .send()
            .await
            .map_err(|e| format!("password reset request failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::extract_err_message(status, &text));
        }
        resp.json::<CloudForgotPasswordResponse>()
            .await
            .map_err(|e| format!("invalid password reset response: {e}"))
    }

    pub async fn confirm_password_reset(
        &self,
        email: &str,
        code: &str,
        new_password: &str,
    ) -> Result<(), String> {
        let resp = self
            .http
            .post(format!("{}/v1/auth/password/reset", self.base_url))
            .json(&CloudResetPasswordRequest {
                email: email.trim().to_owned(),
                code: code.trim().to_owned(),
                new_password: new_password.to_owned(),
            })
            .send()
            .await
            .map_err(|e| format!("password reset confirmation failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::extract_err_message(status, &text));
        }
        Ok(())
    }

    pub async fn fetch_public_changelogs(
        &self,
        product: &str,
    ) -> Result<Vec<PublicChangelogEntry>, String> {
        let resp = self
            .http
            .get(format!(
                "{}/v1/public/changelogs?product={}",
                self.base_url,
                percent_encode(product.trim())
            ))
            .send()
            .await
            .map_err(|e| format!("fetch changelogs failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::extract_err_message(status, &text));
        }
        #[derive(Deserialize)]
        struct Wrap {
            #[serde(default)]
            items: Vec<PublicChangelogEntry>,
        }
        let w: Wrap = resp
            .json()
            .await
            .map_err(|e| format!("invalid changelogs json: {e}"))?;
        Ok(w.items)
    }

    pub async fn submit_feedback(
        &self,
        access_token: Option<&str>,
        payload: &CloudFeedbackSubmitRequest,
    ) -> Result<CloudFeedbackSubmitResponse, String> {
        let mut req = self
            .http
            .post(format!("{}/v1/feedback/submit", self.base_url))
            .json(payload);
        if let Some(tok) = access_token.map(str::trim).filter(|s| !s.is_empty()) {
            req = req.bearer_auth(tok);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| format!("submit feedback failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::extract_err_message(status, &text));
        }
        resp.json::<CloudFeedbackSubmitResponse>()
            .await
            .map_err(|e| format!("invalid feedback submit response: {e}"))
    }

    pub async fn lookup_feedback_tickets(
        &self,
        tickets: Vec<CloudFeedbackLookupTicket>,
    ) -> Result<Vec<CloudFeedbackStatusItem>, String> {
        let resp = self
            .http
            .post(format!("{}/v1/feedback/lookup", self.base_url))
            .json(&CloudFeedbackLookupRequest { tickets })
            .send()
            .await
            .map_err(|e| format!("lookup feedback failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::extract_err_message(status, &text));
        }
        #[derive(Deserialize)]
        struct Wrap {
            #[serde(default)]
            items: Vec<CloudFeedbackStatusItem>,
        }
        let w: Wrap = resp
            .json()
            .await
            .map_err(|e| format!("invalid feedback lookup json: {e}"))?;
        Ok(w.items)
    }

    pub async fn delete_account(&self, access_token: &str, password: &str) -> Result<(), String> {
        let resp = self
            .http
            .post(format!("{}/v1/auth/delete-account", self.base_url))
            .bearer_auth(access_token)
            .json(&CloudDeleteAccountRequest {
                password: password.to_owned(),
            })
            .send()
            .await
            .map_err(|e| format!("delete account failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::extract_err_message(status, &text));
        }
        Ok(())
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
        let url = format!("{}/v1/mesh/devices/register", self.base_url);
        let resp = self
            .send_resilient(|c| c.post(&url).bearer_auth(access_token).json(reg))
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
        let url = format!("{}/v1/mesh/nodes", self.base_url);
        let resp = self
            .send_resilient(|c| c.get(&url).bearer_auth(access_token))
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
        self.open_relay_session_smart(access_token, target_device_id, preferred_relay_node_id, &[], &[])
            .await
    }

    pub async fn open_relay_session_smart(
        &self,
        access_token: &str,
        target_device_id: &str,
        preferred_relay_node_id: Option<&str>,
        node_rtts: &[RelayNodeRttProbe],
        exclude_node_ids: &[String],
    ) -> Result<RelaySessionTicket, String> {
        let resp = self
            .http
            .post(format!("{}/v1/mesh/relay/session", self.base_url))
            .bearer_auth(access_token)
            .json(&RelaySessionRequest {
                target_device_id: target_device_id.to_owned(),
                preferred_relay_node_id: preferred_relay_node_id.map(str::to_owned),
                node_rtts: node_rtts.to_vec(),
                exclude_node_ids: exclude_node_ids.to_vec(),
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

    /// Returns cached observed public WAN IP in 0ms (TTL 5m) and refreshes in background when stale.
    pub fn cached_whoami_nonblocking(&self) -> Option<String> {
        let cache = WHOAMI_CACHE.get_or_init(|| RwLock::new(None));
        let mut stale_ip: Option<String> = None;
        if let Ok(guard) = cache.read() {
            if let Some((ref base, ref ip, ts)) = *guard {
                if base == &self.base_url {
                    if ts.elapsed() < Duration::from_secs(300) {
                        return Some(ip.clone());
                    }
                    stale_ip = Some(ip.clone());
                }
            }
        }
        let refresher = self.clone();
        crate::spawn_detached("kuku-whoami-refresh", async move {
            let _ = refresher.whoami().await;
        });
        stale_ip
    }

    /// Queries `KuKu Cloud` `/v1/rendezvous/whoami` to discover this host/controller's observed public WAN IP (cached 5m).
    pub async fn whoami(&self) -> Result<String, String> {
        let cache = WHOAMI_CACHE.get_or_init(|| RwLock::new(None));
        if let Ok(guard) = cache.read() {
            if let Some((ref base, ref ip, ts)) = *guard {
                if base == &self.base_url && ts.elapsed() < Duration::from_secs(300) {
                    return Ok(ip.clone());
                }
            }
        }
        #[derive(Deserialize)]
        struct WhoAmIBody {
            #[serde(default)]
            observed_ip: String,
        }
        let resp = self
            .http
            .get(format!("{}/v1/rendezvous/whoami", self.base_url))
            .timeout(Duration::from_millis(600))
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
        if let Ok(mut guard) = cache.write() {
            *guard = Some((self.base_url.clone(), clean.clone(), Instant::now()));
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

    pub async fn qr_create(&self, req: &CloudQrCreateRequest) -> Result<CloudQrCreateResponse, String> {
        let url = format!("{}/v1/auth/qr/create", self.base_url);
        let resp = self
            .send_resilient(|c| c.post(&url).json(req))
            .await
            .map_err(|e| format!("QR create failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(format!("qr_create_{}: {}", status.as_u16(), Self::extract_err_message(status, &text)));
        }
        resp.json::<CloudQrCreateResponse>()
            .await
            .map_err(|e| format!("invalid QR create JSON: {e}"))
    }

    pub async fn qr_status(&self, qr_id: &str, secret: &str) -> Result<CloudQrStatusResponse, String> {
        let url = format!(
            "{}/v1/auth/qr/{}/status?secret={}",
            self.base_url,
            percent_encode(qr_id),
            percent_encode(secret)
        );
        let resp = self
            .send_resilient(|c| c.get(&url))
            .await
            .map_err(|e| format!("QR status failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::extract_err_message(status, &text));
        }
        resp.json::<CloudQrStatusResponse>()
            .await
            .map_err(|e| format!("invalid QR status JSON: {e}"))
    }

    pub async fn qr_scan(&self, access_token: &str, qr_id: &str) -> Result<serde_json::Value, String> {
        let resp = self
            .http
            .post(format!("{}/v1/auth/qr/{}/scan", self.base_url, percent_encode(qr_id)))
            .bearer_auth(access_token)
            .send()
            .await
            .map_err(|e| format!("QR scan notify failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(format!("qr_scan_{}: {}", status.as_u16(), Self::extract_err_message(status, &text)));
        }
        resp.json::<serde_json::Value>()
            .await
            .map_err(|e| e.to_string())
    }

    pub async fn qr_confirm(
        &self,
        access_token: &str,
        qr_id: &str,
        req: &CloudQrConfirmRequest,
    ) -> Result<(), String> {
        let resp = self
            .http
            .post(format!("{}/v1/auth/qr/{}/confirm", self.base_url, percent_encode(qr_id)))
            .bearer_auth(access_token)
            .json(req)
            .send()
            .await
            .map_err(|e| format!("QR confirm failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(format!("qr_confirm_{}: {}", status.as_u16(), Self::extract_err_message(status, &text)));
        }
        Ok(())
    }

    pub async fn register_mesh_device_http(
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
            .map_err(|e| format!("register mesh device failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::extract_err_message(status, &text));
        }
        resp.json::<MeshNodeSummary>()
            .await
            .map_err(|e| format!("invalid mesh summary JSON: {e}"))
    }

    pub async fn sign_out_remote_device(
        &self,
        access_token: &str,
        caller_platform: &str,
        target_device_id: &str,
    ) -> Result<(), String> {
        let resp = self
            .http
            .post(format!(
                "{}/v1/mesh/devices/{}/signout",
                self.base_url,
                percent_encode(target_device_id)
            ))
            .bearer_auth(access_token)
            .json(&CloudRemoteDeviceSignOutRequest {
                caller_platform: caller_platform.to_owned(),
            })
            .send()
            .await
            .map_err(|e| format!("remote device signout failed: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(Self::extract_err_message(status, &text));
        }
        Ok(())
    }
}

enum SignalBrokerCmd {
    PunchHole {
        target_device_id: String,
        session_id: String,
        controller_addrs: Vec<String>,
        reply_tx: oneshot::Sender<Result<Vec<String>, String>>,
    },
    EphemeralBridge {
        target_device_id: String,
        session_id: String,
        relay_ws_url: String,
        host_token: String,
        reply_tx: oneshot::Sender<Result<(), String>>,
    },
}

static ACTIVE_SIGNAL_BROKERS: OnceLock<
    RwLock<HashMap<(String, String), mpsc::UnboundedSender<SignalBrokerCmd>>>,
> = OnceLock::new();

fn active_signal_broker(
    base_url: &str,
    access_token: &str,
) -> Option<mpsc::UnboundedSender<SignalBrokerCmd>> {
    let key = (
        base_url.trim().trim_end_matches('/').to_owned(),
        access_token.to_owned(),
    );
    ACTIVE_SIGNAL_BROKERS
        .get_or_init(|| RwLock::new(HashMap::new()))
        .read()
        .ok()
        .and_then(|g| g.get(&key).filter(|tx| !tx.is_closed()).cloned())
}

impl CloudClient {
    /// Queries verified nodes then passes them cleanly to [`warmup_nearest_official_relay_nodes`].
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
    /// purely in RAM to `target_device_id`. Uses the active persistent `/v1/signal` WebSocket
    /// whenever available (zero TLS cold-start), falling back cleanly to a one-shot socket.
    #[allow(clippy::too_many_arguments)]
    pub async fn bridge_via_self_hosted_signal(
        &self,
        access_token: &str,
        self_device_id: &str,
        _self_device_name: &str,
        _self_os: &str,
        target_device_id: &str,
        session_id: &str,
        relay_ws_url: &str,
        host_token: &str,
    ) -> Result<(), String> {
        if let Some(broker) = active_signal_broker(&self.base_url, access_token) {
            let (tx, rx) = oneshot::channel();
            if broker
                .send(SignalBrokerCmd::EphemeralBridge {
                    target_device_id: target_device_id.to_owned(),
                    session_id: session_id.to_owned(),
                    relay_ws_url: relay_ws_url.to_owned(),
                    host_token: host_token.to_owned(),
                    reply_tx: tx,
                })
                .is_ok()
            {
                if let Ok(Ok(res)) =
                    tokio::time::timeout(Duration::from_millis(450), rx).await
                {
                    return res;
                }
            }
        }

        let sig_url = http_base_to_ws_signal(&self.base_url);
        let (mut stream, _) = client_ws_connect(&sig_url, "/v1/signal")
            .await
            .map_err(|e| format!("signal connect failed: {e}"))?;
        let auth_msg = serde_json::to_string(&SignalEnvelope::AuthenticateSession {
            access_token: access_token.to_owned(),
            controller_device_id: self_device_id.to_owned(),
        })
        .map_err(|e| e.to_string())?;
        write_ws_frame(&mut stream, 0x1, auth_msg.as_bytes(), true)
            .await
            .map_err(|e| e.to_string())?;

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

    /// Sends a RustDesk `hbbs`-inspired `PunchHoleRequest` to retrieve host LAN + WAN addresses.
    /// Reuses the live persistent `/v1/signal` tunnel (`~15-30ms`) whenever active before falling back.
    pub async fn request_punch_hole_addrs(
        &self,
        access_token: &str,
        self_device_id: &str,
        _self_device_name: &str,
        _self_os: &str,
        target_device_id: &str,
        controller_addrs: Vec<String>,
    ) -> Result<Vec<String>, String> {
        let session_id = uuid::Uuid::new_v4().to_string();
        if let Some(broker) = active_signal_broker(&self.base_url, access_token) {
            let (tx, rx) = oneshot::channel();
            if broker
                .send(SignalBrokerCmd::PunchHole {
                    target_device_id: target_device_id.to_owned(),
                    session_id: session_id.clone(),
                    controller_addrs: controller_addrs.clone(),
                    reply_tx: tx,
                })
                .is_ok()
            {
                if let Ok(Ok(res)) =
                    tokio::time::timeout(Duration::from_millis(450), rx).await
                {
                    return res;
                }
            }
        }

        let sig_url = http_base_to_ws_signal(&self.base_url);
        let (mut stream, mut rx_buf) = client_ws_connect(&sig_url, "/v1/signal")
            .await
            .map_err(|e| format!("signal connect failed: {e}"))?;
        let auth_msg = serde_json::to_string(&SignalEnvelope::AuthenticateSession {
            access_token: access_token.to_owned(),
            controller_device_id: self_device_id.to_owned(),
        })
        .map_err(|e| e.to_string())?;
        write_ws_frame(&mut stream, 0x1, auth_msg.as_bytes(), true)
            .await
            .map_err(|e| e.to_string())?;

        let punch = serde_json::to_string(&SignalEnvelope::PunchHoleRequest {
            target_device_id: target_device_id.to_owned(),
            session_id,
            controller_addrs,
        })
        .map_err(|e| e.to_string())?;
        write_ws_frame(&mut stream, 0x1, punch.as_bytes(), true)
            .await
            .map_err(|e| e.to_string())?;

        let mut chunk = [0u8; 4096];
        let res = tokio::time::timeout(Duration::from_millis(500), async {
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
    let cache = SELF_HOSTED_PUBKEY_CACHE.get_or_init(|| RwLock::new(None));
    if let Ok(guard) = cache.read() {
        if let Some((ref base, ref pin_hex, ts)) = *guard {
            if base == &http_base
                && pin_hex == &clean_expected
                && ts.elapsed() < Duration::from_secs(60)
            {
                return Ok(());
            }
        }
    }
    let mut req = shared_http_client()
        .get(format!("{http_base}/v1/rendezvous/whoami"))
        .timeout(Duration::from_millis(2500));
    if let Some(ref tok) = sh.access_token.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        req = req.header("x-kuku-relay-key", *tok);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("self-hosted relay pubkey check failed: {e}"))?;
    let body: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
    let got = body["node_pubkey_hex"]
        .as_str()
        .or_else(|| body["server_pubkey_hex"].as_str())
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if got != clean_expected {
        return Err(format!(
            "self-hosted relay public key mismatch (expected {clean_expected}, got {got})"
        ));
    }
    if let Ok(mut guard) = cache.write() {
        *guard = Some((http_base, clean_expected, Instant::now()));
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
    let t0 = Instant::now();
    let resp = shared_http_client()
        .get(format!("{http_base}/healthz"))
        .timeout(Duration::from_millis(450))
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    Some(t0.elapsed().as_millis().min(u32::MAX as u128) as u32)
}

static NEAREST_RELAY_EMPTY_CACHE: OnceLock<RwLock<Option<(String, Instant)>>> = OnceLock::new();

/// Pre-probes a list of verified Official Relay certificates concurrently in the background
/// so `select_nearest_official_relay_node` hits `NEAREST_RELAY_CACHE` in 0ms when needed.
pub async fn warmup_nearest_official_relay_nodes(
    base_url: &str,
    certs: Vec<OfficialRelayNodeCert>,
) {
    let clean_base = base_url.trim().trim_end_matches('/').to_owned();
    if certs.is_empty() {
        if let Ok(mut g) = NEAREST_RELAY_EMPTY_CACHE
            .get_or_init(|| RwLock::new(None))
            .write()
        {
            *g = Some((clean_base, Instant::now()));
        }
        return;
    }
    let cache = NEAREST_RELAY_CACHE.get_or_init(|| RwLock::new(None));
    if let Ok(guard) = cache.read() {
        if let Some((ref base, _, _, ts)) = *guard {
            if base == &clean_base && ts.elapsed() < Duration::from_secs(90) {
                return;
            }
        }
    }
    let mut probes = tokio::task::JoinSet::new();
    for cert in certs {
        probes.spawn(async move {
            let rtt = measure_relay_rtt_ms(&cert.ws_url).await?;
            Some((cert, rtt))
        });
    }
    let mut best: Option<(OfficialRelayNodeCert, u32)> = None;
    let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => break,
            res = probes.join_next() => {
                let Some(res) = res else { break; };
                if let Ok(Some((cert, rtt))) = res {
                    if best.as_ref().is_none_or(|(_, b)| rtt < *b) {
                        best = Some((cert, rtt));
                    }
                }
            }
        }
    }
    probes.abort_all();
    if let Some((cert, rtt)) = best {
        if let Ok(mut guard) = cache.write() {
            *guard = Some((clean_base, cert, rtt, Instant::now()));
        }
    }
}

/// Fetches all verified official relay nodes from `KuKu Cloud`, probes them concurrently (cached 120s),
/// and returns the lowest-latency (nearest) reachable node alongside its measured RTT in milliseconds.
pub async fn select_nearest_official_relay_node(
    cloud: &CloudClient,
    access_token: &str,
) -> Option<(OfficialRelayNodeCert, u32)> {
    let cache = NEAREST_RELAY_CACHE.get_or_init(|| RwLock::new(None));
    if let Ok(guard) = cache.read() {
        if let Some((ref base, ref cert, rtt, ts)) = *guard {
            if base == &cloud.base_url && ts.elapsed() < Duration::from_secs(120) {
                return Some((cert.clone(), rtt));
            }
        }
    }
    if let Ok(guard) = NEAREST_RELAY_EMPTY_CACHE
        .get_or_init(|| RwLock::new(None))
        .read()
    {
        if let Some((ref base, ts)) = *guard {
            if base == &cloud.base_url && ts.elapsed() < Duration::from_secs(60) {
                return None;
            }
        }
    }
    let (_auth, certs) = cloud.list_official_relay_nodes(access_token).await.ok()?;
    if certs.is_empty() {
        if let Ok(mut guard) = NEAREST_RELAY_EMPTY_CACHE
            .get_or_init(|| RwLock::new(None))
            .write()
        {
            *guard = Some((cloud.base_url.clone(), Instant::now()));
        }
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
    let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => break,
            res = probes.join_next() => {
                let Some(res) = res else {
                    break;
                };
                if let Ok(Some((cert, rtt))) = res {
                    let is_better = best.as_ref().is_none_or(|(_, b_rtt)| rtt < *b_rtt);
                    if is_better {
                        best = Some((cert, rtt));
                    }
                    // If a healthy sub-50ms node responded, wait at most 60ms for any closer peer rather than
                    // blocking on dead/cross-ocean endpoints for the entire deadline.
                    if let Some((_, b_rtt)) = best.as_ref() {
                        if *b_rtt < 50 {
                            let short_grace = tokio::time::sleep(Duration::from_millis(60));
                            tokio::pin!(short_grace);
                            loop {
                                tokio::select! {
                                    _ = &mut short_grace => break,
                                    extra = probes.join_next() => {
                                        let Some(extra) = extra else { break; };
                                        if let Ok(Some((c2, r2))) = extra {
                                            if best.as_ref().is_none_or(|(_, b)| r2 < *b) {
                                                best = Some((c2, r2));
                                            }
                                        }
                                    }
                                }
                            }
                            break;
                        }
                    }
                }
            }
        }
    }
    probes.abort_all();
    if let Some((ref cert, rtt)) = best {
        if let Ok(mut guard) = cache.write() {
            *guard = Some((cloud.base_url.clone(), cert.clone(), rtt, Instant::now()));
        }
    }
    best
}

async fn connect_via_relay_paths(
    cloud: Option<&CloudClient>,
    access_token: Option<&str>,
    self_user_id: Option<&str>,
    self_device_id: &str,
    self_device_name: &str,
    self_os: &str,
    target_device_id: &str,
    security_pin: Option<String>,
    preferred_self_hosted: Option<&SelfHostedRelayNode>,
    preferred_official_node_id: Option<&str>,
) -> Result<(Arc<crate::client::KrpRemoteClient>, TransportPathKind), String> {
    if !self_device_id.trim().is_empty() && self_device_id.trim() == target_device_id.trim() {
        return Err("self_connection_forbidden: 不能远程连接本机自身".into());
    }
    // Customer Self-Hosted Relay path (optional Ed25519 pubkey pinning; zero-login Peer ID standby or Cloud signal bridge)
    if let Some(sh) = preferred_self_hosted {
        let self_hosted_res: Result<(Arc<crate::client::KrpRemoteClient>, TransportPathKind), String> =
            async {
                let room_token =
                    kuku_proto::validate_self_hosted_access_key(sh.access_token.as_deref())?;
                verify_self_hosted_pubkey_if_pinned(sh).await?;
                let (relay_ws_url, effective_uid) =
                    if let (Some(c), Some(tok)) = (cloud, access_token.filter(|s| !s.trim().is_empty())) {
                        let session_id = uuid::Uuid::new_v4().to_string();
                        let url = format!("{}/v1/relay/{session_id}", sh.ws_url.trim_end_matches('/'));
                        let _ = c
                            .bridge_via_self_hosted_signal(
                                tok,
                                self_device_id,
                                self_device_name,
                                self_os,
                                target_device_id,
                                &session_id,
                                &url,
                                &room_token,
                            )
                            .await;
                        (url, self_user_id.map(str::to_owned))
                    } else {
                        let peer_room = derive_peer_code(target_device_id);
                        let url = format!("{}/v1/relay/{peer_room}", sh.ws_url.trim_end_matches('/'));
                        let scope_uid = self_user_id
                            .map(str::to_owned)
                            .unwrap_or_else(|| private_node_scope_id(sh.access_token.as_deref()));
                        (url, Some(scope_uid))
                    };
                let encoded_token = percent_encode(&room_token);
                let ctrl_url = format!("{relay_ws_url}?role=controller&token={encoded_token}");
                let client = crate::client::KrpRemoteClient::connect_via_relay_with_account(
                    &ctrl_url,
                    TransportPathKind::SelfHostedRelay,
                    self_device_name,
                    self_os,
                    security_pin.clone(),
                    access_token.map(str::to_owned),
                    effective_uid,
                )
                .await?;
                Ok((client, TransportPathKind::SelfHostedRelay))
            }
            .await;
        match self_hosted_res {
            Ok(ok) => return Ok(ok),
            Err(err) => {
                let has_cloud = cloud.is_some()
                    && access_token.is_some_and(|s| !s.trim().is_empty());
                if !has_cloud {
                    return Err(err);
                }
                tracing::warn!(error = %err, "self-hosted relay unavailable; falling back to Official Relay");
            }
        }
    }

    // Load-balanced + RTT-aware Official Managed Rust Relay with automatic 1-shot failover
    let (Some(c), Some(tok)) = (cloud, access_token.filter(|s| !s.trim().is_empty())) else {
        return Err("direct P2P unreachable and no Cloud session or self-hosted relay configured".into());
    };
    let explicit_node = preferred_official_node_id
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let rtts: Vec<RelayNodeRttProbe> = if explicit_node.is_none() {
        let cached = peek_or_warm_official_relay_rtts(c, tok);
        if !cached.is_empty() {
            cached
        } else {
            // Cold-start guard: never send an empty RTT vector that could route a domestic user
            // onto a 500ms+ overseas node; run a bounded 280ms fast probe with sub-45ms early exit!
            probe_official_relay_rtts_fast(c, tok).await
        }
    } else {
        Vec::new()
    };

    let mut exclude_ids: Vec<String> = Vec::new();
    let mut next_standby_hint: Option<String> = None;
    let mut last_err = String::new();
    let max_attempts = if explicit_node.is_some() { 1 } else { 3 };
    for _attempt in 0..max_attempts {
        let pref_for_attempt = explicit_node.or(next_standby_hint.as_deref());
        let ticket = c
            .open_relay_session_smart(tok, target_device_id, pref_for_attempt, &rtts, &exclude_ids)
            .await?;
        if !ticket.standby_candidates.is_empty() {
            next_standby_hint = ticket
                .standby_candidates
                .iter()
                .find(|cand| !exclude_ids.contains(&cand.node_id))
                .map(|cand| cand.node_id.clone());
            cache_standby_official_relay_candidates(&c.base_url, ticket.standby_candidates.clone());
        } else {
            next_standby_hint = None;
        }
        match crate::client::KrpRemoteClient::connect_via_relay_with_account(
            &ticket.controller_ws_url(),
            TransportPathKind::OfficialRelay,
            self_device_name,
            self_os,
            security_pin.clone(),
            Some(tok.to_owned()),
            self_user_id.map(str::to_owned),
        )
        .await
        {
            Ok(client) => return Ok((client, TransportPathKind::OfficialRelay)),
            Err(err) => {
                last_err = err;
                if let Some(failed_id) = ticket.relay_node_id {
                    tracing::warn!(node_id = %failed_id, error = %last_err, "official relay node connect failed; failing over to next candidate");
                    exclude_ids.push(failed_id);
                } else {
                    break;
                }
            }
        }
    }
    Err(last_err)
}

static RELAY_RTT_TABLE_CACHE: OnceLock<
    RwLock<Option<(String, Vec<RelayNodeRttProbe>, Instant)>>,
> = OnceLock::new();

/// Non-blocking 0ms RTT table lookup for instant cold connections: returns cached RTT probes if
/// warm (<180s), or returns empty immediately while refreshing the RTT cache in the background.
pub fn peek_or_warm_official_relay_rtts(
    cloud: &CloudClient,
    access_token: &str,
) -> Vec<RelayNodeRttProbe> {
    let cache = RELAY_RTT_TABLE_CACHE.get_or_init(|| RwLock::new(None));
    if let Ok(guard) = cache.read() {
        if let Some((ref base, ref list, ts)) = *guard {
            if base == &cloud.base_url && ts.elapsed() < Duration::from_secs(180) {
                return list.clone();
            }
        }
    }
    let c_bg = cloud.clone();
    let tok_bg = access_token.to_owned();
    crate::spawn_detached("kuku-relay-rtt-warm", async move {
        let _ = probe_official_relay_rtts(&c_bg, &tok_bg).await;
    });
    Vec::new()
}

///Caches a ranked list of verified Official Relay certificates for fast zero-RTT failover.
pub fn cache_standby_official_relay_candidates(base_url: &str, certs: Vec<OfficialRelayNodeCert>) {
    if certs.is_empty() {
        return;
    }
    let clean_base = base_url.trim().trim_end_matches('/').to_owned();
    crate::spawn_detached("kuku-standby-relay-warm", async move {
        warmup_nearest_official_relay_nodes(&clean_base, certs).await;
    });
}

/// Probes all verified Official Relay nodes in parallel (450ms budget, 120s cache) using both
/// stateless 0-RTT `UDP_PKT_EDGE_ECHO_REQ` (real UDP media path RTT + NAT discovery) and HTTP
/// `/healthz` fallback so `KuKu Cloud` assigns the genuinely fastest media edge node.
pub async fn probe_official_relay_rtts(
    cloud: &CloudClient,
    access_token: &str,
) -> Vec<RelayNodeRttProbe> {
    let cache = RELAY_RTT_TABLE_CACHE.get_or_init(|| RwLock::new(None));
    if let Ok(guard) = cache.read() {
        if let Some((ref base, ref list, ts)) = *guard {
            if base == &cloud.base_url && ts.elapsed() < Duration::from_secs(120) {
                return list.clone();
            }
        }
    }
    let Ok((_auth, certs)) = cloud.list_official_relay_nodes(access_token).await else {
        return Vec::new();
    };
    if certs.is_empty() {
        if let Ok(mut guard) = cache.write() {
            *guard = Some((cloud.base_url.clone(), Vec::new(), Instant::now()));
        }
        return Vec::new();
    }
    let ws_urls: Vec<String> = certs.iter().map(|c| c.ws_url.clone()).collect();
    let udp_echo_fut =
        crate::preflight::probe_multi_edge_udp_and_nat(&ws_urls, Duration::from_millis(140));
    let mut probes = tokio::task::JoinSet::new();
    for cert in certs.clone() {
        probes.spawn(async move {
            let rtt = measure_relay_rtt_ms(&cert.ws_url).await?;
            Some(RelayNodeRttProbe {
                node_id: cert.node_id,
                rtt_ms: rtt,
            })
        });
    }
    let (udp_rtts, _nat_kind) = udp_echo_fut.await;
    let mut out = Vec::new();
    for (url, urtt) in udp_rtts {
        if let Some(c) = certs.iter().find(|c| c.ws_url == url) {
            out.push(RelayNodeRttProbe {
                node_id: c.node_id.clone(),
                rtt_ms: urtt,
            });
        }
    }
    let deadline = tokio::time::Instant::now() + Duration::from_millis(320);
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => break,
            res = probes.join_next() => {
                let Some(res) = res else { break; };
                if let Ok(Some(probe)) = res {
                    if let Some(existing) = out.iter_mut().find(|p| p.node_id == probe.node_id) {
                        existing.rtt_ms = existing.rtt_ms.min(probe.rtt_ms);
                    } else {
                        out.push(probe);
                    }
                }
            }
        }
    }
    out.sort_by_key(|p| p.rtt_ms);
    if !out.is_empty() {
        if let Ok(mut guard) = cache.write() {
            *guard = Some((cloud.base_url.clone(), out.clone(), Instant::now()));
        }
    }
    out
}

/// Fast cold-start Official Relay RTT probe (`<= 280ms` total budget, exits immediately once `>= 2`
/// sub-45ms regional edge nodes reply) so even the very first session routes to the nearest node.
async fn probe_official_relay_rtts_fast(
    cloud: &CloudClient,
    access_token: &str,
) -> Vec<RelayNodeRttProbe> {
    let cache = RELAY_RTT_TABLE_CACHE.get_or_init(|| RwLock::new(None));
    if let Ok(guard) = cache.read() {
        if let Some((ref base, ref list, ts)) = *guard {
            if base == &cloud.base_url && !list.is_empty() && ts.elapsed() < Duration::from_secs(180) {
                return list.clone();
            }
        }
    }
    let Ok(Ok((_auth, certs))) = tokio::time::timeout(
        Duration::from_millis(240),
        cloud.list_official_relay_nodes(access_token),
    )
    .await
    else {
        return Vec::new();
    };
    if certs.is_empty() {
        return Vec::new();
    }
    let ws_urls: Vec<String> = certs.iter().map(|c| c.ws_url.clone()).collect();
    let udp_echo_fut =
        crate::preflight::probe_multi_edge_udp_and_nat(&ws_urls, Duration::from_millis(95));
    let mut probes = tokio::task::JoinSet::new();
    for cert in certs.clone() {
        probes.spawn(async move {
            let rtt = measure_relay_rtt_ms(&cert.ws_url).await?;
            Some(RelayNodeRttProbe {
                node_id: cert.node_id,
                rtt_ms: rtt,
            })
        });
    }
    let (udp_rtts, _nat_kind) = udp_echo_fut.await;
    let mut out = Vec::new();
    for (url, urtt) in udp_rtts {
        if let Some(c) = certs.iter().find(|c| c.ws_url == url) {
            out.push(RelayNodeRttProbe {
                node_id: c.node_id.clone(),
                rtt_ms: urtt,
            });
        }
    }
    let fast_domestic_hits = out.iter().filter(|p| p.rtt_ms <= 45).count();
    let deadline = tokio::time::Instant::now()
        + Duration::from_millis(if fast_domestic_hits >= 2 { 25 } else { 185 });
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => break,
            res = probes.join_next() => {
                let Some(res) = res else { break; };
                if let Ok(Some(probe)) = res {
                    if let Some(existing) = out.iter_mut().find(|p| p.node_id == probe.node_id) {
                        existing.rtt_ms = existing.rtt_ms.min(probe.rtt_ms);
                    } else {
                        out.push(probe);
                    }
                    if out.iter().filter(|p| p.rtt_ms <= 45).count() >= 2 {
                        break;
                    }
                }
            }
        }
    }
    probes.abort_all();
    out.sort_by_key(|p| p.rtt_ms);
    if !out.is_empty() {
        if let Ok(mut guard) = cache.write() {
            *guard = Some((cloud.base_url.clone(), out.clone(), Instant::now()));
        }
    }
    out
}

/// Connects to a target `MeshNodeSummary` using strict same-account isolation & RustDesk-style P2P priority:
/// 0. Rejects cross-account targets (`self_user_id != Some(node.user_id)`).
/// 1. Starts known `lan_addrs`/`wan_addrs` TCP dials IMMEDIATELY at t=0ms while concurrently querying
///    WAN punch-hole candidates -> `TransportPathKind::DirectP2p` (`0 B` relay).
/// 2. After a brief 160ms P2P head-start (or immediately if direct dials fail fast), races Relay
///    (Self-Hosted `kuku-relay` or nearest Official Relay) concurrently with any remaining P2P probes.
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
    if !self_device_id.trim().is_empty() && self_device_id.trim() == node.device_id.trim() {
        return Err("self_connection_forbidden: 不能远程连接本机自身".into());
    }
    if let Some(caller_uid) = self_user_id {
        if !node.user_id.is_empty() && caller_uid != node.user_id {
            return Err(
                "cross-account control is disabled: target device belongs to another KuKu account"
                    .into(),
            );
        }
    }

    let mut initial_direct: Vec<String> = Vec::new();
    for a in node.lan_addrs.iter().chain(node.wan_addrs.iter()) {
        if !a.is_empty() && !a.ends_with(":0") && !initial_direct.contains(a) {
            initial_direct.push(a.clone());
        }
    }

    let my_lan_prefixes: HashSet<[u8; 3]> = crate::discovery::detect_local_lan_ips(0)
        .into_iter()
        .filter_map(|s| match s.parse::<std::net::SocketAddr>().ok()?.ip() {
            std::net::IpAddr::V4(v4) => {
                let o = v4.octets();
                Some([o[0], o[1], o[2]])
            }
            std::net::IpAddr::V6(_) => None,
        })
        .collect();
    let same_lan_subnet = initial_direct.iter().any(|a| {
        a.parse::<std::net::SocketAddr>()
            .ok()
            .is_some_and(|sa| match sa.ip() {
                std::net::IpAddr::V4(v4) if v4.is_loopback() => true,
                std::net::IpAddr::V4(v4) if crate::ws::is_private_lan_ip(&std::net::IpAddr::V4(v4)) => {
                    let o = v4.octets();
                    my_lan_prefixes.contains(&[o[0], o[1], o[2]])
                }
                _ => false,
            })
    });
    let has_cloud_token = cloud.is_some()
        && access_token.is_some_and(|s| !s.trim().is_empty());
    let has_relay = preferred_self_hosted.is_some() || has_cloud_token;

    let cloud_for_p2p = cloud.cloned();
    let tok_for_p2p = access_token.map(str::to_owned);
    let uid_for_p2p = self_user_id.map(str::to_owned);
    let did_for_p2p = self_device_id.to_owned();
    let dname_for_p2p = self_device_name.to_owned();
    let os_for_p2p = self_os.to_owned();
    let target_for_p2p = node.device_id.clone();
    let pin_for_p2p = security_pin.clone();

    let direct_p2p_fut = async move {
        let mut tried: HashSet<String> = HashSet::new();
        let mut set = tokio::task::JoinSet::new();
        let spawn_probe = |set: &mut tokio::task::JoinSet<_>, addr: String| {
            let cname = dname_for_p2p.clone();
            let cos = os_for_p2p.clone();
            let pin_c = pin_for_p2p.clone();
            let tok_c = tok_for_p2p.clone();
            let uid_c = uid_for_p2p.clone();
            set.spawn(async move {
                tokio::time::timeout(
                    Duration::from_millis(650),
                    crate::client::KrpRemoteClient::connect_with_account(
                        &addr, &cname, &cos, pin_c, tok_c, uid_c,
                    ),
                )
                .await
            });
        };

        for addr in &initial_direct {
            if tried.insert(addr.clone()) {
                spawn_probe(&mut set, addr.clone());
            }
        }

        let mut punch_pending = false;
        let punch_fut = {
            let cloud_p = cloud_for_p2p;
            let tok_p = tok_for_p2p.clone();
            let dname_punch = dname_for_p2p.clone();
            let os_punch = os_for_p2p.clone();
            async move {
                let (Some(c), Some(tok)) = (cloud_p, tok_p.filter(|s| !s.trim().is_empty())) else {
                    return Vec::new();
                };
                let controller_addrs = c
                    .cached_whoami_nonblocking()
                    .map(|ip| vec![format!("{ip}:0")])
                    .unwrap_or_default();
                match tokio::time::timeout(
                    Duration::from_millis(500),
                    c.request_punch_hole_addrs(
                        &tok,
                        &did_for_p2p,
                        &dname_punch,
                        &os_punch,
                        &target_for_p2p,
                        controller_addrs,
                    ),
                )
                .await
                {
                    Ok(Ok(extra)) => extra,
                    _ => Vec::new(),
                }
            }
        };
        if has_cloud_token && crate::preflight::execute_udp_preflight().allows_wan_punch() {
            punch_pending = true;
        }
        tokio::pin!(punch_fut);

        loop {
            if !punch_pending && set.is_empty() {
                return Err::<(Arc<crate::client::KrpRemoteClient>, TransportPathKind), String>(
                    "direct P2P unreachable".into(),
                );
            }
            if punch_pending {
                tokio::select! {
                    extra = &mut punch_fut => {
                        punch_pending = false;
                        for a in extra {
                            if !a.is_empty() && !a.ends_with(":0") && tried.insert(a.clone()) {
                                spawn_probe(&mut set, a);
                            }
                        }
                    }
                    res = set.join_next(), if !set.is_empty() => {
                        if let Some(Ok(Ok(probe_res))) = res {
                            match probe_res {
                                Ok(client) => {
                                    set.abort_all();
                                    return Ok((client, TransportPathKind::DirectP2p));
                                }
                                Err(err) if err.contains("pin_or_token_required")
                                    || err.contains("安全码")
                                    || err.contains("安全令牌")
                                    || err.contains("被控端已拒绝") =>
                                {
                                    set.abort_all();
                                    return Err(err);
                                }
                                Err(_) => {}
                            }
                        }
                    }
                }
            } else if let Some(res) = set.join_next().await {
                if let Ok(Ok(probe_res)) = res {
                    match probe_res {
                        Ok(client) => {
                            set.abort_all();
                            return Ok((client, TransportPathKind::DirectP2p));
                        }
                        Err(err) if err.contains("pin_or_token_required")
                            || err.contains("安全码")
                            || err.contains("安全令牌")
                            || err.contains("被控端已拒绝") =>
                        {
                            set.abort_all();
                            return Err(err);
                        }
                        Err(_) => {}
                    }
                }
            }
        }
    };

    if !has_relay {
        return direct_p2p_fut.await;
    }

    // Only delay Relay when we actually share the target's /24 LAN subnet (or loopback).
    // On 4G/5G cellular or cross-subnet WAN, race Direct P2P + PunchHole + Relay at t=0ms!
    let head_start = if same_lan_subnet {
        Duration::from_millis(120)
    } else {
        Duration::ZERO
    };

    tokio::pin!(direct_p2p_fut);
    if !head_start.is_zero() {
        let timer = tokio::time::sleep(head_start);
        tokio::pin!(timer);
        let mut p2p_exhausted = false;
        tokio::select! {
            res = &mut direct_p2p_fut => {
                match res {
                    Ok(ok) => return Ok(ok),
                    Err(_) => p2p_exhausted = true,
                }
            }
            _ = &mut timer => {}
        }
        if p2p_exhausted {
            return connect_via_relay_paths(
                cloud,
                access_token,
                self_user_id,
                self_device_id,
                self_device_name,
                self_os,
                &node.device_id,
                security_pin,
                preferred_self_hosted,
                preferred_official_node_id,
            )
            .await;
        }
    }

    let relay_fut = connect_via_relay_paths(
        cloud,
        access_token,
        self_user_id,
        self_device_id,
        self_device_name,
        self_os,
        &node.device_id,
        security_pin,
        preferred_self_hosted,
        preferred_official_node_id,
    );
    tokio::pin!(relay_fut);

    tokio::select! {
        res = &mut direct_p2p_fut => {
            match res {
                Ok(ok) => Ok(ok),
                Err(_) => relay_fut.await,
            }
        }
        res = &mut relay_fut => {
            match res {
                Ok((relay_client, relay_kind)) => {
                    // Dual-negotiate tie-breaker: when WAN Relay finishes just ahead of an in-flight
                    // direct P2P / hole-punch handshake, give P2P a bounded 75ms grace window to win
                    // zero-relay bandwidth & lower RTT cleanly, disconnecting the losing tunnel.
                    if let Ok(Ok((p2p_client, p2p_kind))) =
                        tokio::time::timeout(Duration::from_millis(75), &mut direct_p2p_fut).await
                    {
                        relay_client.disconnect();
                        Ok((p2p_client, p2p_kind))
                    } else {
                        Ok((relay_client, relay_kind))
                    }
                }
                Err(relay_err) => match direct_p2p_fut.await {
                    Ok(ok) => Ok(ok),
                    Err(_) => Err(relay_err),
                }
            }
        }
    }
}

/// Live runtime handle returned by [`spawn_cloud_mesh_agent`].
pub struct CloudMeshHandle {
    pub nodes: Arc<RwLock<Vec<MeshNodeSummary>>>,
    pub policy: Arc<RwLock<EntitlementPolicy>>,
    pub connected: Arc<std::sync::atomic::AtomicBool>,
    pub last_error: Arc<RwLock<Option<String>>>,
    pub auth_expired: Arc<std::sync::atomic::AtomicBool>,
    shutdown_tx: watch::Sender<bool>,
    reconnect_tx: watch::Sender<u64>,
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

    pub fn last_error(&self) -> Option<String> {
        self.last_error.read().ok().and_then(|g| g.clone())
    }

    pub fn is_auth_expired(&self) -> bool {
        self.auth_expired.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Forces the `/v1/signal` WebSocket to immediately drop any blackholed socket and reconnect
    /// over the newly active OS network route (e.g. cellular <-> Wi-Fi switch).
    pub fn reconnect_now(&self) {
        self.reconnect_tx.send_modify(|v| *v = v.wrapping_add(1));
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
    let last_error = Arc::new(RwLock::new(None));
    let auth_expired = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let (reconnect_tx, mut reconnect_rx) = watch::channel(0u64);

    let nodes_task = Arc::clone(&nodes);
    let policy_task = Arc::clone(&policy);
    let connected_task = Arc::clone(&connected);
    let last_error_task = Arc::clone(&last_error);
    let auth_expired_task = Arc::clone(&auth_expired);

    crate::spawn_detached("kuku-cloud-signal", async move {
        let ws_url = http_base_to_ws_signal(&cloud_base_url);
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            let _ = reconnect_rx.borrow_and_update();
            let mut fast_rebind = false;
            match client_ws_connect(&ws_url, "/v1/signal").await {
                Err(err) => {
                    connected_task.store(false, std::sync::atomic::Ordering::SeqCst);
                    if let Ok(mut eg) = last_error_task.write() {
                        *eg = Some(format!("signal connect failed: {err}"));
                    }
                }
                Ok((stream, mut rx_buf)) => {
                    let (mut reader, mut writer) = tokio::io::split(stream);
                let mut reg_now = registration.clone();
                if let Some(ref b) = host_backend {
                    reg_now.targets = b.list_targets();
                    reg_now.requires_pin = b.requires_pin();
                }
                if reg_now.krp_port > 0 {
                    reg_now.lan_addrs = crate::discovery::detect_local_lan_ips(reg_now.krp_port);
                    if let Some(pub_ip) =
                        CloudClient::new(&cloud_base_url).cached_whoami_nonblocking()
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
                let mut rx_frag: Option<(u8, Vec<u8>)> = None;
                let mut hb_interval = tokio::time::interval(Duration::from_secs(10));
                hb_interval.tick().await;
                let mut last_server_rx = Instant::now();
                let (broker_tx, mut broker_rx) = mpsc::unbounded_channel::<SignalBrokerCmd>();
                let mut punch_waiters: HashMap<String, oneshot::Sender<Result<Vec<String>, String>>> =
                    HashMap::new();
                let broker_key = (
                    cloud_base_url.trim().trim_end_matches('/').to_owned(),
                    access_token.clone(),
                );

                loop {
                    while let Ok(Some(ws_frame)) =
                        crate::ws::try_pop_ws_frame_stateful(&mut rx_buf, &mut rx_frag)
                    {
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
                                            let warm_cloud = CloudClient::new(&cloud_base_url);
                                            let warm_tok = access_token.clone();
                                            let _ = peek_or_warm_official_relay_rtts(&warm_cloud, &warm_tok);
                                            if let Ok(mut bg) = ACTIVE_SIGNAL_BROKERS
                                                .get_or_init(|| RwLock::new(HashMap::new()))
                                                .write()
                                            {
                                                bg.insert(broker_key.clone(), broker_tx.clone());
                                            }
                                            if let Ok(mut eg) = last_error_task.write() {
                                                *eg = None;
                                            }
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
                                        SignalEnvelope::RemoteAccountSignOut {
                                            target_device_id,
                                            ..
                                        } => {
                                            if target_device_id == reg_now.device_id {
                                                auth_expired_task.store(
                                                    true,
                                                    std::sync::atomic::Ordering::SeqCst,
                                                );
                                                let _ = write_ws_frame(&mut writer, 0x8, &[], true).await;
                                                return;
                                            }
                                        }
                                        SignalEnvelope::PunchHoleReady {
                                            session_id,
                                            host_addrs,
                                            ..
                                        } => {
                                            if let Some(waiter) = punch_waiters.remove(&session_id) {
                                                let _ = waiter.send(Ok(host_addrs));
                                            }
                                        }
                                        SignalEnvelope::RelayOpen {
                                            relay_ws_url,
                                            host_token,
                                            policy: session_policy,
                                            is_self_hosted,
                                            ..
                                        } => {
                                            let scheme_ok = relay_ws_url.starts_with("wss://")
                                                || relay_ws_url.starts_with("ws://");
                                            let host_tok_ok = !host_token.trim().is_empty();
                                            let cloud_is_local = cloud_base_url.contains("127.0.0.1")
                                                || cloud_base_url.contains("localhost")
                                                || cloud_base_url.contains("[::1]");
                                            let target_blocked = !cloud_is_local
                                                && is_ssrf_internal_ws_target(&relay_ws_url, is_self_hosted);
                                            if scheme_ok && host_tok_ok && !target_blocked {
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
                                        }
                                        SignalEnvelope::PunchHoleOffer { peer_addrs, .. } => {
                                            // RustDesk `hbbs`-style multi-round NAT pinhole probe:
                                            // 3 staggered UDP bursts on a shared socket + reusable-port
                                            // TCP simultaneous-open probe covering OS 1s SYN RTO.
                                            let allow_udp_punch =
                                                crate::preflight::execute_udp_preflight().allows_wan_punch();
                                            for addr_str in peer_addrs.into_iter().take(8) {
                                                if let Ok(sock_addr) = addr_str.parse::<std::net::SocketAddr>() {
                                                    if sock_addr.port() == 0 || sock_addr.ip().is_loopback() {
                                                        continue;
                                                    }
                                                    if allow_udp_punch {
                                                        tokio::spawn(async move {
                                                            if let Ok(udp) = tokio::net::UdpSocket::bind("0.0.0.0:0").await {
                                                                for delay_ms in [0u64, 60, 150] {
                                                                    if delay_ms > 0 {
                                                                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                                                                    }
                                                                    let _ = udp.send_to(b"KUKU_PUNCH_V1", sock_addr).await;
                                                                }
                                                            }
                                                        });
                                                    }
                                                    tokio::spawn(async move {
                                                        let sock = if sock_addr.is_ipv4() {
                                                            tokio::net::TcpSocket::new_v4()
                                                        } else {
                                                            tokio::net::TcpSocket::new_v6()
                                                        };
                                                        if let Ok(s) = sock {
                                                            let _ = s.set_reuseaddr(true);
                                                            #[cfg(unix)]
                                                            let _ = s.set_reuseport(true);
                                                            let _ = tokio::time::timeout(
                                                                Duration::from_millis(1150),
                                                                s.connect(sock_addr),
                                                            )
                                                            .await;
                                                        }
                                                    });
                                                }
                                            }
                                        }
                                        SignalEnvelope::Error { code, message } => {
                                            if code != "target_offline" {
                                                connected_task.store(false, std::sync::atomic::Ordering::SeqCst);
                                                if let Ok(mut eg) = last_error_task.write() {
                                                    *eg = Some(format!("{code}: {message}"));
                                                }
                                            }
                                            if matches!(code.as_str(), "unauthorized" | "register_denied") {
                                                auth_expired_task.store(true, std::sync::atomic::Ordering::SeqCst);
                                                let _ = write_ws_frame(&mut writer, 0x8, &[], true).await;
                                                return;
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
                        _ = reconnect_rx.changed() => {
                            connected_task.store(false, std::sync::atomic::Ordering::SeqCst);
                            fast_rebind = true;
                            break;
                        }
                        cmd_opt = broker_rx.recv() => {
                            if let Some(cmd) = cmd_opt {
                                match cmd {
                                    SignalBrokerCmd::PunchHole {
                                        target_device_id,
                                        session_id,
                                        controller_addrs,
                                        reply_tx,
                                    } => {
                                        if let Ok(json) = serde_json::to_string(&SignalEnvelope::PunchHoleRequest {
                                            target_device_id,
                                            session_id: session_id.clone(),
                                            controller_addrs,
                                        }) {
                                            punch_waiters.insert(session_id.clone(), reply_tx);
                                            if write_ws_frame(&mut writer, 0x1, json.as_bytes(), true)
                                                .await
                                                .is_err()
                                            {
                                                if let Some(tx) = punch_waiters.remove(&session_id) {
                                                    let _ = tx.send(Err("signal write failed".into()));
                                                }
                                                connected_task.store(false, std::sync::atomic::Ordering::SeqCst);
                                                break;
                                            }
                                        }
                                    }
                                    SignalBrokerCmd::EphemeralBridge {
                                        target_device_id,
                                        session_id,
                                        relay_ws_url,
                                        host_token,
                                        reply_tx,
                                    } => {
                                        if let Ok(json) = serde_json::to_string(
                                            &SignalEnvelope::EphemeralSelfHostedBridge {
                                                target_device_id,
                                                session_id,
                                                relay_ws_url,
                                                host_token,
                                            },
                                        ) {
                                            let res = write_ws_frame(&mut writer, 0x1, json.as_bytes(), true)
                                                .await
                                                .map_err(|e| e.to_string());
                                            let is_err = res.is_err();
                                            let _ = reply_tx.send(res);
                                            if is_err {
                                                connected_task.store(false, std::sync::atomic::Ordering::SeqCst);
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        _ = hb_interval.tick() => {
                            if last_server_rx.elapsed() > Duration::from_secs(28) {
                                connected_task.store(false, std::sync::atomic::Ordering::SeqCst);
                                break;
                            }
                            let _ = write_ws_frame(&mut writer, 0x9, &[], true).await;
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
                                Ok(n) => {
                                    last_server_rx = Instant::now();
                                    rx_buf.extend_from_slice(&chunk[..n]);
                                }
                            }
                        }
                    }
                }
            }
            }

            if *shutdown_rx.borrow() {
                break;
            }
            if !fast_rebind {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = reconnect_rx.changed() => {}
                    _ = tokio::time::sleep(Duration::from_millis(1200)) => {}
                }
            }
        }
    });

    CloudMeshHandle {
        nodes,
        policy,
        connected,
        last_error,
        auth_expired,
        shutdown_tx,
        reconnect_tx,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kuku_proto::RemoteNodeKind;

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
