#![forbid(unsafe_code)]
//! `kuku-relay`: High-performance self-hosted dual-channel relay and peer discovery server
//! for `KuKu Remote` and `KuKuVM`.
//!
//! Architecture & Security guarantees:
//! - `#![forbid(unsafe_code)]` and zero subprocess execution across the entire crate.
//! - Mandatory shared Access Key (`>= 8` characters) verified via length-hiding constant-time
//!   SHA-256 digest comparison, paired with a 64-sharded per-IP failed-authentication limiter.
//! - Unlimited throughput and concurrent sessions by default, supporting dedicated control
//!   (`/v1/relay/{id}`) and media (`/v1/relay/{id}__media`) WebSocket lanes plus the `KRP-UDP`
//!   datagram fast-path.

use std::collections::{HashMap, VecDeque};
use std::hash::{Hash, Hasher};
use std::net::SocketAddr;
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{
    ConnectInfo, DefaultBodyLimit, Extension, Path as AxumPath, Query, Request, State,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use ed25519_dalek::SigningKey;
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{FutureExt, SinkExt, StreamExt};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot, watch};

pub const DEFAULT_PORT: u16 = 17690;
pub const PROTOCOL_VERSION: u32 = 2;
pub const RANDOM_PORT_MIN: u16 = 10_000;
pub const RANDOM_PORT_MAX: u16 = 50_000;
pub const MIN_ACCESS_KEY_LEN: usize = 8;
pub const MAX_ACCESS_KEY_LEN: usize = 256;

const SESSION_SHARDS: usize = 64;
const PEER_SHARDS: usize = 16;
const PEER_TTL_MS: u64 = 40_000;
const PENDING_SESSION_TTL_MS: u64 = 95_000;
const WRITE_TIMEOUT: Duration = Duration::from_secs(12);
const IP_AUTH_FAIL_WINDOW: Duration = Duration::from_secs(60);
const IP_AUTH_FAIL_LIMIT: u32 = 12;
const SOCKET_BUF_BYTES: usize = 8 * 1024 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 64 * 1024;
const DIAG_MAX_BYTES: usize = 32 * 1024 * 1024;

pub fn is_substream_session_id(clean_sid: &str) -> bool {
    if let Some(base) = clean_sid.strip_suffix("__media") {
        return !base.is_empty();
    }
    if let Some((base, idx_s)) = clean_sid.rsplit_once("__media_") {
        return !base.is_empty() && idx_s.parse::<u8>().is_ok_and(|i| i < 16);
    }
    if let Some(base) = clean_sid.strip_suffix("__raw") {
        return !base.is_empty();
    }
    if let Some((base, idx_s)) = clean_sid.rsplit_once("__raw_") {
        return !base.is_empty() && idx_s.parse::<u8>().is_ok_and(|i| i < 16);
    }
    false
}

#[derive(Debug, Clone, Default)]
pub struct RelayConfig {
    /// Mandatory shared Access Key (`>= 8` chars) protecting relay and discovery routes.
    pub access_key: Option<String>,
    /// Optional 64-hex Ed25519 public key fingerprint advertised on `/healthz` and `/whoami`.
    pub server_pubkey_hex: Option<String>,
    /// Optional ceiling on concurrent paired sessions (`0` = unlimited).
    pub max_sessions: usize,
    /// Honor `X-Forwarded-For` / `X-Real-IP` from private reverse proxies (`false` by default).
    pub trust_proxy: bool,
}

struct PendingSession {
    host_slot: Option<oneshot::Sender<WebSocket>>,
    controller_ws: Option<WebSocket>,
    created_at_ms: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PeerAnnounceRequest {
    pub device_id: String,
    #[serde(default)]
    pub peer_code: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub os_platform: String,
    #[serde(default)]
    pub node_kind: serde_json::Value,
    #[serde(default)]
    pub apk_flavor: Option<serde_json::Value>,
    #[serde(default)]
    pub krp_port: u16,
    #[serde(default)]
    pub lan_addrs: Vec<String>,
    #[serde(default)]
    pub requires_pin: bool,
    #[serde(default)]
    pub targets: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerSummary {
    pub device_id: String,
    pub peer_code: String,
    pub display_name: String,
    pub os_platform: String,
    pub node_kind: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apk_flavor: Option<serde_json::Value>,
    pub online: bool,
    pub krp_port: u16,
    #[serde(default)]
    pub lan_addrs: Vec<String>,
    #[serde(default)]
    pub wan_addrs: Vec<String>,
    pub requires_pin: bool,
    #[serde(default)]
    pub targets: Vec<serde_json::Value>,
    pub last_seen_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeersListResponse {
    pub peers: Vec<PeerSummary>,
}

struct UdpSessionPair {
    host_bind_mac: [u8; 16],
    ctrl_bind_mac: [u8; 16],
    host_addr: Option<SocketAddr>,
    ctrl_addr: Option<SocketAddr>,
}

struct PendingStreamPipe {
    tx_to_peer: mpsc::Sender<bytes::Bytes>,
    rx_from_peer: Option<mpsc::Receiver<bytes::Bytes>>,
    created_at_ms: u64,
}

pub struct RelayState {
    pub config: RelayConfig,
    expected_key: String,
    expected_key_sha256: [u8; 32],
    max_sessions: usize,
    trust_proxy: bool,
    pub active_sessions: AtomicUsize,
    pub total_bytes_relayed: AtomicU64,
    pub udp_migrations_total: AtomicU64,
    session_shards: Vec<AsyncMutex<HashMap<String, VecDeque<PendingSession>>>>,
    stream_shards: Vec<AsyncMutex<HashMap<String, VecDeque<PendingStreamPipe>>>>,
    udp_shards: Vec<RwLock<HashMap<u64, UdpSessionPair>>>,
    peer_shards: Vec<AsyncMutex<HashMap<String, PeerSummary>>>,
    ip_auth_shards: Vec<AsyncMutex<HashMap<String, (u32, Instant)>>>,
}

fn hash_shard(key: &str, count: usize) -> usize {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    key.hash(&mut h);
    (h.finish() as usize) & (count - 1)
}

pub fn validate_access_key(raw: Option<&str>) -> Result<String, String> {
    let clean = raw.map(str::trim).unwrap_or("");
    if clean.is_empty() {
        return Err("Access Key is required (unauthenticated relay startup is disabled)".into());
    }
    if clean.len() < MIN_ACCESS_KEY_LEN {
        return Err(format!(
            "Access Key must be at least {MIN_ACCESS_KEY_LEN} characters"
        ));
    }
    if clean.len() > MAX_ACCESS_KEY_LEN {
        return Err(format!(
            "Access Key must not exceed {MAX_ACCESS_KEY_LEN} characters"
        ));
    }
    Ok(clean.to_owned())
}

fn is_valid_session_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(input);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

impl RelayState {
    pub fn try_new(mut config: RelayConfig) -> Result<Arc<Self>, String> {
        let clean_key = validate_access_key(config.access_key.as_deref())?;
        let expected_key_sha256 = sha256_bytes(clean_key.as_bytes());
        config.access_key = Some(clean_key.clone());
        let max_sessions = config.max_sessions;
        let trust_proxy = config.trust_proxy;

        let session_shards = (0..SESSION_SHARDS)
            .map(|_| AsyncMutex::new(HashMap::new()))
            .collect();
        let stream_shards = (0..SESSION_SHARDS)
            .map(|_| AsyncMutex::new(HashMap::new()))
            .collect();
        let udp_shards = (0..SESSION_SHARDS)
            .map(|_| RwLock::new(HashMap::new()))
            .collect();
        let peer_shards = (0..PEER_SHARDS)
            .map(|_| AsyncMutex::new(HashMap::new()))
            .collect();
        let ip_auth_shards = (0..SESSION_SHARDS)
            .map(|_| AsyncMutex::new(HashMap::new()))
            .collect();

        let state = Arc::new(Self {
            config,
            expected_key: clean_key,
            expected_key_sha256,
            max_sessions,
            trust_proxy,
            active_sessions: AtomicUsize::new(0),
            total_bytes_relayed: AtomicU64::new(0),
            udp_migrations_total: AtomicU64::new(0),
            session_shards,
            stream_shards,
            udp_shards,
            peer_shards,
            ip_auth_shards,
        });

        if tokio::runtime::Handle::try_current().is_ok() {
            spawn_maintenance_sweeper(Arc::clone(&state));
        }

        Ok(state)
    }

    pub fn new(config: RelayConfig) -> Arc<Self> {
        Self::try_new(config).expect("valid Access Key (>= 8 chars) is required")
    }

    fn verify_key_constant_time(&self, candidate: &str) -> bool {
        if candidate.is_empty() || candidate.len() > MAX_ACCESS_KEY_LEN {
            return false;
        }
        let cand_hash = sha256_bytes(candidate.as_bytes());
        constant_time_eq(&cand_hash, &self.expected_key_sha256)
    }

    async fn is_ip_rate_limited(&self, ip: &str) -> bool {
        if ip.is_empty() {
            return false;
        }
        let guard = self.ip_auth_shards[hash_shard(ip, SESSION_SHARDS)]
            .lock()
            .await;
        if let Some(&(count, started)) = guard.get(ip) {
            return count >= IP_AUTH_FAIL_LIMIT && started.elapsed() < IP_AUTH_FAIL_WINDOW;
        }
        false
    }

    async fn record_ip_auth_failure(&self, ip: &str) {
        if ip.is_empty() {
            return;
        }
        let mut guard = self.ip_auth_shards[hash_shard(ip, SESSION_SHARDS)]
            .lock()
            .await;
        if guard.len() > 2048 {
            guard.retain(|_, (_, ts)| ts.elapsed() < IP_AUTH_FAIL_WINDOW);
        }
        let entry = guard.entry(ip.to_owned()).or_insert((0, Instant::now()));
        if entry.1.elapsed() >= IP_AUTH_FAIL_WINDOW {
            *entry = (1, Instant::now());
        } else {
            entry.0 = entry.0.saturating_add(1);
        }
    }
}

fn spawn_maintenance_sweeper(state: Arc<RelayState>) {
    tokio::spawn(async move {
        let mut iv = tokio::time::interval(Duration::from_secs(10));
        iv.tick().await;
        loop {
            iv.tick().await;
            let now = now_epoch_ms();
            for shard in &state.session_shards {
                let mut g = shard.lock().await;
                if !g.is_empty() {
                    g.retain(|_, q| {
                        q.retain(|s| now.saturating_sub(s.created_at_ms) < PENDING_SESSION_TTL_MS);
                        !q.is_empty()
                    });
                }
            }
            for shard in &state.stream_shards {
                let mut g = shard.lock().await;
                if !g.is_empty() {
                    g.retain(|_, q| {
                        q.retain(|s| now.saturating_sub(s.created_at_ms) < PENDING_SESSION_TTL_MS);
                        !q.is_empty()
                    });
                }
            }
            for shard in &state.peer_shards {
                let mut g = shard.lock().await;
                if !g.is_empty() {
                    g.retain(|_, p| now.saturating_sub(p.last_seen_ms) < PEER_TTL_MS);
                }
            }
            for shard in &state.ip_auth_shards {
                let mut g = shard.lock().await;
                if !g.is_empty() {
                    g.retain(|_, (_, ts)| ts.elapsed() < IP_AUTH_FAIL_WINDOW);
                }
            }
        }
    });
}

/// Binds a low-latency TCP listener (`SO_REUSEADDR`, `TCP_NODELAY`, `8 MiB` buffers, `4096` backlog).
pub fn bind_tuned_tcp_listener_sync(addr: SocketAddr) -> std::io::Result<std::net::TcpListener> {
    let domain = if addr.is_ipv6() {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let sock = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    let _ = sock.set_reuse_address(true);
    let _ = sock.set_tcp_nodelay(true);
    let _ = sock.set_send_buffer_size(SOCKET_BUF_BYTES);
    let _ = sock.set_recv_buffer_size(SOCKET_BUF_BYTES);
    let ka = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(15))
        .with_interval(Duration::from_secs(5));
    let _ = sock.set_tcp_keepalive(&ka);
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    sock.listen(4096)?;
    Ok(sock.into())
}

pub fn bind_tuned_addr_str_sync(bind_addr: &str) -> std::io::Result<std::net::TcpListener> {
    if let Ok(sock_addr) = bind_addr.parse::<SocketAddr>() {
        return bind_tuned_tcp_listener_sync(sock_addr);
    }
    let std_listener = std::net::TcpListener::bind(bind_addr)?;
    std_listener.set_nonblocking(true)?;
    Ok(std_listener)
}

/// Applies `TCP_NODELAY`, `8 MiB` socket buffers, and `15s` keepalive on every accepted TCP stream.
pub fn tune_accepted_tcp_stream(stream: &mut tokio::net::TcpStream) {
    let _ = stream.set_nodelay(true);
    let sock_ref = socket2::SockRef::from(&*stream);
    let _ = sock_ref.set_send_buffer_size(SOCKET_BUF_BYTES);
    let _ = sock_ref.set_recv_buffer_size(SOCKET_BUF_BYTES);
    let ka = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(15))
        .with_interval(Duration::from_secs(5));
    let _ = sock_ref.set_tcp_keepalive(&ka);
}

/// Binds a companion `16 MiB`-buffered UDP socket on `bind_addr` for `KRP-UDP` datagram forwarding.
pub fn bind_tuned_udp_socket(bind_addr: SocketAddr) -> std::io::Result<tokio::net::UdpSocket> {
    let domain = if bind_addr.is_ipv6() {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    let _ = sock.set_reuse_address(true);
    let _ = sock.set_send_buffer_size(16 * 1024 * 1024);
    let _ = sock.set_recv_buffer_size(16 * 1024 * 1024);
    sock.set_nonblocking(true)?;
    sock.bind(&bind_addr.into())?;
    let std_udp: std::net::UdpSocket = sock.into();
    tokio::net::UdpSocket::from_std(std_udp)
}

pub fn derive_udp_sid(session_id: &str) -> u64 {
    let d = Sha256::digest(format!("kuku-relay-udp-sid-v1:{}", session_id.trim()).as_bytes());
    u64::from_le_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]])
}

pub fn derive_udp_bind_mac(is_host: bool, session_id: &str, access_key: &str) -> [u8; 16] {
    let role = if is_host { "host" } else { "controller" };
    let d = Sha256::digest(
        format!(
            "kuku-relay-udp-bind-v1:{role}:{}:{}",
            session_id.trim(),
            access_key.trim()
        )
        .as_bytes(),
    );
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}

/// Spawns the `KRP-UDP` datagram fast-path pump, rejecting any datagram not bound to an active
/// Access-Key-authenticated WebSocket session.
pub fn spawn_udp_relay(
    udp: tokio::net::UdpSocket,
    state: Arc<RelayState>,
    mut stop_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    const MAGIC: [u8; 2] = *b"KU";
    const PKT_RELAY_BIND: u8 = 0x05;
    const PKT_RELAY_BIND_ACK: u8 = 0x06;
    const PKT_EDGE_ECHO_REQ: u8 = 0x0A;
    const PKT_EDGE_ECHO_RESP: u8 = 0x0B;

    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let mut echo_win = Instant::now();
        let mut echo_cnt = 0u32;
        loop {
            tokio::select! {
                biased;
                _ = stop_rx.changed() => break,
                res = udp.recv_from(&mut buf) => {
                    let Ok((n, src_addr)) = res else {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    };
                    if !(28..=1480).contains(&n) || buf[0..2] != MAGIC {
                        continue;
                    }
                    let kind = buf[2];
                    let dir = buf[3];

                    if kind == PKT_EDGE_ECHO_REQ && n >= 36 {
                        if echo_win.elapsed() >= Duration::from_secs(1) {
                            echo_win = Instant::now();
                            echo_cnt = 0;
                        }
                        if echo_cnt < 1_000 {
                            echo_cnt += 1;
                            let mut resp = [0u8; 28];
                            resp[0..2].copy_from_slice(&MAGIC);
                            resp[2] = PKT_EDGE_ECHO_RESP;
                            resp[4..20].copy_from_slice(&buf[4..20]);
                            resp[20..22].copy_from_slice(&src_addr.port().to_le_bytes());
                            if let std::net::IpAddr::V4(v4) = src_addr.ip() {
                                resp[3] = 1;
                                let oct = v4.octets();
                                resp[22] = oct[0] ^ 0x4B;
                                resp[23] = oct[1] ^ 0x55;
                                resp[24] = oct[2] ^ 0xA5;
                                resp[25] = oct[3] ^ 0x5A;
                            }
                            let _ = udp.send_to(&resp, src_addr).await;
                        }
                        continue;
                    }

                    let Ok(sid_bytes) = <[u8; 8]>::try_from(&buf[4..12]) else {
                        continue;
                    };
                    let udp_sid = u64::from_le_bytes(sid_bytes);
                    let sidx = (udp_sid as usize) & (SESSION_SHARDS - 1);

                    if kind == PKT_RELAY_BIND {
                        if n != 36 {
                            continue;
                        }
                        let mut ack_ok = false;
                        let mut migrated = false;
                        if let Ok(mut guard) = state.udp_shards[sidx].write()
                            && let Some(pair) = guard.get_mut(&udp_sid)
                        {
                            if dir == 1 && constant_time_eq(&buf[20..36], &pair.host_bind_mac) {
                                if pair.host_addr.is_some_and(|p| p != src_addr) {
                                    migrated = true;
                                }
                                pair.host_addr = Some(src_addr);
                                ack_ok = true;
                            } else if dir == 0 && constant_time_eq(&buf[20..36], &pair.ctrl_bind_mac) {
                                if pair.ctrl_addr.is_some_and(|p| p != src_addr) {
                                    migrated = true;
                                }
                                pair.ctrl_addr = Some(src_addr);
                                ack_ok = true;
                            }
                        }
                        if migrated {
                            state.udp_migrations_total.fetch_add(1, Ordering::Relaxed);
                        }
                        if ack_ok {
                            let mut ack = [0u8; 20];
                            ack[0..2].copy_from_slice(&MAGIC);
                            ack[2] = PKT_RELAY_BIND_ACK;
                            ack[3] = if dir == 1 { 0 } else { 1 };
                            ack[4..20].copy_from_slice(&buf[4..20]);
                            let _ = udp.send_to(&ack, src_addr).await;
                        }
                        continue;
                    }

                    // Forward-compatible KRP-UDP datagram forwarding (`0x01..=0x3F`, excluding bind/echo control frames)
                    if kind == 0
                        || kind > 0x3F
                        || matches!(kind, PKT_RELAY_BIND_ACK | PKT_EDGE_ECHO_REQ | PKT_EDGE_ECHO_RESP)
                    {
                        continue;
                    }

                    let dst_opt = state.udp_shards[sidx].read().ok().and_then(|guard| {
                        let pair = guard.get(&udp_sid)?;
                        if dir == 0 && pair.ctrl_addr == Some(src_addr) {
                            pair.host_addr
                        } else if dir == 1 && pair.host_addr == Some(src_addr) {
                            pair.ctrl_addr
                        } else {
                            None
                        }
                    });
                    if let Some(dst) = dst_opt {
                        state.total_bytes_relayed.fetch_add(n as u64, Ordering::Relaxed);
                        let _ = udp.send_to(&buf[..n], dst).await;
                    }
                }
            }
        }
    })
}

pub fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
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

pub fn derive_peer_code(device_id: &str) -> String {
    let digest = Sha256::digest(device_id.trim().as_bytes());
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&digest[..8]);
    let val = u64::from_le_bytes(bytes);
    let code = 100_000_000 + (val % 900_000_000);
    format!("{code:09}")
}

pub fn normalize_peer_code(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect()
}

#[derive(Debug, Clone, Serialize)]
pub struct GeneratedKeypair {
    pub private_seed_hex: String,
    pub public_key_hex: String,
}

/// Generates a fresh Ed25519 keypair hex pair using OS CSPRNG.
pub fn generate_ed25519_keypair() -> GeneratedKeypair {
    let mut seed = [0u8; 32];
    rand::rng().fill_bytes(&mut seed);
    let sk = SigningKey::from_bytes(&seed);
    GeneratedKeypair {
        private_seed_hex: hex_encode(&seed),
        public_key_hex: hex_encode(&sk.verifying_key().to_bytes()),
    }
}

/// Generates a URL-safe 128-bit random Access Key (`kuku_<32 hex chars>`) using OS CSPRNG.
pub fn generate_access_key() -> String {
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    format!("kuku_{}", hex_encode(&bytes))
}

/// Picks an available random TCP port in `10000..=50000` (falling back to OS ephemeral if needed).
pub fn bind_random_high_port_sync(host: &str) -> std::io::Result<std::net::TcpListener> {
    let span = u32::from(RANDOM_PORT_MAX - RANDOM_PORT_MIN) + 1;
    for _ in 0..48 {
        let candidate = RANDOM_PORT_MIN + (rand::rng().next_u32() % span) as u16;
        if let Ok(listener) = bind_tuned_addr_str_sync(&format!("{host}:{candidate}")) {
            return Ok(listener);
        }
    }
    bind_tuned_addr_str_sync(&format!("{host}:0"))
}

/// Resolves the host's primary outbound interface IP via local routing table lookup (0 packets sent).
pub fn detect_primary_local_ip() -> String {
    if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0")
        && sock.connect("1.1.1.1:80").is_ok()
        && let Ok(addr) = sock.local_addr()
    {
        let ip = addr.ip().to_string();
        if !ip.starts_with("127.") && ip != "0.0.0.0" {
            return ip;
        }
    }
    "127.0.0.1".to_owned()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn build_router(state: Arc<RelayState>) -> Router {
    let stream_routes = Router::new()
        .route(
            "/v1/stream/{session_id}",
            get(http_stream_tunnel).post(http_stream_tunnel),
        )
        .layer(DefaultBodyLimit::disable());
    let diag_routes = Router::new()
        .route(
            "/v1/diag/speedtest",
            get(api_diag_speedtest_down).post(api_diag_speedtest_up),
        )
        .layer(DefaultBodyLimit::max(DIAG_MAX_BYTES));

    Router::new()
        .route("/healthz", get(api_healthz))
        .route("/v1/healthz", get(api_healthz))
        .route("/v1/relay/capabilities", get(api_capabilities))
        .route("/v1/diag/ping", get(api_diag_ping))
        .route("/v1/rendezvous/whoami", get(api_whoami))
        .route("/v1/self-hosted/announce", post(api_announce))
        .route("/v1/self-hosted/peers", get(api_peers))
        .route("/v1/relay/{session_id}", get(ws_relay_upgrade))
        .layer(DefaultBodyLimit::max(MAX_HTTP_BODY_BYTES))
        .merge(diag_routes)
        .merge(stream_routes)
        .with_state(state)
}

#[derive(Deserialize, Default)]
struct TokenQuery {
    #[serde(default)]
    token: String,
}

async fn verify_access_key_guarded(
    state: &RelayState,
    headers: &HeaderMap,
    query_token: &str,
    peer_ip: &str,
) -> Option<Response> {
    if state.is_ip_rate_limited(peer_ip).await {
        return Some(
            (
                StatusCode::TOO_MANY_REQUESTS,
                Json(serde_json::json!({ "error": "too many failed key attempts; temporarily rate limited" })),
            )
                .into_response(),
        );
    }

    let provided = if !query_token.trim().is_empty() {
        query_token.trim()
    } else if let Some(auth) = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")))
    {
        auth.trim()
    } else if let Some(k) = headers.get("x-kuku-relay-key").and_then(|v| v.to_str().ok()) {
        k.trim()
    } else {
        ""
    };

    if !state.verify_key_constant_time(provided) {
        state.record_ip_auth_failure(peer_ip).await;
        return Some(
            (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": "missing or invalid access key" })),
            )
                .into_response(),
        );
    }
    None
}

fn is_local_or_private_proxy(addr: SocketAddr) -> bool {
    match addr.ip() {
        std::net::IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
        std::net::IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local(),
    }
}

fn extract_peer_ip(trust_proxy: bool, headers: &HeaderMap, peer: Option<SocketAddr>) -> (String, String) {
    if trust_proxy && peer.map(is_local_or_private_proxy).unwrap_or(false) {
        for hdr in ["x-forwarded-for", "x-real-ip"] {
            if let Some(val) = headers.get(hdr).and_then(|v| v.to_str().ok())
                && let Some(ip) = val.split(',').next().map(str::trim).filter(|s| !s.is_empty())
                && ip.parse::<std::net::IpAddr>().is_ok()
            {
                return (
                    ip.to_owned(),
                    peer.map(|a| a.to_string()).unwrap_or_else(|| ip.to_owned()),
                );
            }
        }
    }
    match peer {
        Some(addr) => (addr.ip().to_string(), addr.to_string()),
        None => (String::new(), String::new()),
    }
}

fn capabilities_json() -> serde_json::Value {
    serde_json::json!({
        "protocol_version": PROTOCOL_VERSION,
        "max_parallel_lanes": 8,
        "supports_raw_stream": true,
        "supports_udp_fast": true,
        "supports_diag_speedtest": true,
        "socket_buf_mb": 8,
        "effective_session_kbps": 0,
    })
}

async fn api_healthz(State(state): State<Arc<RelayState>>) -> Response {
    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({
            "ok": true,
            "runtime": "kuku-relay",
            "version": env!("CARGO_PKG_VERSION"),
            "protocol_version": PROTOCOL_VERSION,
            "auth_required": true,
            "server_pubkey_hex": state.config.server_pubkey_hex,
            "active_sessions": state.active_sessions.load(Ordering::Relaxed),
            "max_sessions": state.max_sessions,
            "total_bytes_relayed": state.total_bytes_relayed.load(Ordering::Relaxed),
            "udp_migrations_total": state.udp_migrations_total.load(Ordering::Relaxed),
            "udp_fast_enabled": true,
            "capabilities": capabilities_json(),
        })),
    )
        .into_response()
}

async fn api_capabilities() -> Response {
    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(capabilities_json()),
    )
        .into_response()
}

#[derive(Deserialize, Default)]
struct DiagPingQuery {
    #[serde(default)]
    ts: u64,
}

async fn api_diag_ping(Query(q): Query<DiagPingQuery>) -> Response {
    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({
            "ok": true,
            "runtime": "kuku-relay",
            "ts": q.ts,
            "server_ms": now_epoch_ms(),
            "protocol_version": PROTOCOL_VERSION,
        })),
    )
        .into_response()
}

#[derive(Deserialize, Default)]
struct DiagSpeedtestQuery {
    #[serde(default)]
    token: String,
    #[serde(default = "default_diag_bytes")]
    bytes: usize,
}

fn default_diag_bytes() -> usize {
    4 * 1024 * 1024
}

async fn api_diag_speedtest_down(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
    Query(q): Query<DiagSpeedtestQuery>,
) -> Response {
    let (observed_ip, _) = extract_peer_ip(
        state.trust_proxy,
        &headers,
        connect.map(|Extension(ConnectInfo(a))| a),
    );
    if let Some(resp) = verify_access_key_guarded(&state, &headers, &q.token, &observed_ip).await {
        return resp;
    }
    let total = q.bytes.clamp(64 * 1024, DIAG_MAX_BYTES);
    let blk = bytes::Bytes::from(vec![0x5Au8; 64 * 1024]);
    let stream = futures_util::stream::unfold(total, move |rem| {
        let b = blk.clone();
        async move {
            if rem == 0 {
                None
            } else {
                let n = rem.min(b.len());
                Some((Ok::<bytes::Bytes, std::io::Error>(b.slice(0..n)), rem - n))
            }
        }
    });
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_LENGTH, total.to_string())
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from_stream(stream))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn api_diag_speedtest_up(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
    Query(q): Query<DiagSpeedtestQuery>,
    req: Request,
) -> Response {
    let (observed_ip, _) = extract_peer_ip(
        state.trust_proxy,
        &headers,
        connect.map(|Extension(ConnectInfo(a))| a),
    );
    if let Some(resp) = verify_access_key_guarded(&state, &headers, &q.token, &observed_ip).await {
        return resp;
    }
    let started = Instant::now();
    let mut s = req.into_body().into_data_stream();
    let mut received: usize = 0;
    while let Some(Ok(chunk)) = s.next().await {
        received = received.saturating_add(chunk.len());
        if received > DIAG_MAX_BYTES {
            break;
        }
    }
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    let rx_mbps = if elapsed_ms > 0.1 {
        ((received as f64) * 8.0) / (elapsed_ms * 1000.0)
    } else {
        0.0
    };
    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({
            "ok": true,
            "received_bytes": received,
            "elapsed_ms": elapsed_ms,
            "rx_mbps": rx_mbps,
        })),
    )
        .into_response()
}

async fn api_whoami(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let (observed_ip, observed_addr) = extract_peer_ip(
        state.trust_proxy,
        &headers,
        connect.map(|Extension(ConnectInfo(a))| a),
    );
    if let Some(resp) = verify_access_key_guarded(&state, &headers, &q.token, &observed_ip).await {
        return resp;
    }
    Json(serde_json::json!({
        "observed_ip": observed_ip,
        "observed_addr": observed_addr,
        "protocol_version": PROTOCOL_VERSION,
        "server_pubkey_hex": state.config.server_pubkey_hex,
        "node_pubkey_hex": state.config.server_pubkey_hex,
    }))
    .into_response()
}

async fn api_announce(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(req): Json<PeerAnnounceRequest>,
) -> Response {
    let (observed_ip, _) = extract_peer_ip(
        state.trust_proxy,
        &headers,
        connect.map(|Extension(ConnectInfo(a))| a),
    );
    if let Some(resp) = verify_access_key_guarded(&state, &headers, &q.token, &observed_ip).await {
        return resp;
    }
    let clean_device = req.device_id.trim().to_owned();
    if clean_device.is_empty() || clean_device.len() > 128 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "device_id must be 1..=128 chars" })),
        )
            .into_response();
    }
    if req.lan_addrs.len() > 32 || req.targets.len() > 64 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "announce payload exceeds bounds" })),
        )
            .into_response();
    }
    let lan_addrs: Vec<String> = req
        .lan_addrs
        .into_iter()
        .filter(|a| !a.trim().is_empty() && a.len() <= 96)
        .collect();

    let peer_code = {
        let normalized = normalize_peer_code(&req.peer_code);
        if normalized.is_empty() || normalized.len() > 32 {
            derive_peer_code(&clean_device)
        } else {
            normalized
        }
    };
    let mut wan_addrs = Vec::new();
    if req.krp_port > 0
        && !observed_ip.is_empty()
        && !matches!(observed_ip.as_str(), "127.0.0.1" | "::1" | "localhost")
    {
        wan_addrs.push(format!("{observed_ip}:{}", req.krp_port));
    }
    let now = now_epoch_ms();
    let summary = PeerSummary {
        device_id: clean_device.clone(),
        peer_code: peer_code.clone(),
        display_name: if req.display_name.trim().is_empty() {
            clean_device.clone()
        } else {
            req.display_name.trim().chars().take(96).collect()
        },
        os_platform: req.os_platform.chars().take(32).collect(),
        node_kind: req.node_kind,
        apk_flavor: req.apk_flavor,
        online: true,
        krp_port: req.krp_port,
        lan_addrs,
        wan_addrs,
        requires_pin: req.requires_pin,
        targets: req.targets,
        last_seen_ms: now,
    };
    {
        let shard = &state.peer_shards[hash_shard(&clean_device, PEER_SHARDS)];
        let mut peers = shard.lock().await;
        if peers.len() >= 8192 {
            peers.retain(|_, p| now.saturating_sub(p.last_seen_ms) < PEER_TTL_MS);
        }
        if peers.len() < 8192 || peers.contains_key(&clean_device) {
            peers.insert(clean_device, summary);
        }
    }
    Json(serde_json::json!({
        "ok": true,
        "peer_code": peer_code,
        "observed_ip": observed_ip,
    }))
    .into_response()
}

async fn api_peers(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let (observed_ip, _) = extract_peer_ip(
        state.trust_proxy,
        &headers,
        connect.map(|Extension(ConnectInfo(a))| a),
    );
    if let Some(resp) = verify_access_key_guarded(&state, &headers, &q.token, &observed_ip).await {
        return resp;
    }
    let now = now_epoch_ms();
    let mut list = Vec::new();
    for shard in &state.peer_shards {
        let peers = shard.lock().await;
        for p in peers.values() {
            if now.saturating_sub(p.last_seen_ms) < PEER_TTL_MS {
                list.push(p.clone());
            }
        }
    }
    list.sort_by(|a, b| {
        a.display_name
            .cmp(&b.display_name)
            .then(a.device_id.cmp(&b.device_id))
    });
    Json(PeersListResponse { peers: list }).into_response()
}

#[derive(Deserialize)]
struct RelayUpgradeQuery {
    #[serde(default)]
    role: String,
    #[serde(default)]
    token: String,
}

async fn ws_relay_upgrade(
    ws: WebSocketUpgrade,
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
    AxumPath(session_id): AxumPath<String>,
    Query(q): Query<RelayUpgradeQuery>,
) -> Response {
    let clean_sid = session_id.trim();
    if !is_valid_session_id(clean_sid) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "invalid session_id" })),
        )
            .into_response();
    }
    let role = q.role.trim();
    if role != "host" && role != "controller" {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "role must be 'host' or 'controller'" })),
        )
            .into_response();
    }
    let (observed_ip, _) = extract_peer_ip(
        state.trust_proxy,
        &headers,
        connect.map(|Extension(ConnectInfo(a))| a),
    );
    if let Some(resp) = verify_access_key_guarded(&state, &headers, &q.token, &observed_ip).await {
        return resp;
    }
    let is_substream = is_substream_session_id(clean_sid);
    if !is_substream
        && state.max_sessions > 0
        && state.active_sessions.load(Ordering::Relaxed) >= state.max_sessions
    {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "error": "max_sessions ceiling reached" })),
        )
            .into_response();
    }

    let caps_str = capabilities_json().to_string();
    let sid_owned = clean_sid.to_owned();
    let role_owned = role.to_owned();
    let mut resp = ws
        .write_buffer_size(256 * 1024)
        .max_write_buffer_size(8 * 1024 * 1024)
        .max_frame_size(8 * 1024 * 1024)
        .max_message_size(16 * 1024 * 1024)
        .on_upgrade(move |socket| handle_relay_pair(socket, state, sid_owned, role_owned));
    if let Ok(hv) = HeaderValue::from_str(&caps_str) {
        resp.headers_mut().insert("x-kuku-relay-caps", hv);
    }
    resp
}

async fn http_stream_tunnel(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
    AxumPath(session_id): AxumPath<String>,
    Query(q): Query<RelayUpgradeQuery>,
    req: Request,
) -> Response {
    let clean_sid = session_id.trim();
    if !is_valid_session_id(clean_sid) {
        return (StatusCode::BAD_REQUEST, "invalid session_id").into_response();
    }
    let role = q.role.trim();
    if role != "host" && role != "controller" {
        return (StatusCode::BAD_REQUEST, "role must be 'host' or 'controller'").into_response();
    }
    let (observed_ip, _) = extract_peer_ip(
        state.trust_proxy,
        &headers,
        connect.map(|Extension(ConnectInfo(a))| a),
    );
    if let Some(resp) = verify_access_key_guarded(&state, &headers, &q.token, &observed_ip).await {
        return resp;
    }
    let pipe_key = format!("{clean_sid}__stream");
    let sidx = hash_shard(&pipe_key, SESSION_SHARDS);
    let now = now_epoch_ms();
    let (my_tx, my_rx) = mpsc::channel::<bytes::Bytes>(64);
    let paired_opt = {
        let mut guard = state.stream_shards[sidx].lock().await;
        if let Some(queue) = guard.get_mut(&pipe_key)
            && let Some(mut entry) = queue.pop_front()
            && let Some(peer_rx) = entry.rx_from_peer.take()
        {
            if queue.is_empty() {
                guard.remove(&pipe_key);
            }
            Some((entry.tx_to_peer, peer_rx))
        } else {
            None
        }
    };
    let (tx_to_peer, mut rx_from_peer) = if let Some(pair) = paired_opt {
        let _ = my_tx;
        let _ = my_rx;
        pair
    } else {
        let (peer_in_tx, peer_in_rx) = mpsc::channel::<bytes::Bytes>(64);
        {
            let mut guard = state.stream_shards[sidx].lock().await;
            let q = guard.entry(pipe_key).or_default();
            if q.len() >= 16 {
                return (StatusCode::SERVICE_UNAVAILABLE, "pending stream queue full")
                    .into_response();
            }
            q.push_back(PendingStreamPipe {
                tx_to_peer: my_tx,
                rx_from_peer: Some(peer_in_rx),
                created_at_ms: now,
            });
        }
        (peer_in_tx, my_rx)
    };
    let st_in = Arc::clone(&state);
    let mut in_stream = req.into_body().into_data_stream();
    tokio::spawn(async move {
        while let Some(Ok(chunk)) = in_stream.next().await {
            if chunk.is_empty() {
                continue;
            }
            st_in
                .total_bytes_relayed
                .fetch_add(chunk.len() as u64, Ordering::Relaxed);
            if tx_to_peer.send(chunk).await.is_err() {
                break;
            }
        }
    });
    let out_stream = futures_util::stream::poll_fn(move |cx| {
        rx_from_peer
            .poll_recv(cx)
            .map(|opt| opt.map(Ok::<bytes::Bytes, std::io::Error>))
    });
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from_stream(out_stream))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn handle_relay_pair(
    socket: WebSocket,
    state: Arc<RelayState>,
    session_id: String,
    role: String,
) {
    let sidx = hash_shard(&session_id, SESSION_SHARDS);
    let peer_opt = {
        let mut guard = state.session_shards[sidx].lock().await;
        let now = now_epoch_ms();
        if role == "controller" {
            let mut sock_opt = Some(socket);
            if let Some(queue) = guard.get_mut(&session_id) {
                while queue.front().is_some_and(|e| e.host_slot.is_some()) {
                    let Some(mut entry) = queue.pop_front() else {
                        break;
                    };
                    if let Some(host_tx) = entry.host_slot.take()
                        && let Some(sock) = sock_opt.take()
                    {
                        match host_tx.send(sock) {
                            Ok(()) => break,
                            Err(returned) => {
                                sock_opt = Some(returned);
                            }
                        }
                    }
                }
                if queue.is_empty() {
                    guard.remove(&session_id);
                }
            }
            if let Some(sock) = sock_opt {
                let q = guard.entry(session_id.clone()).or_default();
                if q.len() < 32 {
                    q.push_back(PendingSession {
                        host_slot: None,
                        controller_ws: Some(sock),
                        created_at_ms: now,
                    });
                }
            }
            None
        } else {
            let mut popped_ctrl = None;
            if let Some(queue) = guard.get_mut(&session_id) {
                if let Some(mut entry) = queue
                    .front()
                    .is_some_and(|e| e.controller_ws.is_some())
                    .then(|| queue.pop_front())
                    .flatten()
                {
                    popped_ctrl = entry.controller_ws.take();
                }
                if queue.is_empty() {
                    guard.remove(&session_id);
                }
            }
            if let Some(ctrl_ws) = popped_ctrl {
                Some((socket, ctrl_ws))
            } else {
                let (tx, rx) = oneshot::channel();
                let q = guard.entry(session_id.clone()).or_default();
                if q.len() >= 32 {
                    return;
                }
                q.push_back(PendingSession {
                    host_slot: Some(tx),
                    controller_ws: None,
                    created_at_ms: now,
                });
                drop(guard);
                let res = match tokio::time::timeout(Duration::from_secs(90), rx).await {
                    Ok(Ok(ctrl_ws)) => Some((socket, ctrl_ws)),
                    _ => None,
                };
                if res.is_none() {
                    let mut g = state.session_shards[sidx].lock().await;
                    if let Some(q) = g.get_mut(&session_id) {
                        q.retain(|s| s.host_slot.as_ref().is_some_and(|tx| !tx.is_closed()));
                        if q.is_empty() {
                            g.remove(&session_id);
                        }
                    }
                }
                res
            }
        }
    };

    let Some((host_ws, ctrl_ws)) = peer_opt else {
        return;
    };

    bridge_two_ws(host_ws, ctrl_ws, state, &session_id).await;
}

struct ActiveSessionGuard<'a>(&'a AtomicUsize);
impl Drop for ActiveSessionGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

#[inline]
fn map_zero_copy_msg(m: Message, state: &RelayState) -> ControlFlow<(), Option<Message>> {
    match m {
        Message::Close(_) => ControlFlow::Break(()),
        Message::Binary(b) => {
            state
                .total_bytes_relayed
                .fetch_add(b.len() as u64, Ordering::Relaxed);
            ControlFlow::Continue(Some(Message::Binary(b)))
        }
        Message::Text(t) => {
            state
                .total_bytes_relayed
                .fetch_add(t.len() as u64, Ordering::Relaxed);
            ControlFlow::Continue(Some(Message::Text(t)))
        }
        Message::Ping(_) | Message::Pong(_) => ControlFlow::Continue(None),
    }
}

async fn pump_one_way(
    mut rx: SplitStream<WebSocket>,
    mut tx: SplitSink<WebSocket, Message>,
    state: Arc<RelayState>,
) {
    let mut ping_iv = tokio::time::interval(Duration::from_secs(25));
    ping_iv.tick().await;

    loop {
        tokio::select! {
            biased;
            msg = rx.next() => {
                let Some(Ok(first)) = msg else { break; };
                match map_zero_copy_msg(first, &state) {
                    ControlFlow::Break(()) => {
                        let _ = tokio::time::timeout(
                            Duration::from_secs(2),
                            tx.send(Message::Close(None)),
                        ).await;
                        break;
                    }
                    ControlFlow::Continue(None) => {}
                    ControlFlow::Continue(Some(first_out)) => {
                        if tokio::time::timeout(WRITE_TIMEOUT, tx.feed(first_out))
                            .await
                            .ok()
                            .and_then(Result::ok)
                            .is_none()
                        {
                            break;
                        }
                        let mut should_exit = false;
                        let mut send_close = false;
                        for _ in 0..31 {
                            let Some(ready) = rx.next().now_or_never() else {
                                break;
                            };
                            let Some(Ok(next_m)) = ready else {
                                should_exit = true;
                                break;
                            };
                            match map_zero_copy_msg(next_m, &state) {
                                ControlFlow::Break(()) => {
                                    send_close = true;
                                    should_exit = true;
                                    break;
                                }
                                ControlFlow::Continue(Some(out_m)) => {
                                    if tokio::time::timeout(WRITE_TIMEOUT, tx.feed(out_m))
                                        .await
                                        .ok()
                                        .and_then(Result::ok)
                                        .is_none()
                                    {
                                        should_exit = true;
                                        break;
                                    }
                                }
                                ControlFlow::Continue(None) => {}
                            }
                        }
                        if tokio::time::timeout(WRITE_TIMEOUT, tx.flush())
                            .await
                            .ok()
                            .and_then(Result::ok)
                            .is_none()
                        {
                            break;
                        }
                        if send_close {
                            let _ = tokio::time::timeout(
                                Duration::from_secs(2),
                                tx.send(Message::Close(None)),
                            ).await;
                        }
                        if should_exit {
                            break;
                        }
                    }
                }
            }
            _ = ping_iv.tick() => {
                if tokio::time::timeout(
                    Duration::from_secs(5),
                    tx.send(Message::Ping(bytes::Bytes::new())),
                )
                .await
                .ok()
                .and_then(Result::ok)
                .is_none()
                {
                    break;
                }
            }
        }
    }
}

async fn bridge_two_ws(
    host_ws: WebSocket,
    ctrl_ws: WebSocket,
    state: Arc<RelayState>,
    session_id: &str,
) {
    let is_media_lane = is_substream_session_id(session_id);
    let _active_guard = if !is_media_lane {
        state.active_sessions.fetch_add(1, Ordering::Relaxed);
        Some(ActiveSessionGuard(&state.active_sessions))
    } else {
        None
    };

    let udp_sid = derive_udp_sid(session_id);
    let udp_sidx = (udp_sid as usize) & (SESSION_SHARDS - 1);
    if !is_media_lane
        && let Ok(mut ug) = state.udp_shards[udp_sidx].write()
    {
        ug.insert(
            udp_sid,
            UdpSessionPair {
                host_bind_mac: derive_udp_bind_mac(true, session_id, &state.expected_key),
                ctrl_bind_mac: derive_udp_bind_mac(false, session_id, &state.expected_key),
                host_addr: None,
                ctrl_addr: None,
            },
        );
    }

    let (host_tx, host_rx) = host_ws.split();
    let (ctrl_tx, ctrl_rx) = ctrl_ws.split();

    let mut h2c = tokio::spawn(pump_one_way(host_rx, ctrl_tx, Arc::clone(&state)));
    let mut c2h = tokio::spawn(pump_one_way(ctrl_rx, host_tx, Arc::clone(&state)));

    tokio::select! {
        _ = &mut h2c => {
            c2h.abort();
        }
        _ = &mut c2h => {
            h2c.abort();
        }
    }

    if !is_media_lane
        && let Ok(mut ug) = state.udp_shards[udp_sidx].write()
    {
        ug.remove(&udp_sid);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};

    async fn http_request_with_headers(
        port: u16,
        method: &str,
        path: &str,
        extra_headers: &[(&str, &str)],
        body: Option<&str>,
    ) -> (u16, String) {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut hdrs = String::new();
        for (k, v) in extra_headers {
            hdrs.push_str(&format!("{k}: {v}\r\n"));
        }
        let req = match body {
            Some(b) => format!(
                "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{hdrs}Connection: close\r\n\r\n{b}",
                b.len()
            ),
            None => format!(
                "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{hdrs}Connection: close\r\n\r\n"
            ),
        };
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8_lossy(&raw).into_owned();
        let (head, body_part) = text.split_once("\r\n\r\n").unwrap();
        let status = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u16>()
            .unwrap();
        (status, body_part.to_owned())
    }

    async fn http_request(port: u16, method: &str, path: &str, body: Option<&str>) -> (u16, String) {
        http_request_with_headers(port, method, path, &[], body).await
    }

    async fn ws_connect(port: u16, path: &str) -> Result<(TcpStream, Vec<u8>), u16> {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            let n = stream.read(&mut tmp).await.unwrap();
            assert!(n > 0, "unexpected EOF during WS handshake");
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buf[..pos]);
                let status = head
                    .lines()
                    .next()
                    .unwrap()
                    .split_whitespace()
                    .nth(1)
                    .unwrap()
                    .parse::<u16>()
                    .unwrap();
                if status == 101 {
                    return Ok((stream, buf[pos + 4..].to_vec()));
                }
                return Err(status);
            }
        }
    }

    fn encode_client_binary_frame(payload: &[u8]) -> Vec<u8> {
        let mask = [0x11u8, 0x22, 0x33, 0x44];
        let mut out = Vec::with_capacity(6 + payload.len());
        out.push(0x82);
        assert!(payload.len() < 126);
        out.push(0x80 | (payload.len() as u8));
        out.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            out.push(b ^ mask[i & 3]);
        }
        out
    }

    #[test]
    fn key_validation_and_unlimited_defaults_work() {
        assert!(RelayState::try_new(RelayConfig::default()).is_err());
        assert!(
            RelayState::try_new(RelayConfig {
                access_key: Some("short".into()),
                ..RelayConfig::default()
            })
            .is_err()
        );
        let key = generate_access_key();
        assert!(key.starts_with("kuku_") && key.len() == 37);
        let st = RelayState::try_new(RelayConfig {
            access_key: Some(key.clone()),
            ..RelayConfig::default()
        })
        .unwrap();
        assert_eq!(st.max_sessions, 0, "unlimited sessions by default");
        assert!(st.verify_key_constant_time(&key));
        assert!(!st.verify_key_constant_time("wrong-secret-key"));

        let kp = generate_ed25519_keypair();
        assert_eq!(kp.private_seed_hex.len(), 64);
        assert_eq!(kp.public_key_hex.len(), 64);
        assert_eq!(normalize_peer_code(" 384 920-174 "), "384920174");
    }

    #[tokio::test]
    async fn dual_channel_bridge_udp_fastpath_and_spoof_resistant_rate_limit_work() {
        let secret = "my-private-node-key";
        let state = RelayState::new(RelayConfig {
            access_key: Some(secret.into()),
            server_pubkey_hex: Some("bb".repeat(32)),
            max_sessions: 0,
            trust_proxy: false,
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let udp_sock = bind_tuned_udp_socket(SocketAddr::from(([127, 0, 0, 1], port))).unwrap();
        let (udp_stop_tx, udp_stop_rx) = watch::channel(false);
        let udp_task = spawn_udp_relay(udp_sock, Arc::clone(&state), udp_stop_rx);

        let app = build_router(Arc::clone(&state));
        let srv = tokio::spawn(async move {
            use axum::serve::ListenerExt;
            axum::serve(
                listener.tap_io(tune_accepted_tcp_stream),
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let (st_health, health_body) = http_request(port, "GET", "/healthz", None).await;
        assert_eq!(st_health, 200);
        let health: serde_json::Value = serde_json::from_str(&health_body).unwrap();
        assert_eq!(health["runtime"], "kuku-relay");
        assert_eq!(health["max_sessions"], 0);

        // Unauthenticated requests are rejected
        assert_eq!(http_request(port, "GET", "/v1/rendezvous/whoami", None).await.0, 401);
        assert_eq!(
            http_request(port, "GET", &format!("/v1/rendezvous/whoami?token={secret}"), None)
                .await
                .0,
            200
        );

        // Invalid session_id characters rejected
        assert_eq!(
            ws_connect(port, &format!("/v1/relay/bad$id?role=host&token={secret}"))
                .await
                .unwrap_err(),
            400
        );

        // Primary control lane + dedicated `__media` lane pair independently in parallel
        let (mut ctrl_ws, _) =
            ws_connect(port, &format!("/v1/relay/room-alpha?role=controller&token={secret}"))
                .await
                .unwrap();
        let (mut host_ws, mut host_leftover) =
            ws_connect(port, &format!("/v1/relay/room-alpha?role=host&token={secret}"))
                .await
                .unwrap();
        let (mut ctrl_media, _) = ws_connect(
            port,
            &format!("/v1/relay/room-alpha__media?role=controller&token={secret}"),
        )
        .await
        .unwrap();
        let (mut host_media, mut media_leftover) = ws_connect(
            port,
            &format!("/v1/relay/room-alpha__media?role=host&token={secret}"),
        )
        .await
        .unwrap();

        ctrl_ws
            .write_all(&encode_client_binary_frame(b"CTRL_PING"))
            .await
            .unwrap();
        host_media
            .write_all(&encode_client_binary_frame(b"VIDEO_NAL"))
            .await
            .unwrap();

        let mut tmp = [0u8; 64];
        while host_leftover.len() < 11 {
            let n = host_ws.read(&mut tmp).await.unwrap();
            host_leftover.extend_from_slice(&tmp[..n]);
        }
        assert_eq!(&host_leftover[2..11], b"CTRL_PING");

        while media_leftover.len() < 11 {
            let n = ctrl_media.read(&mut tmp).await.unwrap();
            media_leftover.extend_from_slice(&tmp[..n]);
        }
        assert_eq!(&media_leftover[2..11], b"VIDEO_NAL");

        // Verify authenticated KRP-UDP bind & forwarding for `room-alpha`
        let udp_sid = derive_udp_sid("room-alpha");
        let host_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ctrl_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let mut bind_host = [0u8; 36];
        bind_host[0..2].copy_from_slice(b"KU");
        bind_host[2] = 0x05;
        bind_host[3] = 1;
        bind_host[4..12].copy_from_slice(&udp_sid.to_le_bytes());
        bind_host[20..36].copy_from_slice(&derive_udp_bind_mac(true, "room-alpha", secret));
        host_udp.send_to(&bind_host, ("127.0.0.1", port)).await.unwrap();
        let mut ack_buf = [0u8; 32];
        let (ack_n, _) = host_udp.recv_from(&mut ack_buf).await.unwrap();
        assert_eq!(ack_n, 20);
        assert_eq!(ack_buf[2], 0x06);

        let mut bind_ctrl = [0u8; 36];
        bind_ctrl[0..2].copy_from_slice(b"KU");
        bind_ctrl[2] = 0x05;
        bind_ctrl[3] = 0;
        bind_ctrl[4..12].copy_from_slice(&udp_sid.to_le_bytes());
        bind_ctrl[20..36].copy_from_slice(&derive_udp_bind_mac(false, "room-alpha", secret));
        ctrl_udp.send_to(&bind_ctrl, ("127.0.0.1", port)).await.unwrap();
        let (ack_n2, _) = ctrl_udp.recv_from(&mut ack_buf).await.unwrap();
        assert_eq!(ack_n2, 20);

        let mut video_pkt = [0u8; 32];
        video_pkt[0..2].copy_from_slice(b"KU");
        video_pkt[2] = 0x04;
        video_pkt[3] = 1;
        video_pkt[4..12].copy_from_slice(&udp_sid.to_le_bytes());
        video_pkt[20..32].copy_from_slice(b"UDP_FRAME_OK");
        host_udp.send_to(&video_pkt, ("127.0.0.1", port)).await.unwrap();
        let mut recv_pkt = [0u8; 64];
        let (rn, _) = ctrl_udp.recv_from(&mut recv_pkt).await.unwrap();
        assert_eq!(&recv_pkt[20..rn], b"UDP_FRAME_OK");

        // Spoofed X-Forwarded-For headers MUST NOT bypass per-IP brute-force protection when trust_proxy=false
        for i in 0..12 {
            let fake_ip = format!("203.0.113.{i}");
            let _ = http_request_with_headers(
                port,
                "GET",
                "/v1/self-hosted/peers?token=wrong-guess",
                &[("X-Forwarded-For", &fake_ip)],
                None,
            )
            .await;
        }
        let (st_limited, _) = http_request_with_headers(
            port,
            "GET",
            "/v1/self-hosted/peers?token=wrong-guess",
            &[("X-Forwarded-For", "198.51.100.99")],
            None,
        )
        .await;
        assert_eq!(st_limited, 429);

        let _ = udp_stop_tx.send(true);
        udp_task.abort();
        srv.abort();
    }
}
