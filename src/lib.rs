#![forbid(unsafe_code)]
//! `kuku-relay`: High-concurrency official managed edge relay server for `KuKu Cloud` & `KuKu Remote`.
//!
//! Security & Zero-RCE architecture:
//! - `#![forbid(unsafe_code)]` across the entire crate and zero shell/subprocess execution.
//! - Strict Ed25519 `OfficialRelayNodeCert` verification + HMAC-SHA256 session tickets + JTI anti-replay.
//! - 64-sharded per-IP failed-authentication shield (`429 Too Many Requests` against ticket brute-force).
//! - Controlled Ed25519-signed self-update (`updater`) with SemVer anti-downgrade, HTTPS/anti-SSRF,
//!   SHA-256 + ELF/Mach-O header verification, and atomic `rename(2)` replacement.
//!
//! High-throughput / zero-copy / NAT-ready architecture:
//! - 64-sharded session pairing & JTI replay tables (zero global lock contention under burst load).
//! - Dedicated background sweeper every 10s (zero O(N) cleanup on the hot upgrade path).
//! - Full-duplex split read/write pumps (`host->ctrl` & `ctrl->host` decoupled) with **zero-copy
//!   `bytes::Bytes` micro-batched `SinkExt::feed` + `SinkExt::flush`** (eliminating per-frame heap
//!   copies and coalescing burst syscalls with 0ms added latency on single mouse packets).
//! - Live NAT / port hot-supervisor (`run_dynamic_relay_server`) that pre-binds admin-assigned
//!   ports pushed via 5s Cloud heartbeats without dropping active sessions or bricking on bad ports.

pub mod updater;

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::hash::{Hash, Hasher};
use std::io::Write;
use std::net::SocketAddr;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Extension, Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use ed25519_dalek::SigningKey;
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{FutureExt, SinkExt, StreamExt};
use kuku_proto::{
    OfficialRelayNodeCert, SignedRelayUpdateManifest, hex_encode, hmac_sha256_hex, is_newer_semver,
};
use kuku_remote::{RelayRateLimiter, base64_decode};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex as AsyncMutex, oneshot, watch};

const SHARD_COUNT: usize = 64;
const WRITE_TIMEOUT: Duration = Duration::from_secs(12);
const IP_AUTH_FAIL_WINDOW: Duration = Duration::from_secs(60);
const IP_AUTH_FAIL_LIMIT: u32 = 12;

#[derive(Debug, Clone)]
pub struct RelayServerConfig {
    pub official_authority_pubkey_hex: String,
    pub official_node_secret: String,
    pub official_node_cert: OfficialRelayNodeCert,
}

#[derive(Debug, Clone)]
pub struct RelayRuntimeOptions {
    pub max_sessions: u32,
    pub max_bandwidth_mbps: u32,
    pub cloud_heartbeat_url: Option<String>,
    pub cloud_heartbeat_token: Option<String>,
    pub binary_version: String,
    pub initial_listen_port: u16,
    pub state_file: Option<PathBuf>,
    pub auto_update_enabled: bool,
    /// Test-only hook overriding `std::env::current_exe()` and allowing `http://127.0.0.1` update URLs.
    pub test_update_target_exe: Option<PathBuf>,
}

impl Default for RelayRuntimeOptions {
    fn default() -> Self {
        Self {
            max_sessions: 2000,
            max_bandwidth_mbps: 1000,
            cloud_heartbeat_url: None,
            cloud_heartbeat_token: None,
            binary_version: kuku_proto::KUKU_APP_DISPLAY_VERSION.to_owned(),
            initial_listen_port: 17690,
            state_file: None,
            auto_update_enabled: true,
            test_update_target_exe: None,
        }
    }
}

/// Persisted across restarts so NAT / dynamic port assignments survive reboots before the first heartbeat.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RelayPersistedRuntimeState {
    pub listen_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<OfficialRelayNodeCert>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_update_enabled: Option<bool>,
}

pub fn load_persisted_runtime_state(path: &Path) -> Option<RelayPersistedRuntimeState> {
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str::<RelayPersistedRuntimeState>(&raw).ok()
}

pub fn save_persisted_runtime_state(path: &Path, st: &RelayPersistedRuntimeState) {
    let Some(parent) = path.parent() else {
        return;
    };
    let _ = fs::create_dir_all(parent);
    let Ok(json) = serde_json::to_string_pretty(st) else {
        return;
    };
    let tmp = parent.join(format!(
        ".relay-runtime-state-{}.tmp",
        uuid::Uuid::new_v4().simple()
    ));
    if let Ok(mut f) = fs::File::create(&tmp) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        if f.write_all(json.as_bytes()).is_ok() && f.sync_all().is_ok() {
            let _ = fs::rename(&tmp, path);
        } else {
            let _ = fs::remove_file(&tmp);
        }
    }
}

struct PendingSession {
    host_slot: Option<oneshot::Sender<(WebSocket, String)>>,
    controller_ws: Option<(WebSocket, String)>,
    created_at_ms: u64,
}

struct RelayUdpPair {
    host_bind_mac: [u8; 16],
    ctrl_bind_mac: [u8; 16],
    host_addr: Option<SocketAddr>,
    ctrl_addr: Option<SocketAddr>,
}

pub struct RelayState {
    pub config: RelayServerConfig,
    pub live_cert: RwLock<OfficialRelayNodeCert>,
    pub active_sessions: AtomicUsize,
    pub total_bytes_relayed: AtomicU64,
    pub rx_bytes_total: AtomicU64,
    pub tx_bytes_total: AtomicU64,
    pub udp_migrations_total: AtomicU64,
    pub max_sessions: AtomicU32,
    pub max_bandwidth_mbps: AtomicU32,
    pub draining: AtomicBool,
    pub active_listen_port: AtomicU16,
    pub desired_listen_port: AtomicU16,
    pub auto_update_enabled: AtomicBool,
    pub updating_in_progress: AtomicBool,
    pub last_port_error: RwLock<Option<String>>,
    pub last_update_status: RwLock<Option<String>>,
    pub started_at: Instant,
    pub binary_version: String,
    state_file: Option<PathBuf>,
    test_update_target_exe: Option<PathBuf>,
    port_watch_tx: watch::Sender<u16>,
    restart_watch_tx: watch::Sender<bool>,
    session_shards: Vec<AsyncMutex<HashMap<String, VecDeque<PendingSession>>>>,
    udp_shards: Vec<RwLock<HashMap<u64, RelayUdpPair>>>,
    jti_shards: Vec<AsyncMutex<HashMap<String, u64>>>,
    ip_auth_shards: Vec<AsyncMutex<HashMap<String, (u32, Instant)>>>,
}

fn shard_idx(key: &str) -> usize {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    key.hash(&mut h);
    (h.finish() as usize) & (SHARD_COUNT - 1)
}

impl RelayState {
    pub fn try_new(config: RelayServerConfig) -> Result<Arc<Self>, String> {
        Self::try_new_with_options(config, RelayRuntimeOptions::default())
    }

    pub fn try_new_with_options(
        config: RelayServerConfig,
        opts: RelayRuntimeOptions,
    ) -> Result<Arc<Self>, String> {
        let auth = config.official_authority_pubkey_hex.trim();
        if auth.is_empty() {
            return Err("OFFICIAL_AUTHORITY_PUBKEY_HEX is required".to_owned());
        }
        if config.official_node_secret.trim().is_empty() {
            return Err("OFFICIAL_NODE_SECRET is required".to_owned());
        }
        config
            .official_node_cert
            .verify_with_authority_pubkey(auth, now_epoch_ms())
            .map_err(|e| format!("official node cert rejected at startup: {e}"))?;

        let session_shards = (0..SHARD_COUNT)
            .map(|_| AsyncMutex::new(HashMap::new()))
            .collect();
        let udp_shards = (0..SHARD_COUNT)
            .map(|_| RwLock::new(HashMap::new()))
            .collect();
        let jti_shards = (0..SHARD_COUNT)
            .map(|_| AsyncMutex::new(HashMap::new()))
            .collect();
        let ip_auth_shards = (0..SHARD_COUNT)
            .map(|_| AsyncMutex::new(HashMap::new()))
            .collect();

        let init_port = opts.initial_listen_port;
        let (port_watch_tx, _) = watch::channel(init_port);
        let (restart_watch_tx, _) = watch::channel(false);

        let state = Arc::new(Self {
            live_cert: RwLock::new(config.official_node_cert.clone()),
            config,
            active_sessions: AtomicUsize::new(0),
            total_bytes_relayed: AtomicU64::new(0),
            rx_bytes_total: AtomicU64::new(0),
            tx_bytes_total: AtomicU64::new(0),
            udp_migrations_total: AtomicU64::new(0),
            max_sessions: AtomicU32::new(opts.max_sessions.clamp(10, 100_000)),
            max_bandwidth_mbps: AtomicU32::new(opts.max_bandwidth_mbps.clamp(10, 100_000)),
            draining: AtomicBool::new(false),
            active_listen_port: AtomicU16::new(init_port),
            desired_listen_port: AtomicU16::new(init_port),
            auto_update_enabled: AtomicBool::new(opts.auto_update_enabled),
            updating_in_progress: AtomicBool::new(false),
            last_port_error: RwLock::new(None),
            last_update_status: RwLock::new(None),
            started_at: Instant::now(),
            binary_version: opts.binary_version,
            state_file: opts.state_file,
            test_update_target_exe: opts.test_update_target_exe,
            port_watch_tx,
            restart_watch_tx,
            session_shards,
            udp_shards,
            jti_shards,
            ip_auth_shards,
        });

        if tokio::runtime::Handle::try_current().is_ok() {
            spawn_maintenance_sweeper(Arc::clone(&state));
            if let (Some(hb_url), Some(hb_tok)) = (
                opts.cloud_heartbeat_url.filter(|s| !s.trim().is_empty()),
                opts.cloud_heartbeat_token.filter(|s| !s.trim().is_empty()),
            ) {
                spawn_cloud_heartbeat_worker(Arc::clone(&state), hb_url, hb_tok);
            }
        }

        Ok(state)
    }

    pub fn current_cert(&self) -> OfficialRelayNodeCert {
        self.live_cert
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| self.config.official_node_cert.clone())
    }

    pub fn is_soft_overloaded(&self) -> bool {
        let active = self.active_sessions.load(Ordering::Relaxed) as u32;
        let cap = self.max_sessions.load(Ordering::Relaxed).max(1);
        active.saturating_mul(100) >= cap.saturating_mul(85)
    }

    /// Requests the live `run_dynamic_relay_server` supervisor to hot-rebind to `new_port`.
    pub fn request_listen_port(&self, new_port: u16) {
        if new_port == 0 {
            return;
        }
        self.desired_listen_port.store(new_port, Ordering::SeqCst);
        let _ = self.port_watch_tx.send(new_port);
    }

    pub fn persist_runtime_snapshot(&self) {
        let Some(ref path) = self.state_file else {
            return;
        };
        let snap = RelayPersistedRuntimeState {
            listen_port: self.active_listen_port.load(Ordering::Relaxed),
            cert: Some(self.current_cert()),
            auto_update_enabled: Some(self.auto_update_enabled.load(Ordering::Relaxed)),
        };
        save_persisted_runtime_state(path, &snap);
    }

    async fn is_ip_rate_limited(&self, ip: &str) -> bool {
        if ip.is_empty() {
            return false;
        }
        let guard = self.ip_auth_shards[shard_idx(ip)].lock().await;
        if let Some(&(count, started)) = guard.get(ip) {
            return count >= IP_AUTH_FAIL_LIMIT && started.elapsed() < IP_AUTH_FAIL_WINDOW;
        }
        false
    }

    async fn record_ip_auth_failure(&self, ip: &str) {
        if ip.is_empty() {
            return;
        }
        let mut guard = self.ip_auth_shards[shard_idx(ip)].lock().await;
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
                g.retain(|_, q| {
                    q.retain(|s| now.saturating_sub(s.created_at_ms) < 95_000);
                    !q.is_empty()
                });
            }
            for shard in &state.jti_shards {
                let mut g = shard.lock().await;
                if !g.is_empty() {
                    g.retain(|_, &mut exp| exp > now);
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

#[derive(Debug, Default)]
struct CpuSample {
    idle: u64,
    total: u64,
}

fn read_proc_cpu_sample() -> Option<CpuSample> {
    #[cfg(target_os = "linux")]
    {
        let raw = std::fs::read_to_string("/proc/stat").ok()?;
        let first = raw.lines().next()?;
        let mut parts = first.split_whitespace();
        if parts.next()? != "cpu" {
            return None;
        }
        let nums: Vec<u64> = parts.filter_map(|p| p.parse::<u64>().ok()).collect();
        if nums.len() < 4 {
            return None;
        }
        let idle = nums[3].saturating_add(*nums.get(4).unwrap_or(&0));
        let total: u64 = nums.iter().copied().sum();
        Some(CpuSample { idle, total })
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn read_proc_mem_pct() -> f32 {
    #[cfg(target_os = "linux")]
    {
        let Ok(raw) = std::fs::read_to_string("/proc/meminfo") else {
            return 0.0;
        };
        let mut total_kb = 0u64;
        let mut avail_kb = 0u64;
        for line in raw.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                total_kb = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
            } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
                avail_kb = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
            }
        }
        if total_kb == 0 {
            return 0.0;
        }
        let used = total_kb.saturating_sub(avail_kb);
        ((used as f64 / total_kb as f64) * 100.0).clamp(0.0, 100.0) as f32
    }
    #[cfg(not(target_os = "linux"))]
    {
        0.0
    }
}

#[derive(Debug, Deserialize)]
struct CloudHeartbeatResp {
    #[serde(default)]
    draining: Option<bool>,
    #[serde(default)]
    max_sessions: Option<u32>,
    #[serde(default)]
    max_bandwidth_mbps: Option<u32>,
    #[serde(default)]
    desired_listen_port: Option<u16>,
    #[serde(default)]
    auto_update_enabled: Option<bool>,
    #[serde(default)]
    cert: Option<OfficialRelayNodeCert>,
    #[serde(default)]
    update_manifest: Option<SignedRelayUpdateManifest>,
}

/// Spawns a 5-second telemetry heartbeat task reporting load, bound port, and update status to
/// `KuKu Cloud` and applying hot port/cert/capacity/signed-binary updates without dropping streams.
pub fn spawn_cloud_heartbeat_worker(
    state: Arc<RelayState>,
    heartbeat_url: String,
    heartbeat_token: String,
) {
    tokio::spawn(async move {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(4))
            .connect_timeout(Duration::from_secs(3))
            .tcp_nodelay(true)
            .user_agent("kuku-relay/official")
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        let mut prev_rx = state.rx_bytes_total.load(Ordering::Relaxed);
        let mut prev_tx = state.tx_bytes_total.load(Ordering::Relaxed);
        let mut prev_cpu = read_proc_cpu_sample();
        let mut prev_tick = Instant::now();
        let mut iv = tokio::time::interval(Duration::from_secs(5));

        loop {
            iv.tick().await;
            let elapsed_s = prev_tick.elapsed().as_secs_f64().max(0.5);
            prev_tick = Instant::now();

            let cur_rx = state.rx_bytes_total.load(Ordering::Relaxed);
            let cur_tx = state.tx_bytes_total.load(Ordering::Relaxed);
            let rx_kbps = (((cur_rx.saturating_sub(prev_rx) as f64) * 8.0) / (elapsed_s * 1000.0))
                .round() as u64;
            let tx_kbps = (((cur_tx.saturating_sub(prev_tx) as f64) * 8.0) / (elapsed_s * 1000.0))
                .round() as u64;
            prev_rx = cur_rx;
            prev_tx = cur_tx;

            let cpu_pct = match (prev_cpu.as_ref(), read_proc_cpu_sample()) {
                (Some(old), Some(cur)) => {
                    let dt = cur.total.saturating_sub(old.total);
                    let di = cur.idle.saturating_sub(old.idle);
                    prev_cpu = Some(cur);
                    if dt > 0 {
                        (((dt.saturating_sub(di)) as f64 / dt as f64) * 100.0).clamp(0.0, 100.0)
                            as f32
                    } else {
                        0.0
                    }
                }
                (_, cur_opt) => {
                    prev_cpu = cur_opt;
                    0.0
                }
            };
            let mem_pct = read_proc_mem_pct();
            let active = state.active_sessions.load(Ordering::Relaxed) as u32;
            let max_bw_kbps = (state.max_bandwidth_mbps.load(Ordering::Relaxed) as u64) * 1000;
            let bw_over = max_bw_kbps > 0 && tx_kbps.max(rx_kbps) * 100 >= max_bw_kbps * 85;
            let overloaded = state.is_soft_overloaded() || bw_over || cpu_pct >= 90.0;
            let node_id = state.current_cert().node_id;
            let listen_port = state.active_listen_port.load(Ordering::Relaxed);
            let last_port_error = state.last_port_error.read().ok().and_then(|g| g.clone());
            let last_update_status = state
                .last_update_status
                .read()
                .ok()
                .and_then(|g| g.clone());

            let body = serde_json::json!({
                "node_id": node_id,
                "active_sessions": active,
                "rx_kbps": rx_kbps,
                "tx_kbps": tx_kbps,
                "total_bytes_relayed": state.total_bytes_relayed.load(Ordering::Relaxed),
                "cpu_pct": cpu_pct,
                "mem_pct": mem_pct,
                "uptime_secs": state.started_at.elapsed().as_secs(),
                "overloaded": overloaded,
                "binary_version": state.binary_version,
                "listen_port": listen_port,
                "arch": updater::current_relay_arch(),
                "last_port_error": last_port_error,
                "last_update_status": last_update_status,
            });

            if let Ok(resp) = client
                .post(&heartbeat_url)
                .bearer_auth(&heartbeat_token)
                .json(&body)
                .send()
                .await
            {
                if resp.status().is_success() {
                    if let Ok(upd) = resp.json::<CloudHeartbeatResp>().await {
                        apply_heartbeat_directives(&state, upd);
                    }
                }
            }
        }
    });
}

fn apply_heartbeat_directives(state: &Arc<RelayState>, upd: CloudHeartbeatResp) {
    if let Some(d) = upd.draining {
        state.draining.store(d, Ordering::Relaxed);
    }
    if let Some(ms) = upd.max_sessions {
        state
            .max_sessions
            .store(ms.clamp(10, 100_000), Ordering::Relaxed);
    }
    if let Some(mb) = upd.max_bandwidth_mbps {
        state
            .max_bandwidth_mbps
            .store(mb.clamp(10, 100_000), Ordering::Relaxed);
    }
    if let Some(au) = upd.auto_update_enabled {
        state.auto_update_enabled.store(au, Ordering::SeqCst);
    }
    let mut cert_updated = false;
    if let Some(new_cert) = upd.cert {
        if new_cert
            .verify_with_authority_pubkey(&state.config.official_authority_pubkey_hex, now_epoch_ms())
            .is_ok()
        {
            if let Ok(mut g) = state.live_cert.write() {
                if *g != new_cert {
                    *g = new_cert;
                    cert_updated = true;
                }
            }
        }
    }
    if let Some(port) = upd.desired_listen_port.filter(|&p| p > 0) {
        if port != state.active_listen_port.load(Ordering::Relaxed) {
            state.request_listen_port(port);
        }
    } else if cert_updated {
        state.persist_runtime_snapshot();
    }

    if state.auto_update_enabled.load(Ordering::SeqCst) {
        if let Some(manifest) = upd.update_manifest {
            if is_newer_semver(&manifest.version, &state.binary_version)
                && state
                    .updating_in_progress
                    .compare_exchange(false, true, Ordering::SeqCst, Ordering::Relaxed)
                    .is_ok()
            {
                let st = Arc::clone(state);
                tokio::spawn(async move {
                    let allow_test_http = st.test_update_target_exe.is_some();
                    let target_exe = match st.test_update_target_exe.clone() {
                        Some(p) => Ok(p),
                        None => std::env::current_exe()
                            .map_err(|e| format!("cannot resolve current_exe: {e}")),
                    };
                    let res = match target_exe {
                        Ok(exe) => {
                            updater::download_and_install_signed_update(
                                &manifest,
                                &st.config.official_authority_pubkey_hex,
                                &st.binary_version,
                                updater::current_relay_arch(),
                                &exe,
                                allow_test_http,
                            )
                            .await
                        }
                        Err(e) => Err(e),
                    };
                    match res {
                        Ok(_) => {
                            if let Ok(mut s) = st.last_update_status.write() {
                                *s = Some(format!("staged_v{}_draining", manifest.version));
                            }
                            st.draining.store(true, Ordering::SeqCst);
                            let _ = st.restart_watch_tx.send(true);
                        }
                        Err(err) => {
                            if let Ok(mut s) = st.last_update_status.write() {
                                *s = Some(format!("rejected_v{}: {err}", manifest.version));
                            }
                            st.updating_in_progress.store(false, Ordering::SeqCst);
                        }
                    }
                });
            }
        }
    }
}

/// Binds a high-concurrency TCP listener with `SO_REUSEADDR`, `TCP_NODELAY`, `4 MiB` buffers, and backlog 4096.
pub fn bind_tuned_tcp_listener(bind_addr: &str) -> std::io::Result<tokio::net::TcpListener> {
    let addr: SocketAddr = bind_addr.parse().map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid bind address '{bind_addr}': {e}"),
        )
    })?;
    let domain = if addr.is_ipv6() {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let sock = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    let _ = sock.set_reuse_address(true);
    let _ = sock.set_tcp_nodelay(true);
    let _ = sock.set_send_buffer_size(4 * 1024 * 1024);
    let _ = sock.set_recv_buffer_size(4 * 1024 * 1024);
    let ka = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(15))
        .with_interval(Duration::from_secs(5));
    let _ = sock.set_tcp_keepalive(&ka);
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    sock.listen(4096)?;
    let std_listener: std::net::TcpListener = sock.into();
    tokio::net::TcpListener::from_std(std_listener)
}

pub fn tune_accepted_tcp_stream(stream: &mut tokio::net::TcpStream) {
    let _ = stream.set_nodelay(true);
    let sock_ref = socket2::SockRef::from(&*stream);
    let _ = sock_ref.set_send_buffer_size(4 * 1024 * 1024);
    let _ = sock_ref.set_recv_buffer_size(4 * 1024 * 1024);
    let ka = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(15))
        .with_interval(Duration::from_secs(5));
    let _ = sock_ref.set_tcp_keepalive(&ka);
}

pub fn bind_tuned_udp_socket(bind_addr: SocketAddr) -> std::io::Result<tokio::net::UdpSocket> {
    let domain = if bind_addr.is_ipv6() {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    let _ = sock.set_reuse_address(true);
    let _ = sock.set_send_buffer_size(8 * 1024 * 1024);
    let _ = sock.set_recv_buffer_size(8 * 1024 * 1024);
    sock.set_nonblocking(true)?;
    sock.bind(&bind_addr.into())?;
    let std_udp: std::net::UdpSocket = sock.into();
    tokio::net::UdpSocket::from_std(std_udp)
}

async fn pump_udp_relay(
    udp: tokio::net::UdpSocket,
    state: Arc<RelayState>,
    mut stop_rx: watch::Receiver<bool>,
) {
    use kuku_remote::udp_fast::{
        KRP_UDP_MAGIC, UDP_PKT_CTRL_INPUT, UDP_PKT_EDGE_ECHO_REQ, UDP_PKT_PROBE,
        UDP_PKT_PROBE_ACK, UDP_PKT_RELAY_BIND, UDP_PKT_RELAY_BIND_ACK, UDP_PKT_VIDEO_FEC_PARITY,
        UDP_PKT_VIDEO_FRAG, UDP_PKT_VIDEO_NACK, UDP_PKT_VIDEO_RTX, build_edge_echo_response,
    };
    let mut buf = [0u8; 2048];
    let mut echo_window_started = Instant::now();
    let mut echo_count_in_window = 0u32;
    loop {
        tokio::select! {
            biased;
            _ = stop_rx.changed() => break,
            res = udp.recv_from(&mut buf) => {
                let Ok((n, src_addr)) = res else {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                };
                if n < 28 || n > 1480 || buf[0..2] != KRP_UDP_MAGIC {
                    continue;
                }
                let kind = buf[2];
                let dir = buf[3];

                // Stateless non-amplifying UDP preflight & STUN-like NAT mapping echo (`28B <= 36B` request).
                // Capped to 2,000 echoes/sec per socket to eliminate reflection or CPU flood abuse.
                if kind == UDP_PKT_EDGE_ECHO_REQ {
                    if echo_window_started.elapsed() >= Duration::from_secs(1) {
                        echo_window_started = Instant::now();
                        echo_count_in_window = 0;
                    }
                    if echo_count_in_window < 2_000 {
                        echo_count_in_window += 1;
                        if let Some(resp) = build_edge_echo_response(&buf[..n], src_addr) {
                            let _ = udp.send_to(&resp, src_addr).await;
                        }
                    }
                    continue;
                }

                let Ok(sid_bytes) = <[u8; 8]>::try_from(&buf[4..12]) else {
                    continue;
                };
                let udp_sid = u64::from_le_bytes(sid_bytes);
                let sidx = (udp_sid as usize) & (SHARD_COUNT - 1);

                if kind == UDP_PKT_RELAY_BIND {
                    if n != 36 {
                        continue;
                    }
                    let mut ack_ok = false;
                    let mut migrated = false;
                    if let Ok(mut guard) = state.udp_shards[sidx].write() {
                        if let Some(pair) = guard.get_mut(&udp_sid) {
                            if dir == 1 && constant_time_eq(&buf[20..36], &pair.host_bind_mac) {
                                if pair.host_addr.is_some_and(|prev| prev != src_addr) {
                                    migrated = true;
                                }
                                pair.host_addr = Some(src_addr);
                                ack_ok = true;
                            } else if dir == 0 && constant_time_eq(&buf[20..36], &pair.ctrl_bind_mac) {
                                if pair.ctrl_addr.is_some_and(|prev| prev != src_addr) {
                                    migrated = true;
                                }
                                pair.ctrl_addr = Some(src_addr);
                                ack_ok = true;
                            }
                        }
                    }
                    if migrated {
                        state.udp_migrations_total.fetch_add(1, Ordering::Relaxed);
                    }
                    if ack_ok {
                        let mut ack = [0u8; 20];
                        ack[0..2].copy_from_slice(&KRP_UDP_MAGIC);
                        ack[2] = UDP_PKT_RELAY_BIND_ACK;
                        ack[3] = if dir == 1 { 0 } else { 1 };
                        ack[4..20].copy_from_slice(&buf[4..20]);
                        let _ = udp.send_to(&ack, src_addr).await;
                    }
                    continue;
                }

                if !matches!(
                    kind,
                    UDP_PKT_PROBE
                        | UDP_PKT_PROBE_ACK
                        | UDP_PKT_CTRL_INPUT
                        | UDP_PKT_VIDEO_FRAG
                        | UDP_PKT_VIDEO_FEC_PARITY
                        | UDP_PKT_VIDEO_NACK
                        | UDP_PKT_VIDEO_RTX
                ) {
                    continue;
                }

                let dst_opt: Option<SocketAddr> = state.udp_shards[sidx]
                    .read()
                    .ok()
                    .and_then(|guard| {
                        let pair = guard.get(&udp_sid)?;
                        if dir == 0 && pair.ctrl_addr == Some(src_addr) {
                            pair.host_addr
                        } else if dir == 1 && pair.host_addr == Some(src_addr) {
                            pair.ctrl_addr
                        } else {
                            None
                        }
                    });

                if let Some(dst_addr) = dst_opt {
                    let len = n as u64;
                    state.total_bytes_relayed.fetch_add(len, Ordering::Relaxed);
                    if dir == 1 {
                        state.tx_bytes_total.fetch_add(len, Ordering::Relaxed);
                    } else {
                        state.rx_bytes_total.fetch_add(len, Ordering::Relaxed);
                    }
                    let _ = udp.send_to(&buf[..n], dst_addr).await;
                }
            }
        }
    }
}

fn spawn_listener_worker(
    listener: tokio::net::TcpListener,
    state: Arc<RelayState>,
) -> std::io::Result<(u16, oneshot::Sender<()>, tokio::task::JoinHandle<()>)> {
    use axum::serve::ListenerExt;
    let bound_sock = listener.local_addr()?;
    let actual_port = bound_sock.port();
    let (udp_stop_tx, udp_stop_rx) = watch::channel(false);
    let mut udp_task_opt: Option<tokio::task::JoinHandle<()>> = None;
    if let Ok(udp_sock) = bind_tuned_udp_socket(bound_sock) {
        udp_task_opt = Some(tokio::spawn(pump_udp_relay(
            udp_sock,
            Arc::clone(&state),
            udp_stop_rx,
        )));
    }
    let app = build_relay_router(state);
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener.tap_io(tune_accepted_tcp_stream),
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = stop_rx.await;
            let _ = udp_stop_tx.send(true);
        })
        .await;
        if let Some(ut) = udp_task_opt {
            ut.abort();
        }
    });
    Ok((actual_port, stop_tx, handle))
}

/// Runs the relay listener supervisor supporting zero-downtime live port hot-rebinding (for NAT
/// VPS port changes pushed from `kuku-admin`) and graceful drain exit after verified self-update.
pub async fn run_dynamic_relay_server<F>(
    bind_host: &str,
    initial_port: u16,
    state: Arc<RelayState>,
    shutdown: F,
) -> std::io::Result<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let first_listener = bind_tuned_tcp_listener(&format!("{bind_host}:{initial_port}"))?;
    let (mut current_port, mut current_stop_tx, mut current_handle) =
        spawn_listener_worker(first_listener, Arc::clone(&state))?;
    state.active_listen_port.store(current_port, Ordering::SeqCst);
    state.desired_listen_port.store(current_port, Ordering::SeqCst);
    state.persist_runtime_snapshot();

    let mut port_rx = state.port_watch_tx.subscribe();
    let mut restart_rx = state.restart_watch_tx.subscribe();
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                state.draining.store(true, Ordering::SeqCst);
                let _ = current_stop_tx.send(());
                let _ = tokio::time::timeout(Duration::from_secs(3), &mut current_handle).await;
                break;
            }
            changed = restart_rx.changed() => {
                if changed.is_ok() && *restart_rx.borrow() {
                    state.draining.store(true, Ordering::SeqCst);
                    let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
                    while state.active_sessions.load(Ordering::Relaxed) > 0
                        && tokio::time::Instant::now() < drain_deadline
                    {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                    let _ = current_stop_tx.send(());
                    let _ = tokio::time::timeout(Duration::from_secs(2), &mut current_handle).await;
                    break;
                }
            }
            changed = port_rx.changed() => {
                if changed.is_err() {
                    break;
                }
                let target_port = *port_rx.borrow_and_update();
                if target_port == 0 || target_port == current_port {
                    if let Ok(mut e) = state.last_port_error.write() {
                        *e = None;
                    }
                    continue;
                }
                let candidate_addr = format!("{bind_host}:{target_port}");
                // Pre-bind new port BEFORE retiring the old listener so an invalid/unavailable
                // NAT port never leaves the relay unreachable!
                match bind_tuned_tcp_listener(&candidate_addr) {
                    Ok(new_listener) => {
                        match spawn_listener_worker(new_listener, Arc::clone(&state)) {
                            Ok((bound_port, next_stop_tx, next_handle)) => {
                                let old_stop = std::mem::replace(&mut current_stop_tx, next_stop_tx);
                                let _ = old_stop.send(());
                                current_handle = next_handle;
                                current_port = bound_port;
                                state.active_listen_port.store(bound_port, Ordering::SeqCst);
                                if let Ok(mut e) = state.last_port_error.write() {
                                    *e = None;
                                }
                                state.persist_runtime_snapshot();
                                eprintln!("kuku-relay hot-switched listen port -> {bind_host}:{bound_port}");
                            }
                            Err(err) => {
                                if let Ok(mut e) = state.last_port_error.write() {
                                    *e = Some(format!("failed to start listener on {candidate_addr}: {err}"));
                                }
                            }
                        }
                    }
                    Err(err) => {
                        let msg = format!("failed to bind {candidate_addr}: {err}");
                        eprintln!("WARNING: {msg}; keeping active listener on :{current_port}");
                        if let Ok(mut e) = state.last_port_error.write() {
                            *e = Some(msg);
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

pub fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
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

#[derive(Debug, Deserialize)]
struct RelayTicketClaims {
    sid: String,
    role: String,
    #[serde(default)]
    max_kbps: u32,
    exp: u64,
    #[serde(default)]
    jti: Option<String>,
}

fn decode_base64url(input: &str) -> Option<Vec<u8>> {
    let mut std = input.replace('-', "+").replace('_', "/");
    while !std.len().is_multiple_of(4) {
        std.push('=');
    }
    base64_decode(&std)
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

/// Validates `<payload_b64url>.<hmac_sha256_hex>` minted by `KuKu Cloud`.
pub fn verify_hmac_ticket(
    token: &str,
    expected_sid: &str,
    expected_role: &str,
    secret: &str,
    now_ms: u64,
) -> Result<u32, String> {
    verify_hmac_ticket_with_jti(token, expected_sid, expected_role, secret, now_ms)
        .map(|(kbps, _)| kbps)
}

fn verify_hmac_ticket_with_jti(
    token: &str,
    expected_sid: &str,
    expected_role: &str,
    secret: &str,
    now_ms: u64,
) -> Result<(u32, Option<(String, u64)>), String> {
    let clean = token.trim();
    if clean.is_empty() || clean.len() > 2048 {
        return Err("missing or oversized relay ticket".into());
    }
    let Some((payload_b64, sig_hex)) = clean.split_once('.') else {
        return Err("malformed relay ticket format".into());
    };
    let expected_sig = hmac_sha256_hex(secret.as_bytes(), payload_b64.as_bytes());
    if !constant_time_eq(
        sig_hex.to_ascii_lowercase().as_bytes(),
        expected_sig.as_bytes(),
    ) {
        return Err("invalid relay ticket HMAC".into());
    }
    let payload_bytes =
        decode_base64url(payload_b64).ok_or_else(|| "invalid relay ticket base64".to_owned())?;
    let claims: RelayTicketClaims = serde_json::from_slice(&payload_bytes)
        .map_err(|e| format!("invalid relay ticket JSON: {e}"))?;
    if claims.sid != expected_sid {
        return Err("relay ticket session mismatch".into());
    }
    if claims.role != expected_role {
        return Err("relay ticket role mismatch".into());
    }
    if now_ms >= claims.exp {
        return Err("relay ticket expired".into());
    }
    Ok((claims.max_kbps, claims.jti.map(|j| (j, claims.exp))))
}

pub fn build_relay_router(state: Arc<RelayState>) -> Router {
    Router::new()
        .route("/healthz", get(api_healthz))
        .route("/v1/node/cert", get(api_node_cert))
        .route("/v1/rendezvous/whoami", get(api_whoami))
        .route("/v1/relay/{session_id}", get(ws_relay_upgrade))
        .with_state(state)
}

async fn api_healthz(State(state): State<Arc<RelayState>>) -> Response {
    let cert = state.current_cert();
    let active = state.active_sessions.load(Ordering::Relaxed);
    let max_sessions = state.max_sessions.load(Ordering::Relaxed);
    let draining = state.draining.load(Ordering::Relaxed);
    Json(serde_json::json!({
        "ok": !draining,
        "runtime": "kuku-relay-official",
        "ownership": "official_managed",
        "node_id": cert.node_id,
        "region": cert.region,
        "listen_port": state.active_listen_port.load(Ordering::Relaxed),
        "draining": draining,
        "overloaded": state.is_soft_overloaded(),
        "active_sessions": active,
        "max_sessions": max_sessions,
        "total_bytes_relayed": state.total_bytes_relayed.load(Ordering::Relaxed),
        "udp_migrations_total": state.udp_migrations_total.load(Ordering::Relaxed),
        "uptime_secs": state.started_at.elapsed().as_secs(),
        "binary_version": state.binary_version,
        "auto_update_enabled": state.auto_update_enabled.load(Ordering::Relaxed),
    }))
    .into_response()
}

async fn api_node_cert(State(state): State<Arc<RelayState>>) -> Response {
    Json(state.current_cert()).into_response()
}

fn is_trusted_proxy_addr(addr: SocketAddr) -> bool {
    match addr.ip() {
        std::net::IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
        std::net::IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local(),
    }
}

fn extract_peer_ip(headers: &HeaderMap, peer: Option<SocketAddr>) -> (String, String) {
    if peer.map(is_trusted_proxy_addr).unwrap_or(false) {
        for hdr in ["x-forwarded-for", "x-real-ip", "cf-connecting-ip"] {
            if let Some(val) = headers.get(hdr).and_then(|v| v.to_str().ok()) {
                if let Some(ip) = val.split(',').next().map(str::trim).filter(|s| !s.is_empty()) {
                    return (
                        ip.to_owned(),
                        peer.map(|a| a.to_string()).unwrap_or_else(|| ip.to_owned()),
                    );
                }
            }
        }
    }
    match peer {
        Some(addr) => (addr.ip().to_string(), addr.to_string()),
        None => (String::new(), String::new()),
    }
}

async fn api_whoami(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let cert = state.current_cert();
    let (observed_ip, observed_addr) =
        extract_peer_ip(&headers, connect.map(|Extension(ConnectInfo(a))| a));
    Json(serde_json::json!({
        "observed_ip": observed_ip,
        "observed_addr": observed_addr,
        "ownership": "official_managed",
        "node_id": cert.node_id,
        "node_pubkey_hex": cert.node_pubkey_hex,
    }))
    .into_response()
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
    if clean_sid.is_empty() || clean_sid.len() > 128 {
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

    let (peer_ip, _) = extract_peer_ip(&headers, connect.map(|Extension(ConnectInfo(a))| a));
    if state.is_ip_rate_limited(&peer_ip).await {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({ "error": "too many invalid authentication attempts; temporarily blocked" })),
        )
            .into_response();
    }

    if state.draining.load(Ordering::Relaxed) {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "error": "relay node is draining for maintenance" })),
        )
            .into_response();
    }

    let is_media_substream = clean_sid.ends_with("__media");
    let ticket_sid = clean_sid.strip_suffix("__media").unwrap_or(clean_sid);
    if ticket_sid.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "invalid session_id" })),
        )
            .into_response();
    }

    let active = state.active_sessions.load(Ordering::Relaxed) as u32;
    let max_sess = state.max_sessions.load(Ordering::Relaxed);
    if !is_media_substream && active >= max_sess {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "error": format!("relay node overloaded ({active}/{max_sess})")
            })),
        )
            .into_response();
    }

    let now = now_epoch_ms();
    if let Err(e) = state
        .current_cert()
        .verify_with_authority_pubkey(&state.config.official_authority_pubkey_hex, now)
    {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "error": e })),
        )
            .into_response();
    }

    let max_kbps: u32 = match verify_hmac_ticket_with_jti(
        &q.token,
        ticket_sid,
        role,
        &state.config.official_node_secret,
        now,
    ) {
        Ok((kbps, jti_opt)) => {
            if let Some((jti, exp)) = jti_opt {
                let jti_key = if is_media_substream {
                    format!("media:{jti}")
                } else {
                    jti
                };
                let mut jtis = state.jti_shards[shard_idx(&jti_key)].lock().await;
                if jtis.contains_key(&jti_key) {
                    drop(jtis);
                    state.record_ip_auth_failure(&peer_ip).await;
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(serde_json::json!({ "error": "relay ticket already consumed (replay blocked)" })),
                    )
                        .into_response();
                }
                jtis.insert(jti_key, exp);
            }
            kbps
        }
        Err(reason) => {
            state.record_ip_auth_failure(&peer_ip).await;
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": reason })),
            )
                .into_response();
        }
    };

    let sid_owned = clean_sid.to_owned();
    let role_owned = role.to_owned();
    let tok_owned = q.token.trim().to_owned();
    ws.write_buffer_size(256 * 1024)
        .max_write_buffer_size(4 * 1024 * 1024)
        .max_frame_size(4 * 1024 * 1024)
        .max_message_size(16 * 1024 * 1024)
        .on_upgrade(move |socket| {
            handle_relay_pair(socket, state, sid_owned, role_owned, tok_owned, max_kbps)
        })
}

async fn handle_relay_pair(
    socket: WebSocket,
    state: Arc<RelayState>,
    session_id: String,
    role: String,
    ws_token: String,
    max_kbps: u32,
) {
    let sidx = shard_idx(&session_id);
    let peer_opt = {
        let mut guard = state.session_shards[sidx].lock().await;
        let now = now_epoch_ms();
        if role == "controller" {
            let mut sock_opt = Some((socket, ws_token));
            if let Some(queue) = guard.get_mut(&session_id) {
                while queue.front().is_some_and(|e| e.host_slot.is_some()) {
                    let Some(mut entry) = queue.pop_front() else {
                        break;
                    };
                    if let Some(host_tx) = entry.host_slot.take() {
                        if let Some(pair_item) = sock_opt.take() {
                            match host_tx.send(pair_item) {
                                Ok(()) => break,
                                Err(returned) => {
                                    sock_opt = Some(returned);
                                }
                            }
                        }
                    }
                }
                if queue.is_empty() {
                    guard.remove(&session_id);
                }
            }
            if let Some(pair_item) = sock_opt {
                let q = guard.entry(session_id.clone()).or_default();
                if q.len() < 32 {
                    q.push_back(PendingSession {
                        host_slot: None,
                        controller_ws: Some(pair_item),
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
            if let Some((ctrl_ws, ctrl_tok)) = popped_ctrl {
                Some((socket, ws_token, ctrl_ws, ctrl_tok))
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
                    Ok(Ok((ctrl_ws, ctrl_tok))) => Some((socket, ws_token, ctrl_ws, ctrl_tok)),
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

    let Some((host_ws, host_tok, ctrl_ws, ctrl_tok)) = peer_opt else {
        return;
    };

    bridge_two_ws(
        host_ws,
        ctrl_ws,
        state,
        &session_id,
        &host_tok,
        &ctrl_tok,
        max_kbps,
    )
    .await;
}

struct RelayUdpRouteGuard<'a> {
    state: &'a RelayState,
    udp_sid: u64,
}

impl Drop for RelayUdpRouteGuard<'_> {
    fn drop(&mut self) {
        let sidx = (self.udp_sid as usize) & (SHARD_COUNT - 1);
        if let Ok(mut g) = self.state.udp_shards[sidx].write() {
            g.remove(&self.udp_sid);
        }
    }
}

struct ActiveSessionGuard<'a>(&'a AtomicUsize);
impl Drop for ActiveSessionGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

#[inline]
async fn prepare_zero_copy_msg(
    m: Message,
    state: &RelayState,
    lim: &mut Option<RelayRateLimiter>,
    is_host_to_ctrl: bool,
) -> ControlFlow<(), Option<Message>> {
    match m {
        Message::Close(_) => ControlFlow::Break(()),
        Message::Binary(b) => {
            // `b` is a reference-counted `bytes::Bytes` slice directly from the read buffer:
            // forwarding it into `SplitSink::feed` performs ZERO payload heap allocation or copy!
            let len = b.len() as u64;
            state.total_bytes_relayed.fetch_add(len, Ordering::Relaxed);
            if is_host_to_ctrl {
                state.tx_bytes_total.fetch_add(len, Ordering::Relaxed);
            } else {
                state.rx_bytes_total.fetch_add(len, Ordering::Relaxed);
            }
            // Interactive control/input packets & E2EE VideoFrameAcks (<= 256 B) bypass pacing!
            if b.len() > 256 {
                if let Some(l) = lim.as_mut() {
                    let delay = l.consume(b.len());
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                }
            }
            ControlFlow::Continue(Some(Message::Binary(b)))
        }
        Message::Text(t) => {
            let len = t.len() as u64;
            state.total_bytes_relayed.fetch_add(len, Ordering::Relaxed);
            if is_host_to_ctrl {
                state.tx_bytes_total.fetch_add(len, Ordering::Relaxed);
            } else {
                state.rx_bytes_total.fetch_add(len, Ordering::Relaxed);
            }
            if t.len() > 2048 {
                if let Some(l) = lim.as_mut() {
                    let delay = l.consume(t.len());
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                }
            }
            ControlFlow::Continue(Some(Message::Text(t)))
        }
        Message::Ping(_) | Message::Pong(_) => ControlFlow::Continue(None),
    }
}

async fn pump_one_way(
    mut rx: SplitStream<WebSocket>,
    mut tx: SplitSink<WebSocket, Message>,
    state: Arc<RelayState>,
    max_kbps: u32,
    is_host_to_ctrl: bool,
) {
    let mut lim = (max_kbps > 0).then(|| RelayRateLimiter::from_kbps(max_kbps));
    let mut ping_iv = tokio::time::interval(Duration::from_secs(25));
    ping_iv.tick().await;

    loop {
        tokio::select! {
            biased;
            msg = rx.next() => {
                let Some(Ok(first)) = msg else { break; };
                match prepare_zero_copy_msg(first, &state, &mut lim, is_host_to_ctrl).await {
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
                        // Zero-latency micro-batching: drain up to 15 additional ready frames
                        // already buffered on `rx` (`now_or_never()` never awaits empty sockets!)
                        // and flush them in a single kernel writev syscall.
                        let mut should_exit = false;
                        let mut send_close = false;
                        for _ in 0..15 {
                            let Some(ready) = rx.next().now_or_never() else {
                                break;
                            };
                            let Some(Ok(next_m)) = ready else {
                                should_exit = true;
                                break;
                            };
                            match prepare_zero_copy_msg(next_m, &state, &mut lim, is_host_to_ctrl).await {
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

/// Full-duplex decoupled bidirectional bridge: `host->ctrl` and `ctrl->host` run in independent
/// tasks so heavy downstream video frames never head-of-line block upstream mouse/keyboard input.
async fn bridge_two_ws(
    host_ws: WebSocket,
    ctrl_ws: WebSocket,
    state: Arc<RelayState>,
    session_id: &str,
    host_tok: &str,
    ctrl_tok: &str,
    max_kbps: u32,
) {
    let is_media_substream = session_id.ends_with("__media");
    let _active_guard = if !is_media_substream {
        state.active_sessions.fetch_add(1, Ordering::Relaxed);
        Some(ActiveSessionGuard(&state.active_sessions))
    } else {
        None
    };

    let _udp_guard = if !is_media_substream {
        let udp_sid = kuku_remote::udp_fast::derive_relay_udp_session_id(session_id);
        let host_bind_mac = kuku_remote::udp_fast::derive_relay_udp_bind_mac(true, session_id, host_tok);
        let ctrl_bind_mac = kuku_remote::udp_fast::derive_relay_udp_bind_mac(false, session_id, ctrl_tok);
        let sidx = (udp_sid as usize) & (SHARD_COUNT - 1);
        if let Ok(mut g) = state.udp_shards[sidx].write() {
            g.insert(
                udp_sid,
                RelayUdpPair {
                    host_bind_mac,
                    ctrl_bind_mac,
                    host_addr: None,
                    ctrl_addr: None,
                },
            );
        }
        Some(RelayUdpRouteGuard {
            state: &state,
            udp_sid,
        })
    } else {
        None
    };

    let (host_tx, host_rx) = host_ws.split();
    let (ctrl_tx, ctrl_rx) = ctrl_ws.split();

    let h2c = tokio::spawn(pump_one_way(
        host_rx,
        ctrl_tx,
        Arc::clone(&state),
        max_kbps,
        true,
    ));
    let c2h = tokio::spawn(pump_one_way(
        ctrl_rx,
        host_tx,
        Arc::clone(&state),
        max_kbps,
        false,
    ));

    let mut h2c = h2c;
    let mut c2h = c2h;
    tokio::select! {
        _ = &mut h2c => {
            c2h.abort();
        }
        _ = &mut c2h => {
            h2c.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use kuku_remote::ws::{WsFrame, client_ws_connect, try_pop_ws_frame, write_ws_frame};
    use sha2::{Digest, Sha256};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn sign_test_ticket(
        sid: &str,
        role: &str,
        max_kbps: u32,
        exp: u64,
        jti: Option<&str>,
        secret: &str,
    ) -> String {
        let json = serde_json::json!({
            "sid": sid,
            "role": role,
            "max_kbps": max_kbps,
            "exp": exp,
            "jti": jti,
        })
        .to_string();
        let b64 = kuku_remote::base64_encode(json.as_bytes())
            .replace('+', "-")
            .replace('/', "_")
            .trim_end_matches('=')
            .to_owned();
        let mac = hmac_sha256_hex(secret.as_bytes(), b64.as_bytes());
        format!("{b64}.{mac}")
    }

    #[test]
    fn keypair_and_ticket_verification_work() {
        let kp = generate_ed25519_keypair();
        assert_eq!(kp.private_seed_hex.len(), 64);
        assert_eq!(kp.public_key_hex.len(), 64);

        let now = now_epoch_ms();
        let tok = sign_test_ticket("sess-1", "controller", 4000, now + 30_000, None, "node-sec");
        assert_eq!(
            verify_hmac_ticket(&tok, "sess-1", "controller", "node-sec", now).unwrap(),
            4000
        );
        assert!(verify_hmac_ticket(&tok, "sess-1", "host", "node-sec", now).is_err());
        assert!(verify_hmac_ticket(&tok, "sess-1", "controller", "wrong", now).is_err());
        assert!(verify_hmac_ticket(&tok, "sess-1", "controller", "node-sec", now + 40_000).is_err());
    }

    #[tokio::test]
    async fn official_relay_verifies_cert_blocks_replay_rate_limits_and_bridges_frames() {
        let authority = SigningKey::from_bytes(&[9u8; 32]);
        let auth_pub_hex = hex_encode(&authority.verifying_key().to_bytes());
        let now = now_epoch_ms();
        let mut cert = OfficialRelayNodeCert {
            node_id: "edge-rust-01".into(),
            display_name: "Rust Edge 01".into(),
            region: "ap-east-1".into(),
            ws_url: "ws://127.0.0.1:0".into(),
            node_pubkey_hex: "aa".repeat(32),
            issued_at_ms: now.saturating_sub(1_000),
            expires_at_ms: now + 3_600_000,
            signature_hex: String::new(),
        };
        cert.signature_hex =
            hex_encode(&authority.sign(cert.canonical_payload().as_bytes()).to_bytes());

        let mut bad_cert = cert.clone();
        bad_cert.region = "tampered".into();
        assert!(
            RelayState::try_new(RelayServerConfig {
                official_authority_pubkey_hex: auth_pub_hex.clone(),
                official_node_secret: "edge-secret-1".into(),
                official_node_cert: bad_cert,
            })
            .is_err()
        );

        let state = RelayState::try_new(RelayServerConfig {
            official_authority_pubkey_hex: auth_pub_hex,
            official_node_secret: "edge-secret-1".into(),
            official_node_cert: cert,
        })
        .expect("official state valid");

        let listener = bind_tuned_tcp_listener("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let app = build_relay_router(Arc::clone(&state));
        let srv = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let sid = "s-rust-1";
        let host_tok =
            sign_test_ticket(sid, "host", 0, now + 30_000, Some("jti-h1"), "edge-secret-1");
        let ctrl_tok = sign_test_ticket(
            sid,
            "controller",
            0,
            now + 30_000,
            Some("jti-c1"),
            "edge-secret-1",
        );
        let base_ws = format!("ws://127.0.0.1:{port}");

        // Invalid ticket rejected
        assert!(
            client_ws_connect(&base_ws, &format!("/v1/relay/{sid}?role=controller&token=bad"))
                .await
                .is_err()
        );

        let (mut host_ws, _) =
            client_ws_connect(&base_ws, &format!("/v1/relay/{sid}?role=host&token={host_tok}"))
                .await
                .unwrap();
        let (mut ctrl_ws, _) = client_ws_connect(
            &base_ws,
            &format!("/v1/relay/{sid}?role=controller&token={ctrl_tok}"),
        )
        .await
        .unwrap();

        // Replayed jti rejected
        assert!(
            client_ws_connect(
                &base_ws,
                &format!("/v1/relay/{sid}?role=controller&token={ctrl_tok}"),
            )
            .await
            .is_err()
        );

        write_ws_frame(&mut ctrl_ws, 0x2, b"RUST_RELAY_OK", true)
            .await
            .unwrap();
        let mut rx_buf = Vec::new();
        let mut chunk = [0u8; 256];
        let got = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let n = host_ws.read(&mut chunk).await.unwrap();
                rx_buf.extend_from_slice(&chunk[..n]);
                if let Ok(Some(WsFrame::Binary(data))) = try_pop_ws_frame(&mut rx_buf) {
                    return data;
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(got, b"RUST_RELAY_OK");
        assert!(state.total_bytes_relayed.load(Ordering::Relaxed) >= 13);

        // Drain mode rejects new sessions cleanly
        state.draining.store(true, Ordering::Relaxed);
        let drain_tok = sign_test_ticket(
            "s-drain",
            "controller",
            0,
            now + 30_000,
            Some("jti-d1"),
            "edge-secret-1",
        );
        assert!(
            client_ws_connect(
                &base_ws,
                &format!("/v1/relay/s-drain?role=controller&token={drain_tok}"),
            )
            .await
            .is_err()
        );

        srv.abort();
    }

    #[tokio::test]
    async fn dynamic_port_hot_switch_keeps_active_session_alive() {
        let authority = SigningKey::from_bytes(&[13u8; 32]);
        let auth_pub_hex = hex_encode(&authority.verifying_key().to_bytes());
        let now = now_epoch_ms();
        let mut cert = OfficialRelayNodeCert {
            node_id: "nat-edge-01".into(),
            display_name: "NAT Edge 01".into(),
            region: "cn-south".into(),
            ws_url: "ws://127.0.0.1:0".into(),
            node_pubkey_hex: "cc".repeat(32),
            issued_at_ms: now.saturating_sub(1_000),
            expires_at_ms: now + 3_600_000,
            signature_hex: String::new(),
        };
        cert.signature_hex =
            hex_encode(&authority.sign(cert.canonical_payload().as_bytes()).to_bytes());

        // Reserve a free port to hot-switch onto
        let probe_sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let next_port = probe_sock.local_addr().unwrap().port();
        drop(probe_sock);

        let state = RelayState::try_new_with_options(
            RelayServerConfig {
                official_authority_pubkey_hex: auth_pub_hex,
                official_node_secret: "nat-secret".into(),
                official_node_cert: cert,
            },
            RelayRuntimeOptions {
                initial_listen_port: 0,
                ..RelayRuntimeOptions::default()
            },
        )
        .unwrap();

        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let st_srv = Arc::clone(&state);
        let sup = tokio::spawn(async move {
            run_dynamic_relay_server("127.0.0.1", 0, st_srv, async move {
                let _ = stop_rx.await;
            })
            .await
            .unwrap();
        });

        while state.active_listen_port.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let port1 = state.active_listen_port.load(Ordering::SeqCst);

        let sid1 = "s-keepalive";
        let h_tok = sign_test_ticket(sid1, "host", 0, now + 30_000, Some("jh1"), "nat-secret");
        let c_tok =
            sign_test_ticket(sid1, "controller", 0, now + 30_000, Some("jc1"), "nat-secret");
        let (mut h1, _) = client_ws_connect(
            &format!("ws://127.0.0.1:{port1}"),
            &format!("/v1/relay/{sid1}?role=host&token={h_tok}"),
        )
        .await
        .unwrap();
        let (mut c1, _) = client_ws_connect(
            &format!("ws://127.0.0.1:{port1}"),
            &format!("/v1/relay/{sid1}?role=controller&token={c_tok}"),
        )
        .await
        .unwrap();

        // Hot-switch to `next_port`!
        state.request_listen_port(next_port);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while state.active_listen_port.load(Ordering::SeqCst) != next_port
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(state.active_listen_port.load(Ordering::SeqCst), next_port);

        // Existing session on `port1` MUST still bridge packets without interruption!
        write_ws_frame(&mut c1, 0x2, b"STILL_ALIVE", true)
            .await
            .unwrap();
        let mut buf = Vec::new();
        let mut tmp = [0u8; 128];
        let msg = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let n = h1.read(&mut tmp).await.unwrap();
                buf.extend_from_slice(&tmp[..n]);
                if let Ok(Some(WsFrame::Binary(d))) = try_pop_ws_frame(&mut buf) {
                    return d;
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(msg, b"STILL_ALIVE");

        // And new connections work on `next_port`!
        let resp = reqwest::get(format!("http://127.0.0.1:{next_port}/healthz"))
            .await
            .unwrap();
        assert!(resp.status().is_success());

        let _ = stop_tx.send(());
        let _ = sup.await;
    }

    #[tokio::test]
    async fn signed_updater_rejects_scripts_tampering_and_downgrades_and_installs_valid_elf() {
        let authority_seed = [21u8; 32];
        let authority = SigningKey::from_bytes(&authority_seed);
        let auth_sec_hex = hex_encode(&authority_seed);
        let auth_pub_hex = hex_encode(&authority.verifying_key().to_bytes());
        let now = now_epoch_ms();
        let arch = updater::current_relay_arch();

        // 8 KiB synthetic ELF binary (`\x7fELF...`)
        let mut valid_elf = vec![0u8; 8192];
        valid_elf[..4].copy_from_slice(b"\x7fELF");
        valid_elf[4..16].copy_from_slice(b"kuku-v0.2.0!");
        let valid_sha = hex_encode(&Sha256::digest(&valid_elf));

        // 8 KiB malicious shell script (`#!/bin/sh\n...`)
        let mut evil_script = vec![b'#'; 8192];
        evil_script[..10].copy_from_slice(b"#!/bin/sh\n");
        let script_sha = hex_encode(&Sha256::digest(&evil_script));

        let bin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bin_port = bin_listener.local_addr().unwrap().port();
        let elf_clone = valid_elf.clone();
        let script_clone = evil_script.clone();
        let file_srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = bin_listener.accept().await else {
                    break;
                };
                let elf_b = elf_clone.clone();
                let scr_b = script_clone.clone();
                tokio::spawn(async move {
                    let mut req_buf = [0u8; 1024];
                    let n = sock.read(&mut req_buf).await.unwrap_or(0);
                    let req_line = String::from_utf8_lossy(&req_buf[..n]);
                    let body = if req_line.contains("/evil.sh") {
                        scr_b
                    } else {
                        elf_b
                    };
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(head.as_bytes()).await;
                    let _ = sock.write_all(&body).await;
                });
            }
        });

        let scratch =
            std::env::temp_dir().join(format!("kuku-relay-upd-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&scratch).unwrap();
        let target_exe = scratch.join("kuku-relay");
        fs::write(&target_exe, b"old-binary").unwrap();

        // 1. Downgrade version (`0.1.0` when current is `0.1.0`) MUST be rejected
        let mut downgrade_m = SignedRelayUpdateManifest {
            version: "0.1.0".into(),
            arch: arch.into(),
            download_url: format!("http://127.0.0.1:{bin_port}/kuku-relay"),
            sha256_hex: valid_sha.clone(),
            file_size_bytes: valid_elf.len() as u64,
            issued_at_ms: now.saturating_sub(1_000),
            expires_at_ms: now + 60_000,
            signature_hex: String::new(),
        };
        downgrade_m.sign_with_secret_hex(&auth_sec_hex).unwrap();
        assert!(
            updater::download_and_install_signed_update(
                &downgrade_m,
                &auth_pub_hex,
                "0.1.0",
                arch,
                &target_exe,
                true,
            )
            .await
            .is_err()
        );

        // 2. Shell script payload (even if signed!) MUST be rejected by ELF/Mach-O magic gate!
        let mut script_m = SignedRelayUpdateManifest {
            version: "0.2.0".into(),
            arch: arch.into(),
            download_url: format!("http://127.0.0.1:{bin_port}/evil.sh"),
            sha256_hex: script_sha,
            file_size_bytes: evil_script.len() as u64,
            issued_at_ms: now.saturating_sub(1_000),
            expires_at_ms: now + 60_000,
            signature_hex: String::new(),
        };
        script_m.sign_with_secret_hex(&auth_sec_hex).unwrap();
        assert!(
            updater::download_and_install_signed_update(
                &script_m,
                &auth_pub_hex,
                "0.1.0",
                arch,
                &target_exe,
                true,
            )
            .await
            .is_err()
        );
        assert_eq!(fs::read(&target_exe).unwrap(), b"old-binary");

        // 3. Valid Ed25519-signed ELF binary upgrades atomically!
        let mut valid_m = SignedRelayUpdateManifest {
            version: "0.2.0".into(),
            arch: arch.into(),
            download_url: format!("http://127.0.0.1:{bin_port}/kuku-relay"),
            sha256_hex: valid_sha,
            file_size_bytes: valid_elf.len() as u64,
            issued_at_ms: now.saturating_sub(1_000),
            expires_at_ms: now + 60_000,
            signature_hex: String::new(),
        };
        valid_m.sign_with_secret_hex(&auth_sec_hex).unwrap();

        // Tampering download_url after signing MUST fail Ed25519 verification before HTTP request!
        let mut tampered_m = valid_m.clone();
        tampered_m.download_url = format!("http://127.0.0.1:{bin_port}/evil.sh");
        assert!(
            updater::download_and_install_signed_update(
                &tampered_m,
                &auth_pub_hex,
                "0.1.0",
                arch,
                &target_exe,
                true,
            )
            .await
            .is_err()
        );

        updater::download_and_install_signed_update(
            &valid_m,
            &auth_pub_hex,
            "0.1.0",
            arch,
            &target_exe,
            true,
        )
        .await
        .expect("signed ELF update must succeed");
        assert_eq!(fs::read(&target_exe).unwrap(), valid_elf);

        file_srv.abort();
        let _ = fs::remove_dir_all(&scratch);
    }

    #[tokio::test]
    async fn relay_interactive_small_packets_bypass_narrow_rate_limit() {
        let authority = SigningKey::from_bytes(&[11u8; 32]);
        let auth_pub_hex = hex_encode(&authority.verifying_key().to_bytes());
        let now = now_epoch_ms();
        let mut cert = OfficialRelayNodeCert {
            node_id: "official-fast-1".into(),
            display_name: "Fast Edge".into(),
            region: "cn-east".into(),
            ws_url: "wss://fast.kukuvm.com".into(),
            node_pubkey_hex: "bb".repeat(32),
            issued_at_ms: now.saturating_sub(1_000),
            expires_at_ms: now + 60_000,
            signature_hex: String::new(),
        };
        cert.signature_hex =
            hex_encode(&authority.sign(cert.canonical_payload().as_bytes()).to_bytes());
        let state = RelayState::try_new(RelayServerConfig {
            official_authority_pubkey_hex: auth_pub_hex,
            official_node_secret: "fast-secret".into(),
            official_node_cert: cert,
        })
        .unwrap();
        let listener = bind_tuned_tcp_listener("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let app = build_relay_router(Arc::clone(&state));
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let sid = "s-fast-input";
        let host_tok = sign_test_ticket(sid, "host", 40, now + 30_000, Some("j-h"), "fast-secret");
        let ctrl_tok =
            sign_test_ticket(sid, "controller", 40, now + 30_000, Some("j-c"), "fast-secret");
        let base_ws = format!("ws://127.0.0.1:{port}");
        let (mut host_ws, _) =
            client_ws_connect(&base_ws, &format!("/v1/relay/{sid}?role=host&token={host_tok}"))
                .await
                .unwrap();
        let (mut ctrl_ws, _) = client_ws_connect(
            &base_ws,
            &format!("/v1/relay/{sid}?role=controller&token={ctrl_tok}"),
        )
        .await
        .unwrap();

        let t0 = Instant::now();
        for seq in 0u8..12 {
            let pkt = [0x06, 0, 0, seq, 0, 0, 0, seq, 0, 0, 0];
            write_ws_frame(&mut ctrl_ws, 0x2, &pkt, true).await.unwrap();
        }
        let mut rx_buf = Vec::new();
        let mut chunk = [0u8; 512];
        let mut received = 0usize;
        tokio::time::timeout(Duration::from_millis(500), async {
            while received < 12 {
                let n = host_ws.read(&mut chunk).await.unwrap();
                rx_buf.extend_from_slice(&chunk[..n]);
                while let Ok(Some(WsFrame::Binary(d))) = try_pop_ws_frame(&mut rx_buf) {
                    assert_eq!(d.len(), 11);
                    received += 1;
                }
            }
        })
        .await
        .expect("12 interactive pointer packets must bypass narrow relay limiter");
        assert!(t0.elapsed() < Duration::from_millis(300));
        srv.abort();
    }

    #[tokio::test]
    async fn authenticated_krp_udp_relays_end_to_end_and_drops_spoofed_packets() {
        use kuku_remote::udp_fast::{
            KrpUdpCipher, UDP_PKT_PROBE_ACK, UDP_PKT_RELAY_BIND_ACK, UDP_PKT_VIDEO_FRAG,
            UdpVideoReassembler, build_relay_bind_datagram, derive_relay_udp_bind_mac,
            fragment_and_seal_video_frame, generate_relay_udp_session_key, open_host_datagram,
            seal_client_probe,
        };

        let authority = SigningKey::from_bytes(&[12u8; 32]);
        let auth_pub_hex = hex_encode(&authority.verifying_key().to_bytes());
        let now = now_epoch_ms();
        let mut cert = OfficialRelayNodeCert {
            node_id: "udp-edge-01".into(),
            display_name: "UDP Edge".into(),
            region: "cn-hk".into(),
            ws_url: "ws://127.0.0.1:0".into(),
            node_pubkey_hex: "cc".repeat(32),
            issued_at_ms: now.saturating_sub(1_000),
            expires_at_ms: now + 60_000,
            signature_hex: String::new(),
        };
        cert.signature_hex =
            hex_encode(&authority.sign(cert.canonical_payload().as_bytes()).to_bytes());
        let state = RelayState::try_new(RelayServerConfig {
            official_authority_pubkey_hex: auth_pub_hex,
            official_node_secret: "udp-secret".into(),
            official_node_cert: cert,
        })
        .unwrap();

        let listener = bind_tuned_tcp_listener("127.0.0.1:0").unwrap();
        let (port, stop_tx, _handle) = spawn_listener_worker(listener, Arc::clone(&state)).unwrap();

        let sid = "s-udp-relay-1";
        let host_tok = sign_test_ticket(sid, "host", 0, now + 30_000, Some("jh-u"), "udp-secret");
        let ctrl_tok =
            sign_test_ticket(sid, "controller", 0, now + 30_000, Some("jc-u"), "udp-secret");
        let base_ws = format!("ws://127.0.0.1:{port}");
        let (_host_ws, _) =
            client_ws_connect(&base_ws, &format!("/v1/relay/{sid}?role=host&token={host_tok}"))
                .await
                .unwrap();
        let (_ctrl_ws, _) = client_ws_connect(
            &base_ws,
            &format!("/v1/relay/{sid}?role=controller&token={ctrl_tok}"),
        )
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;

        let relay_udp_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let host_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ctrl_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let attacker_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let (e2ee_udp_key, udp_sid, _) = generate_relay_udp_session_key(sid);
        let host_cipher = KrpUdpCipher::new(&e2ee_udp_key).unwrap();
        let ctrl_cipher = KrpUdpCipher::new(&e2ee_udp_key).unwrap();

        // 1. Spoofed bind with wrong MAC must be silently ignored (zero reply)
        let bad_bind = build_relay_bind_datagram(true, udp_sid, 1, &[0xAA; 16]);
        attacker_udp.send_to(&bad_bind, relay_udp_addr).await.unwrap();
        let mut tmp = [0u8; 2048];
        assert!(
            tokio::time::timeout(Duration::from_millis(60), attacker_udp.recv_from(&mut tmp))
                .await
                .is_err()
        );

        // 2. Genuine Host & Controller bind via ticket-derived MACs
        let host_mac = derive_relay_udp_bind_mac(true, sid, &host_tok);
        let ctrl_mac = derive_relay_udp_bind_mac(false, sid, &ctrl_tok);
        host_udp
            .send_to(&build_relay_bind_datagram(true, udp_sid, 1, &host_mac), relay_udp_addr)
            .await
            .unwrap();
        let (hn, _) = tokio::time::timeout(Duration::from_secs(1), host_udp.recv_from(&mut tmp))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(tmp[2], UDP_PKT_RELAY_BIND_ACK);
        assert_eq!(hn, 20);

        ctrl_udp
            .send_to(&build_relay_bind_datagram(false, udp_sid, 1, &ctrl_mac), relay_udp_addr)
            .await
            .unwrap();
        let (cn, _) = tokio::time::timeout(Duration::from_secs(1), ctrl_udp.recv_from(&mut tmp))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(tmp[2], UDP_PKT_RELAY_BIND_ACK);
        assert_eq!(cn, 20);

        // 3. End-to-end encrypted probe + fragmented HEVC video frame relayed over UDP
        let probe = seal_client_probe(&ctrl_cipher, 777).unwrap();
        ctrl_udp.send_to(&probe, relay_udp_addr).await.unwrap();
        let (pn, _) = tokio::time::timeout(Duration::from_secs(1), host_udp.recv_from(&mut tmp))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&tmp[..pn], probe.as_slice());

        let ack = host_cipher
            .seal_datagram(UDP_PKT_PROBE_ACK, 1, &777u64.to_le_bytes())
            .unwrap();
        host_udp.send_to(&ack, relay_udp_addr).await.unwrap();
        let (an, _) = tokio::time::timeout(Duration::from_secs(1), ctrl_udp.recv_from(&mut tmp))
            .await
            .unwrap()
            .unwrap();
        let (akind, aplain) = open_host_datagram(&ctrl_cipher, &tmp[..an]).unwrap();
        assert_eq!(akind, UDP_PKT_PROBE_ACK);
        assert_eq!(&aplain, &777u64.to_le_bytes());

        let video_payload: Vec<u8> = (0..2500).map(|i| (i % 251) as u8).collect();
        let frags = fragment_and_seal_video_frame(&host_cipher, 9, &video_payload).unwrap();
        for f in &frags {
            host_udp.send_to(f, relay_udp_addr).await.unwrap();
        }
        let mut reasm = UdpVideoReassembler::default();
        let mut assembled = None;
        for _ in 0..frags.len() {
            let (vn, _) = tokio::time::timeout(Duration::from_secs(1), ctrl_udp.recv_from(&mut tmp))
                .await
                .unwrap()
                .unwrap();
            let (vkind, vplain) = open_host_datagram(&ctrl_cipher, &tmp[..vn]).unwrap();
            assert_eq!(vkind, UDP_PKT_VIDEO_FRAG);
            if let (Some(done), _) = reasm.push_fragment(&vplain, Instant::now()) {
                assembled = Some(done);
            }
        }
        assert_eq!(assembled.unwrap(), video_payload);

        // 4. Stateless Edge Echo preflight returns non-amplifying 28B reflex address
        let echo_req = kuku_remote::udp_fast::build_edge_echo_request(0x1357_2468, 42);
        ctrl_udp.send_to(&echo_req, relay_udp_addr).await.unwrap();
        let (en, _) = tokio::time::timeout(Duration::from_secs(1), ctrl_udp.recv_from(&mut tmp))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(en, 28);
        let (ets, obs) =
            kuku_remote::udp_fast::parse_edge_echo_response(&tmp[..en], 0x1357_2468).unwrap();
        assert_eq!(ets, 42);
        assert_eq!(obs.unwrap().port(), ctrl_udp.local_addr().unwrap().port());

        // 5. Seamless Wi-Fi -> 5G Active UDP Migration + Selective NACK/RTX forwarding
        let roamed_ctrl_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        assert_ne!(
            roamed_ctrl_udp.local_addr().unwrap(),
            ctrl_udp.local_addr().unwrap()
        );
        roamed_ctrl_udp
            .send_to(&build_relay_bind_datagram(false, udp_sid, 2, &ctrl_mac), relay_udp_addr)
            .await
            .unwrap();
        let (rn, _) =
            tokio::time::timeout(Duration::from_secs(1), roamed_ctrl_udp.recv_from(&mut tmp))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(tmp[2], UDP_PKT_RELAY_BIND_ACK);
        assert_eq!(rn, 20);
        assert_eq!(state.udp_migrations_total.load(Ordering::Relaxed), 1);

        // Selective NACK from roamed controller reaches host, and RTX from host reaches roamed controller!
        let nack_pkt = kuku_remote::udp_fast::seal_client_video_nack(&ctrl_cipher, 10, &[1]).unwrap();
        roamed_ctrl_udp.send_to(&nack_pkt, relay_udp_addr).await.unwrap();
        let (nn, _) = tokio::time::timeout(Duration::from_secs(1), host_udp.recv_from(&mut tmp))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&tmp[..nn], nack_pkt.as_slice());

        let rtx_pkt = host_cipher
            .seal_datagram(kuku_remote::udp_fast::UDP_PKT_VIDEO_RTX, 1, &[10, 0, 0, 0, 1, 0, 2, 0, 0x99])
            .unwrap();
        host_udp.send_to(&rtx_pkt, relay_udp_addr).await.unwrap();
        let (rxn, _) =
            tokio::time::timeout(Duration::from_secs(1), roamed_ctrl_udp.recv_from(&mut tmp))
                .await
                .unwrap()
                .unwrap();
        let (rx_kind, _) = open_host_datagram(&ctrl_cipher, &tmp[..rxn]).unwrap();
        assert_eq!(rx_kind, kuku_remote::udp_fast::UDP_PKT_VIDEO_RTX);

        let _ = stop_tx.send(());
    }
}
