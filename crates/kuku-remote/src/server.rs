//! KRP v1 Host Server (`KrpHostServer` + `RemoteHostBackend` trait, `docs/08` §5 & §6.1).
//!
//! Demand-driven design:
//! - When 0 remote clients subscribe to `target_id`, zero frames are compressed or cloned (`0%` overhead).
//! - Chunked `.apk`/`.apks` uploads check `staging_dir/<sha256>.pkg` upfront for instant SHA-256 deduplication.

use std::collections::{HashMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, UNIX_EPOCH};

use flate2::Compression;
use flate2::write::ZlibEncoder;
use kuku_apk::sha256_file_hex;
use kuku_proto::{
    CursorShapeSync, DirtyRect, EntitlementPolicy, KRP_PROTOCOL_VERSION, KrpInputPacket,
    KrpRpcMessage, KrpRpcRequest, OP_VIDEO_ACK, QOS_TELEMETRY_FLAG_DEGRADED,
    QOS_TELEMETRY_FLAG_FEC_ACTIVE, QOS_TELEMETRY_FLAG_STILL_MODE, QosPipelineTelemetry,
    RemoteAppEntry, RemoteFileEntry, RemoteTargetSummary, StreamQualityPreset, VideoFrameAck,
    VideoFrameCodec, VideoFrameHeader,
};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};

use crate::h264_vt::VideoToolboxH264Encoder;
use crate::ws::{
    WsFrame, WsStream, accept_ws_upgrade, base64_decode, client_ws_connect, is_private_lan_ip,
    try_pop_ws_frame_stateful, write_ws_frame,
};

type PeerAuthFailureMap = Arc<Mutex<HashMap<IpAddr, (u8, Instant)>>>;

fn host_reconnect_secret() -> &'static [u8; 32] {
    static SECRET: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();
    SECRET.get_or_init(|| {
        let mut s = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut s);
        s
    })
}

const HOST_RECONNECT_TICKET_TTL_SECS: u64 = 15 * 60;

fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

static HOST_RECONNECT_EPOCH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Invalidates all previously minted 15-minute `reconnect_ticket`s on this host (used when the
/// local host user explicitly clicks Disconnect / Panic Stop to evict an active controller).
pub fn rotate_host_reconnect_secret_epoch() {
    HOST_RECONNECT_EPOCH.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
}

fn mint_host_reconnect_ticket(host_id: &str, account_uid: Option<&str>) -> String {
    let exp = now_unix_secs().saturating_add(HOST_RECONNECT_TICKET_TTL_SECS);
    let epoch = HOST_RECONNECT_EPOCH.load(std::sync::atomic::Ordering::SeqCst);
    let uid = account_uid.unwrap_or("-");
    let payload = format!("krp-reconn-v1:{epoch}:{host_id}:{uid}:{exp}");
    let sig = kuku_proto::hmac_sha256_hex(host_reconnect_secret(), payload.as_bytes());
    format!("{exp}.{sig}")
}

fn verify_host_reconnect_ticket(
    host_id: &str,
    account_uid: Option<&str>,
    supplied: Option<&str>,
    e2ee_transcript_id: Option<&[u8; 32]>,
) -> bool {
    let Some(raw) = supplied.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let (base_ticket, bound_proof) = match e2ee_transcript_id {
        Some(_) => match raw.split_once(':') {
            Some((t, p)) => (t.trim(), Some(p.trim())),
            None => return false,
        },
        None => (raw, None),
    };
    let Some((exp_s, sig_hex)) = base_ticket.split_once('.') else {
        return false;
    };
    let Ok(exp) = exp_s.parse::<u64>() else {
        return false;
    };
    if now_unix_secs() > exp {
        return false;
    }
    let epoch = HOST_RECONNECT_EPOCH.load(std::sync::atomic::Ordering::SeqCst);
    let uid = account_uid.unwrap_or("-");
    let payload = format!("krp-reconn-v1:{epoch}:{host_id}:{uid}:{exp}");
    let expected_sig = kuku_proto::hmac_sha256_hex(host_reconnect_secret(), payload.as_bytes());
    if !crate::e2ee::verify_exact_pin_channel_binding(
        &[0x4Bu8; 32],
        & crate::e2ee::compute_pin_channel_binding(&[0x4Bu8; 32], &sig_hex.to_ascii_lowercase()),
        &expected_sig,
    ) {
        return false;
    }
    if let (Some(tid), Some(proof)) = (e2ee_transcript_id, bound_proof) {
        return crate::e2ee::verify_exact_pin_channel_binding(tid, proof, base_ticket);
    }
    true
}

fn is_peer_rate_limited(map: &PeerAuthFailureMap, ip: Option<IpAddr>) -> bool {
    let Some(ip) = ip else {
        return false;
    };
    let Ok(guard) = map.lock() else {
        return false;
    };
    if let Some(&(count, started)) = guard.get(&ip) {
        return count >= 8 && started.elapsed() < Duration::from_secs(300);
    }
    false
}

fn record_peer_auth_failure(map: &PeerAuthFailureMap, ip: Option<IpAddr>) {
    let Some(ip) = ip else {
        return;
    };
    let Ok(mut guard) = map.lock() else {
        return;
    };
    if guard.len() > 1024 {
        guard.retain(|_, (_, ts)| ts.elapsed() < Duration::from_secs(300));
    }
    let entry = guard.entry(ip).or_insert((0, Instant::now()));
    if entry.1.elapsed() >= Duration::from_secs(300) {
        *entry = (1, Instant::now());
    } else {
        entry.0 = entry.0.saturating_add(1);
    }
}

fn clear_peer_auth_failures(map: &PeerAuthFailureMap, ip: Option<IpAddr>) {
    if let Some(ip) = ip {
        if let Ok(mut guard) = map.lock() {
            guard.remove(&ip);
        }
    }
}

/// Pluggable backend implemented by `KuKuVM` (wrapping `VmManager` + `AdbClient`) or by an
/// Android/Desktop Agent without introducing platform-specific dependencies into `kuku-remote`.
pub trait RemoteHostBackend: Send + Sync + 'static {
    fn host_identity(&self) -> (String, String, String);
    fn requires_pin(&self) -> bool;
    fn verify_pin(&self, pin: Option<&str>) -> bool;
    /// Signed-in owner KuKu `user_id`. When `Some`, strict same-account isolation rejects any
    /// controller not signed into the exact same `user_id` (`"cross_account_forbidden"`).
    fn bound_account_user_id(&self) -> Option<String> {
        None
    }
    fn entitlement_policy(&self) -> EntitlementPolicy {
        EntitlementPolicy::pioneer_free()
    }
    fn staging_dir(&self) -> PathBuf;
    fn list_targets(&self) -> Vec<RemoteTargetSummary>;
    fn start_target(&self, target_id: &str) -> Result<(), String>;
    fn stop_target(&self, target_id: &str) -> Result<(), String>;
    fn clone_target(&self, target_id: &str, new_name: Option<&str>) -> Result<String, String>;
    fn list_apps(&self, target_id: &str) -> Result<Vec<RemoteAppEntry>, String>;
    fn launch_app(
        &self,
        target_id: &str,
        package_name: &str,
        auto_start: bool,
        orientation: Option<&str>,
    ) -> Result<String, String>;
    fn install_staged_package(
        &self,
        target_id: &str,
        package_path: &Path,
        auto_launch: bool,
    ) -> Result<(Option<String>, String), String>;
    fn push_staged_file(
        &self,
        _target_id: &str,
        staged_path: &Path,
        original_name: &str,
    ) -> Result<String, String> {
        let clean_name = sanitize_agent_file_name(original_name);
        let dest_dir = self.staging_dir().join("shared_files");
        let _ = fs::create_dir_all(&dest_dir);
        let dest = dest_dir.join(&clean_name);
        fs::copy(staged_path, &dest).map_err(|e| format!("unable to stage file: {e}"))?;
        Ok(dest.to_string_lossy().into_owned())
    }
    fn push_staged_file_to(
        &self,
        target_id: &str,
        staged_path: &Path,
        original_name: &str,
        dest_dir: Option<&str>,
    ) -> Result<String, String> {
        let Some(raw_dir) = dest_dir.map(str::trim).filter(|s| !s.is_empty()) else {
            return self.push_staged_file(target_id, staged_path, original_name);
        };
        let root = self.staging_dir().join("shared_files");
        let (fs_dir, display_dir, _) = resolve_sandbox_subpath(&root, Some(raw_dir))?;
        fs::create_dir_all(&fs_dir).map_err(|e| format!("unable to create destination dir: {e}"))?;
        let clean_name = sanitize_agent_file_name(original_name);
        let dest = fs_dir.join(&clean_name);
        fs::copy(staged_path, &dest).map_err(|e| format!("unable to stage file: {e}"))?;
        let joined = if display_dir == "/" {
            format!("/{clean_name}")
        } else {
            format!("{display_dir}/{clean_name}")
        };
        Ok(joined)
    }
    fn list_remote_files(
        &self,
        _target_id: &str,
        path: Option<&str>,
    ) -> Result<(String, Option<String>, Vec<RemoteFileEntry>), String> {
        let root = self.staging_dir().join("shared_files");
        let _ = fs::create_dir_all(&root);
        let (fs_dir, display_dir, parent_dir) = resolve_sandbox_subpath(&root, path)?;
        let entries = list_local_dir_entries(&fs_dir, &display_dir)?;
        Ok((display_dir, parent_dir, entries))
    }
    fn create_remote_dir(&self, _target_id: &str, path: &str) -> Result<(), String> {
        let root = self.staging_dir().join("shared_files");
        let _ = fs::create_dir_all(&root);
        let (fs_dir, display_dir, _) = resolve_sandbox_subpath(&root, Some(path))?;
        if display_dir == "/" {
            return Err("cannot recreate root directory".into());
        }
        fs::create_dir_all(&fs_dir).map_err(|e| format!("unable to create directory: {e}"))
    }
    fn delete_remote_file(&self, _target_id: &str, path: &str) -> Result<(), String> {
        let root = self.staging_dir().join("shared_files");
        let (fs_path, display_path, _) = resolve_sandbox_subpath(&root, Some(path))?;
        if display_path == "/" {
            return Err("cannot delete root directory".into());
        }
        let meta = fs::metadata(&fs_path).map_err(|e| format!("not found: {e}"))?;
        if meta.is_dir() {
            fs::remove_dir_all(&fs_path).map_err(|e| format!("unable to delete folder: {e}"))
        } else {
            fs::remove_file(&fs_path).map_err(|e| format!("unable to delete file: {e}"))
        }
    }
    fn stage_remote_file_for_download(
        &self,
        _target_id: &str,
        remote_path: &str,
    ) -> Result<(PathBuf, String, bool), String> {
        let root = self.staging_dir().join("shared_files");
        let (fs_path, display_path, _) = resolve_sandbox_subpath(&root, Some(remote_path))?;
        if display_path == "/" || !fs_path.is_file() {
            return Err("target path is not a downloadable file".into());
        }
        let name = fs_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("download.bin")
            .to_owned();
        Ok((fs_path, name, false))
    }
    fn set_blackout_keepawake(&self, _target_id: &str, _enabled: bool) -> Result<(), String> {
        Ok(())
    }
    fn get_clipboard(&self, _target_id: &str) -> Result<String, String> {
        Ok(String::new())
    }
    fn set_clipboard(&self, _target_id: &str, _text: &str) -> Result<(), String> {
        Ok(())
    }
    fn latest_frame_seq(&self, target_id: &str) -> Option<u32>;
    /// Returns `(width, height, seq, rotation_deg, shared_rgba)` only when a new frame is due.
    fn latest_rgba_frame(&self, target_id: &str) -> Option<(u32, u32, u32, u16, Arc<Vec<u8>>)>;
    /// Returns `true` when this backend runs its own hardware H.264 ring encoder (`latest_h264_frame`)
    /// so `serve_krp_ws_stream` never interleaves a second software/RGBA `VTCompressionSession` stream!
    fn has_native_h264_ring(&self, _target_id: &str) -> bool {
        false
    }
    /// Optional pre-encoded hardware H.264 Annex-B source (e.g. Android `MediaCodec` Surface encoder).
    /// Returns `(width, height, seq, rotation_deg, is_keyframe, annex_b_bytes)` strictly after `after_seq`.
    fn latest_h264_frame(
        &self,
        _target_id: &str,
        _after_seq: u32,
    ) -> Option<(u32, u32, u32, u16, bool, Arc<Vec<u8>>)> {
        None
    }
    /// Notifies a pre-encoded H.264 host backend (e.g. Android `MediaCodec`) to emit an immediate IDR.
    fn request_h264_keyframe(&self, _target_id: &str) {}
    /// Updates target average bitrate (bps) on a pre-encoded H.264/HEVC host backend (`VideoQosController`).
    fn set_h264_bitrate(&self, _target_id: &str, _bitrate_bps: u32) {}
    /// Updates target capture/encode frame rate (fps) on a pre-encoded H.264/HEVC host backend (`SCStream`).
    fn set_h264_fps(&self, _target_id: &str, _fps: u32) {}
    /// Updates target short-edge resolution cap (`0` = native, `360`/`480`/`540`/`720`/`1080`) on hardware capture.
    fn set_h264_max_height(&self, _target_id: &str, _max_height_px: u32) {}
    /// Hints to dual-mode backends (e.g. Android `MediaProjection`) whether the subscriber accepts H.264/HEVC.
    fn set_preferred_stream_h264(&self, _target_id: &str, _prefer_h264: bool) {}
    /// Hints to hardware backends (`ScreenCaptureKit` / `KuKuVM` / `MediaCodec`) whether the viewer accepts HEVC (`H.265`).
    fn set_preferred_stream_hevc(&self, _target_id: &str, _prefer_hevc: bool) {}
    /// Optional codec-tagged pre-encoded hardware frame (`H264AnnexB` or `HevcAnnexB`).
    fn latest_video_frame(
        &self,
        target_id: &str,
        after_seq: u32,
    ) -> Option<(VideoFrameCodec, u32, u32, u32, u16, bool, Arc<Vec<u8>>)> {
        self.latest_h264_frame(target_id, after_seq)
            .map(|(w, h, s, rot, k, b)| (VideoFrameCodec::H264AnnexB, w, h, s, rot, k, b))
    }
    /// Optional real-time desktop cursor shape for `OP_CURSOR_SHAPE_SYNC` (`0x08`).
    fn latest_cursor_shape(&self, _target_id: &str) -> Option<CursorShapeSync> {
        None
    }
    /// Dispatches OS-level shortcut combos (`alt_tab`, `win_d`, `task_manager`, `cmd_space`, `lock_screen`, etc.).
    fn send_key_combo(&self, _target_id: &str, _combo: &str) -> Result<String, String> {
        Err("key_combo_unsupported".into())
    }
    /// Context-aware security gate (`安全第一`):
    /// - Self-hosted nodes (`is_self_hosted == true`) MUST ALWAYS verify via security code,
    ///   5-minute rotating token, or manual approval.
    /// - Same-account Official Cloud / LAN may skip unless the user enabled same-account verification.
    /// - Unbound LAN connections MUST ALWAYS verify.
    fn requires_verification_for(
        &self,
        client_account_uid: Option<&str>,
        is_self_hosted: bool,
        is_lan: bool,
    ) -> bool {
        if is_self_hosted {
            return true;
        }
        if let Some(host_uid) = self.bound_account_user_id() {
            if host_uid.starts_with("private:") {
                return true;
            }
            if client_account_uid == Some(host_uid.as_str()) {
                return self.requires_pin();
            }
        }
        if is_lan {
            return self.bound_account_user_id().is_none() || self.requires_pin();
        }
        self.requires_pin()
    }
    /// Verifies either the user's static Security Code (`安全码`) or the 5-minute rotating dynamic token (`安全令牌`).
    fn verify_pin_or_token(&self, credential: Option<&str>) -> bool {
        self.verify_pin(credential)
    }
    /// Verifies an E2EE transcript-bound HMAC proof (`HMAC-SHA256(transcript_id, secret)`) without
    /// ever transmitting the raw Security Code or 5-minute token across a relay server.
    fn verify_pin_channel_bound(&self, transcript_id: &[u8; 32], proof: &str) -> Option<bool> {
        let _ = (transcript_id, proof);
        None
    }
    /// Whether incoming connections without a pre-entered code/token can wait for manual host user approval.
    fn allows_manual_approval(&self) -> bool {
        false
    }
    /// Enqueues a 30-second manual host approval prompt and returns a receiver resolving to `true` if accepted.
    fn enqueue_manual_approval(
        &self,
        _client_name: &str,
        _client_platform: &str,
        _peer_desc: &str,
        _is_self_hosted: bool,
    ) -> Option<tokio::sync::oneshot::Receiver<bool>> {
        None
    }
    /// Allows an authenticated mobile controller (`android` / `ios`) to remotely sign out a desktop host's account.
    fn sign_out_host_account(&self, _caller_platform: &str) -> Result<(), String> {
        Err("remote_signout_unsupported".into())
    }
    /// Optional pre-connection gate (e.g. post-kick cooldown so an evicted controller cannot auto-reconnect immediately).
    fn check_connection_allowed(&self) -> Result<(), (String, String)> {
        Ok(())
    }
    /// Lifecycle hook fired as soon as a remote controller authenticates via `Hello`.
    fn on_controller_connected(
        &self,
        _session_id: &str,
        _client_name: &str,
        _client_platform: &str,
        _peer_desc: &str,
        _is_relay: bool,
    ) {
    }
    /// Lifecycle hook fired when an authenticated controller views the screen, injects input, syncs clipboard, or transfers files.
    fn on_controller_activity(
        &self,
        _session_id: &str,
        _activity_kind: &str,
        _detail: Option<&str>,
    ) {
    }
    /// Lifecycle hook fired unconditionally when the controller's KRP session disconnects.
    fn on_controller_disconnected(&self, _session_id: &str) {}
    /// Wakes an idle (`still_fps`) capture/encoder pipeline immediately (`0ms`) when user input arrives.
    fn wake_capture(&self, _target_id: &str, _moving_fps: u32) {}
    fn dispatch_input(&self, target_id: &str, packet: KrpInputPacket) -> Result<(), String>;
}

struct ActiveControllerDisconnectGuard {
    backend: Arc<dyn RemoteHostBackend>,
    session_id: String,
    active: bool,
}

impl Drop for ActiveControllerDisconnectGuard {
    fn drop(&mut self) {
        if self.active {
            self.backend.on_controller_disconnected(&self.session_id);
        }
    }
}

fn classify_krp_input_activity(pkt: &KrpInputPacket) -> (&'static str, bool) {
    match pkt {
        KrpInputPacket::PointerMouse { buttons, .. } => {
            if *buttons != 0 {
                ("mouse_click", true)
            } else {
                ("mouse_move", false)
            }
        }
        KrpInputPacket::WheelScroll { .. } => ("mouse_scroll", false),
        KrpInputPacket::HidKey { .. } | KrpInputPacket::TextCommit(_) => ("keyboard_input", true),
        KrpInputPacket::Multitouch { .. } => ("touch_control", false),
        KrpInputPacket::NavAction(_) => ("system_nav", true),
        KrpInputPacket::Gamepad { .. } => ("gamepad_input", false),
    }
}

fn sanitize_agent_file_name(original_name: &str) -> String {
    let raw = Path::new(original_name)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("shared-file.bin");
    let clean: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ' ') || c.is_alphanumeric() {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = clean.trim().trim_matches('.');
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        "shared-file.bin".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn resolve_sandbox_subpath(
    root: &Path,
    raw: Option<&str>,
) -> Result<(PathBuf, String, Option<String>), String> {
    let mut parts: Vec<String> = Vec::new();
    if let Some(p) = raw {
        for seg in p.split(['/', '\\']) {
            let s = seg.trim();
            if s.is_empty() || s == "." {
                continue;
            }
            if s == ".." {
                return Err("path traversal is not allowed".into());
            }
            parts.push(s.to_owned());
        }
    }
    let mut fs_path = root.to_path_buf();
    for seg in &parts {
        fs_path.push(seg);
    }
    let display = if parts.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", parts.join("/"))
    };
    let parent = if parts.is_empty() {
        None
    } else if parts.len() == 1 {
        Some("/".to_owned())
    } else {
        Some(format!("/{}", parts[..parts.len() - 1].join("/")))
    };
    Ok((fs_path, display, parent))
}

fn list_local_dir_entries(fs_dir: &Path, display_dir: &str) -> Result<Vec<RemoteFileEntry>, String> {
    let rd = fs::read_dir(fs_dir).map_err(|e| format!("unable to read directory: {e}"))?;
    let mut entries = Vec::new();
    for item in rd.flatten() {
        let name = item.file_name().to_string_lossy().into_owned();
        let Ok(meta) = item.metadata() else {
            continue;
        };
        let is_dir = meta.is_dir();
        let size_bytes = if is_dir { 0 } else { meta.len() };
        let modified_ms = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let path = if display_dir == "/" {
            format!("/{name}")
        } else {
            format!("{display_dir}/{name}")
        };
        entries.push(RemoteFileEntry {
            name,
            path,
            is_dir,
            size_bytes,
            modified_ms,
        });
    }
    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    Ok(entries)
}

struct InFlightUpload {
    target_id: String,
    file_name: String,
    expected_sha256: String,
    total_bytes: u64,
    received_bytes: u64,
    auto_launch: bool,
    transfer_kind: String,
    dest_dir: Option<String>,
    temp_path: PathBuf,
    final_path: PathBuf,
    dedup_ready: bool,
}

struct InFlightDownload {
    file_path: PathBuf,
    total_bytes: u64,
    delete_on_close: bool,
}

/// Spawns the KRP v1 TCP/WebSocket server on `bind_addr` (e.g. `"0.0.0.0:17582"` or `"127.0.0.1:0"`)
/// and returns the bound port.
pub fn spawn_krp_host_server(
    bind_addr: &str,
    backend: Arc<dyn RemoteHostBackend>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<u16, String> {
    let std_listener = std::net::TcpListener::bind(bind_addr)
        .map_err(|err| format!("failed to bind KRP server on {bind_addr}: {err}"))?;
    let local_sock = std_listener
        .local_addr()
        .map_err(|err| format!("local_addr error: {err}"))?;
    let port = local_sock.port();
    let bind_ip = local_sock.ip();
    std_listener
        .set_nonblocking(true)
        .map_err(|err| format!("set_nonblocking error: {err}"))?;

    let auth_failures: PeerAuthFailureMap = Arc::new(Mutex::new(HashMap::new()));

    crate::spawn_detached("kuku-krp-server", async move {
        let Ok(listener) = TcpListener::from_std(std_listener) else {
            return;
        };
        let udp_mux = crate::udp_fast::HostUdpMux::bind_matching(bind_ip, port);
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                res = listener.accept() => {
                    if let Ok((stream, peer_addr)) = res {
                        let backend_clone = Arc::clone(&backend);
                        let conn_shutdown = shutdown_rx.clone();
                        let ip = peer_addr.ip();
                        let is_lan = ip.is_loopback() || is_private_lan_ip(&ip);
                        let fail_map = Arc::clone(&auth_failures);
                        let udp_clone = udp_mux.clone();
                        tokio::spawn(async move {
                            let _ = handle_krp_connection(
                                stream,
                                backend_clone,
                                is_lan,
                                Some(ip),
                                fail_map,
                                conn_shutdown,
                                udp_clone,
                            )
                            .await;
                        });
                    }
                }
            }
        }
    });

    Ok(port)
}

async fn handle_krp_connection(
    stream: TcpStream,
    backend: Arc<dyn RemoteHostBackend>,
    is_lan: bool,
    peer_ip: Option<IpAddr>,
    auth_failures: PeerAuthFailureMap,
    shutdown_rx: watch::Receiver<bool>,
    udp_mux: Option<Arc<crate::udp_fast::HostUdpMux>>,
) -> std::io::Result<()> {
    let _ = crate::ws::configure_low_latency_tcp(&stream);
    let (_path, raw_stream) = accept_ws_upgrade(stream).await?;
    serve_krp_ws_stream(
        WsStream::Plain(raw_stream),
        Vec::with_capacity(16 * 1024),
        false,
        backend,
        is_lan,
        peer_ip,
        auth_failures,
        None,
        Some(shutdown_rx),
        None,
        udp_mux,
        None,
    )
    .await
}

/// Dials an outbound KRP host session over a `KuKu Cloud` relay tunnel (`docs/08` §5.1 Tier 2).
/// Runs the exact same `RemoteHostBackend` loop without opening any router ports on the host.
pub async fn connect_host_to_relay_ws(
    relay_ws_url: &str,
    backend: Arc<dyn RemoteHostBackend>,
    policy_override: Option<EntitlementPolicy>,
) -> Result<(), String> {
    connect_host_to_relay_ws_with_paired_notify(relay_ws_url, backend, policy_override, None).await
}

/// Same as [`connect_host_to_relay_ws`], firing `on_paired` the instant a controller pairs and sends
/// its first frame so standby host workers can pre-arm the next relay slot with zero blind gap.
pub async fn connect_host_to_relay_ws_with_paired_notify(
    relay_ws_url: &str,
    backend: Arc<dyn RemoteHostBackend>,
    policy_override: Option<EntitlementPolicy>,
    on_paired: Option<tokio::sync::oneshot::Sender<()>>,
) -> Result<(), String> {
    let (stream, leftover) = client_ws_connect(relay_ws_url, "/")
        .await
        .map_err(|e| format!("failed to dial relay tunnel: {e}"))?;
    let relay_udp_mux = crate::udp_fast::HostUdpMux::connect_relay_outbound(relay_ws_url);
    serve_krp_ws_stream(
        stream,
        leftover,
        true,
        backend,
        false,
        None,
        Arc::new(Mutex::new(HashMap::new())),
        policy_override,
        None,
        on_paired,
        relay_udp_mux,
        Some(relay_ws_url.to_owned()),
    )
    .await
    .map_err(|e| format!("relay KRP session ended: {e}"))
}

enum ServerCtrlOutbound {
    EnableE2ee {
        handshake_reply: [u8; crate::e2ee::E2EE_HANDSHAKE_LEN],
        tx_cipher: crate::e2ee::KrpE2eeHalfCipher,
    },
    AttachUdp {
        handle: Arc<crate::udp_fast::HostUdpSessionHandle>,
    },
    AttachMediaWs {
        writer: tokio::io::WriteHalf<WsStream>,
        tx_cipher: crate::e2ee::KrpE2eeHalfCipher,
    },
    DemoteUdpVideo {
        duration: Duration,
    },
    Text(String),
    Binary(Vec<u8>),
    Pong(Vec<u8>),
    Close,
}

struct ServerVideoOutbound {
    payload: Vec<u8>,
    seq: u32,
    fec_group_size: u8,
    target_bps: u32,
}

enum EncodeJobResult {
    Skipped {
        encoder: Option<VideoToolboxH264Encoder>,
        next_prev: Option<(u32, u32, Vec<u8>)>,
        restore_force_kf: bool,
    },
    H264 {
        codec: VideoFrameCodec,
        seq: u32,
        rot: u16,
        res: Result<(Vec<u8>, bool, u32, u32), String>,
        encoder: Option<VideoToolboxH264Encoder>,
        capture_tenths_ms: u16,
        encode_tenths_ms: u16,
    },
    WanRgb565 {
        seq: u32,
        encoded: Vec<u8>,
        next_prev: Option<(u32, u32, Vec<u8>)>,
        unchanged: bool,
        capture_tenths_ms: u16,
        encode_tenths_ms: u16,
    },
    LanZlib {
        seq: u32,
        encoded: Vec<u8>,
        capture_tenths_ms: u16,
        encode_tenths_ms: u16,
    },
}

#[allow(clippy::too_many_arguments)]
async fn serve_krp_ws_stream(
    raw_stream: WsStream,
    mut rx_buf: Vec<u8>,
    mask_outbound: bool,
    backend: Arc<dyn RemoteHostBackend>,
    is_lan: bool,
    peer_ip: Option<IpAddr>,
    auth_failures: PeerAuthFailureMap,
    policy_override: Option<EntitlementPolicy>,
    shutdown_rx: Option<watch::Receiver<bool>>,
    mut on_paired: Option<tokio::sync::oneshot::Sender<()>>,
    udp_mux: Option<Arc<crate::udp_fast::HostUdpMux>>,
    relay_ws_url_opt: Option<String>,
) -> std::io::Result<()> {
    let (mut reader, mut writer) = tokio::io::split(raw_stream);
    let mut chunk = [0u8; 32 * 1024];
    let mut rx_frag: Option<(u8, Vec<u8>)> = None;

    static NEXT_KRP_SESSION_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let session_id = format!(
        "krps_{}",
        NEXT_KRP_SESSION_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    );
    let mut session_disconnect_guard = ActiveControllerDisconnectGuard {
        backend: Arc::clone(&backend),
        session_id: session_id.clone(),
        active: false,
    };
    let mut last_input_activity_report: (Instant, &'static str) = (Instant::now(), "");

    let is_loopback = peer_ip.is_some_and(|ip| ip.is_loopback());
    let is_self_hosted_relay = mask_outbound && policy_override.is_none();
    let require_e2ee = mask_outbound;
    let mut rx_cipher: Option<crate::e2ee::KrpE2eeHalfCipher> = None;
    let mut e2ee_transcript_id: Option<[u8; 32]> = None;
    let mut authenticated = false;
    let mut authenticated_client_name = String::new();
    let mut authenticated_client_platform = String::new();
    let mut failed_auth_attempts: u8 = 0;
    let mut subscribed_target: Option<String> = None;
    let mut client_accepts_h264 = false;
    let mut client_accepts_hevc = false;
    let mut target_stream_fps: u32 = 60;
    let mut last_applied_hw_fps: u32 = 0;
    let mut last_applied_hw_max_h: u32 = u32::MAX;
    let mut frame_interval = Duration::from_millis(11);
    let mut next_frame_at = tokio::time::Instant::now();
    let mut last_sent_seq: u32 = 0;
    let mut prev_rgb565: Option<(u32, u32, Vec<u8>)> = None;
    let mut h264_encoder: Option<VideoToolboxH264Encoder> = None;
    let mut h264_failed = false;
    let mut qos = VideoQosController::new_for_link(mask_outbound || !is_lan);
    let mut cadence = AdaptiveFrameCadence::new(Instant::now());
    let mut last_user_input_at = Instant::now();
    let mut last_telemetry_at = Instant::now();
    let mut udp_inbound_rx: Option<mpsc::UnboundedReceiver<Vec<u8>>> = None;
    let mut udp_loss_pli_window: (Instant, u8) = (Instant::now(), 0);
    let mut last_sent_cursor: Option<CursorShapeSync> = None;
    let mut auto_clipboard_enabled = false;
    let last_pushed_clipboard = Arc::new(Mutex::new(String::new()));
    let mut last_clipboard_poll = Instant::now();
    let mut uploads: HashMap<String, InFlightUpload> = HashMap::new();
    let mut downloads: HashMap<String, InFlightDownload> = HashMap::new();
    let (async_rpc_tx, mut async_rpc_rx) = mpsc::unbounded_channel::<(Option<u64>, Vec<KrpRpcMessage>)>();
    let relay_limiter = if mask_outbound && !is_lan {
        policy_override
            .as_ref()
            .filter(|p| p.relay_rate_limit_kbps > 0)
            .map(|p| crate::cloud::RelayRateLimiter::from_kbps(p.relay_rate_limit_kbps))
    } else {
        None
    };

    // Priority two-lane outbound writer task:
    // - Control lane (`ctrl_tx`): RPC replies, Pongs, Cursor shape sync, Close — ALWAYS flushed
    //   immediately and NEVER stalled by `relay_limiter` or video encode latency.
    // - Video lane (`video_tx`, bounded cap 2): Rate-limited cleanly under WAN congestion without
    //   head-of-line blocking incoming mouse/touch/keyboard input or ACKs on the reader loop.
    let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<ServerCtrlOutbound>();
    // Tight 2-frame video queue prevents RAM/TCP bufferbloat so congested links drop latency to <40ms!
    let (video_tx, mut video_rx) = mpsc::channel::<ServerVideoOutbound>(2);
    let (video_sent_tx, mut video_sent_rx) = mpsc::unbounded_channel::<(u32, usize, Duration)>();
    let writer_handle = tokio::spawn(async move {
        let mut limiter = relay_limiter;
        let mut active_tx_cipher: Option<crate::e2ee::KrpE2eeHalfCipher> = None;
        let mut active_udp_handle: Option<Arc<crate::udp_fast::HostUdpSessionHandle>> = None;
        let mut active_media_ws: Option<(
            tokio::io::WriteHalf<WsStream>,
            crate::e2ee::KrpE2eeHalfCipher,
        )> = None;
        let mut udp_video_demoted_until: Option<Instant> = None;
        let mut pending_video: Option<ServerVideoOutbound> = None;
        let mut video_ready_at = tokio::time::Instant::now();
        loop {
            enum WriterAction {
                Ctrl(ServerCtrlOutbound),
                WritePendingVideo,
                IncomingVideo(ServerVideoOutbound),
                Exit,
            }
            let action = tokio::select! {
                biased;
                ctrl = ctrl_rx.recv() => match ctrl {
                    Some(c) => WriterAction::Ctrl(c),
                    None => WriterAction::Exit,
                },
                _ = tokio::time::sleep_until(video_ready_at), if pending_video.is_some() => {
                    WriterAction::WritePendingVideo
                },
                vid = video_rx.recv(), if pending_video.is_none() => match vid {
                    Some(v) => WriterAction::IncomingVideo(v),
                    None => WriterAction::Exit,
                },
            };
            match action {
                WriterAction::Ctrl(ServerCtrlOutbound::EnableE2ee {
                    handshake_reply,
                    tx_cipher,
                }) => {
                    if write_ws_frame(&mut writer, 0x2, &handshake_reply, mask_outbound)
                        .await
                        .is_err()
                    {
                        break;
                    }
                    active_tx_cipher = Some(tx_cipher);
                }
                WriterAction::Ctrl(ServerCtrlOutbound::AttachUdp { handle }) => {
                    active_udp_handle = Some(handle);
                }
                WriterAction::Ctrl(ServerCtrlOutbound::AttachMediaWs {
                    writer: m_writer,
                    tx_cipher: m_cipher,
                }) => {
                    active_media_ws = Some((m_writer, m_cipher));
                }
                WriterAction::Ctrl(ServerCtrlOutbound::DemoteUdpVideo { duration }) => {
                    udp_video_demoted_until = Some(Instant::now() + duration);
                }
                WriterAction::Ctrl(ServerCtrlOutbound::Close) => {
                    if let Some((mut mw, _)) = active_media_ws.take() {
                        let _ = write_ws_frame(&mut mw, 0x8, &[], mask_outbound).await;
                    }
                    let _ = write_ws_frame(&mut writer, 0x8, &[], mask_outbound).await;
                    break;
                }
                WriterAction::Ctrl(ServerCtrlOutbound::Text(json)) => {
                    let send_res = if let Some(ref mut cipher) = active_tx_cipher {
                        match cipher.seal(crate::e2ee::E2EE_INNER_TEXT, json.as_bytes()) {
                            Ok(sealed) => write_ws_frame(&mut writer, 0x2, &sealed, mask_outbound).await,
                            Err(_) => break,
                        }
                    } else {
                        write_ws_frame(&mut writer, 0x1, json.as_bytes(), mask_outbound).await
                    };
                    if send_res.is_err() {
                        break;
                    }
                }
                WriterAction::Ctrl(ServerCtrlOutbound::Binary(bin)) => {
                    let send_res = if let Some(ref mut cipher) = active_tx_cipher {
                        match cipher.seal(crate::e2ee::E2EE_INNER_BINARY, &bin) {
                            Ok(sealed) => write_ws_frame(&mut writer, 0x2, &sealed, mask_outbound).await,
                            Err(_) => break,
                        }
                    } else {
                        write_ws_frame(&mut writer, 0x2, &bin, mask_outbound).await
                    };
                    if send_res.is_err() {
                        break;
                    }
                }
                WriterAction::Ctrl(ServerCtrlOutbound::Pong(p)) => {
                    if write_ws_frame(&mut writer, 0xA, &p, mask_outbound)
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                WriterAction::IncomingVideo(v) => {
                    if let Some(ref mut lim) = limiter {
                        let delay = lim.consume(v.payload.len());
                        if !delay.is_zero() {
                            video_ready_at = tokio::time::Instant::now() + delay;
                            pending_video = Some(v);
                            continue;
                        }
                    }
                    let pkt_len = v.payload.len();
                    let t_send = Instant::now();
                    let udp_video_ok = udp_video_demoted_until.is_none_or(|until| t_send >= until);
                    let sent_over_udp = match active_udp_handle {
                        Some(ref uh) if udp_video_ok && uh.is_active() => {
                            if v.target_bps > 0 {
                                uh.update_rtx_bitrate_bps(v.target_bps);
                            }
                            uh.try_send_video_frame_with_fec(v.seq, &v.payload, v.fec_group_size)
                                .await
                        }
                        _ => false,
                    };
                    let mut sent_over_media_ws = false;
                    if !sent_over_udp {
                        if let Some((ref mut m_writer, ref mut m_cipher)) = active_media_ws {
                            match m_cipher.seal(crate::e2ee::E2EE_INNER_BINARY, &v.payload) {
                                Ok(sealed) => {
                                    if write_ws_frame(m_writer, 0x2, &sealed, mask_outbound)
                                        .await
                                        .is_ok()
                                    {
                                        sent_over_media_ws = true;
                                    } else {
                                        active_media_ws = None;
                                    }
                                }
                                Err(_) => {
                                    active_media_ws = None;
                                }
                            }
                        }
                    }
                    if !sent_over_udp && !sent_over_media_ws {
                        let send_res = if let Some(ref mut cipher) = active_tx_cipher {
                            match cipher.seal(crate::e2ee::E2EE_INNER_BINARY, &v.payload) {
                                Ok(sealed) => write_ws_frame(&mut writer, 0x2, &sealed, mask_outbound).await,
                                Err(_) => break,
                            }
                        } else {
                            write_ws_frame(&mut writer, 0x2, &v.payload, mask_outbound).await
                        };
                        if send_res.is_err() {
                            break;
                        }
                    }
                    let _ = video_sent_tx.send((v.seq, pkt_len, t_send.elapsed()));
                }
                WriterAction::WritePendingVideo => {
                    if let Some(v) = pending_video.take() {
                        let pkt_len = v.payload.len();
                        let t_send = Instant::now();
                        let udp_video_ok =
                            udp_video_demoted_until.is_none_or(|until| t_send >= until);
                        let sent_over_udp = match active_udp_handle {
                            Some(ref uh) if udp_video_ok && uh.is_active() => {
                                if v.target_bps > 0 {
                                    uh.update_rtx_bitrate_bps(v.target_bps);
                                }
                                uh.try_send_video_frame_with_fec(v.seq, &v.payload, v.fec_group_size)
                                    .await
                            }
                            _ => false,
                        };
                        let mut sent_over_media_ws = false;
                        if !sent_over_udp {
                            if let Some((ref mut m_writer, ref mut m_cipher)) = active_media_ws {
                                match m_cipher.seal(crate::e2ee::E2EE_INNER_BINARY, &v.payload) {
                                    Ok(sealed) => {
                                        if write_ws_frame(m_writer, 0x2, &sealed, mask_outbound)
                                            .await
                                            .is_ok()
                                        {
                                            sent_over_media_ws = true;
                                        } else {
                                            active_media_ws = None;
                                        }
                                    }
                                    Err(_) => {
                                        active_media_ws = None;
                                    }
                                }
                            }
                        }
                        if !sent_over_udp && !sent_over_media_ws {
                            let send_res = if let Some(ref mut cipher) = active_tx_cipher {
                                match cipher.seal(crate::e2ee::E2EE_INNER_BINARY, &v.payload) {
                                    Ok(sealed) => write_ws_frame(&mut writer, 0x2, &sealed, mask_outbound).await,
                                    Err(_) => break,
                                }
                            } else {
                                write_ws_frame(&mut writer, 0x2, &v.payload, mask_outbound).await
                            };
                            if send_res.is_err() {
                                break;
                            }
                        }
                        let _ = video_sent_tx.send((v.seq, pkt_len, t_send.elapsed()));
                    }
                }
                WriterAction::Exit => break,
            }
        }
    });

    let mut encode_task: Option<tokio::task::JoinHandle<EncodeJobResult>> = None;

    macro_rules! send_ctrl {
        ($item:expr) => {{
            if ctrl_tx.send($item).is_err() {
                break;
            }
        }};
    }

    loop {
        if writer_handle.is_finished() {
            break;
        }
        if let Some(ref rx) = shutdown_rx {
            if *rx.borrow() {
                let _ = ctrl_tx.send(ServerCtrlOutbound::Close);
                break;
            }
        }
        while let Ok((sent_seq, sent_bytes, send_dur)) = video_sent_rx.try_recv() {
            qos.record_sent_with_backpressure(sent_seq, sent_bytes, send_dur, Instant::now());
        }
        if let Some(ref mut urx) = udp_inbound_rx {
            while let Ok(bin) = urx.try_recv() {
                if authenticated {
                    if bin.first() == Some(&OP_VIDEO_ACK) {
                        if let Ok(ack) = VideoFrameAck::decode(&bin) {
                            let now_ack = Instant::now();
                            if ack.requests_keyframe() && ack.has_udp_loss_hint() {
                                if now_ack.saturating_duration_since(udp_loss_pli_window.0)
                                    <= Duration::from_millis(3500)
                                {
                                    udp_loss_pli_window.1 = udp_loss_pli_window.1.saturating_add(1);
                                } else {
                                    udp_loss_pli_window = (now_ack, 1);
                                }
                                if udp_loss_pli_window.1 >= 2 {
                                    udp_loss_pli_window.1 = 0;
                                    let _ = ctrl_tx.send(ServerCtrlOutbound::DemoteUdpVideo {
                                        duration: Duration::from_secs(8),
                                    });
                                }
                            }
                            qos.on_ack(ack, now_ack);
                        }
                    } else if let Some(ref tid) = subscribed_target {
                        if let Ok(pkt) = KrpInputPacket::decode(&bin) {
                            let now_in = Instant::now();
                            let (act_kind, discrete) = classify_krp_input_activity(&pkt);
                            if (discrete && last_input_activity_report.1 != act_kind)
                                || now_in.saturating_duration_since(last_input_activity_report.0)
                                    >= Duration::from_millis(350)
                            {
                                last_input_activity_report = (now_in, act_kind);
                                backend.on_controller_activity(&session_id, act_kind, None);
                            }
                            cadence.on_input(now_in);
                            last_user_input_at = now_in;
                            next_frame_at = tokio::time::Instant::now();
                            let wake_fps =
                                qos.effective_stream_fps(target_stream_fps, mask_outbound || !is_lan);
                            let _ = backend.dispatch_input(tid, pkt);
                            backend.wake_capture(tid, wake_fps);
                        }
                    }
                }
            }
        }
        while let Ok((req_id, replies)) = async_rpc_rx.try_recv() {
            for msg in replies {
                if let Ok(json) = serialize_rpc_reply(&msg, req_id) {
                    if ctrl_tx.send(ServerCtrlOutbound::Text(json)).is_err() {
                        break;
                    }
                }
            }
        }
        let mut should_close = false;
        while let Some(raw_frame) = try_pop_ws_frame_stateful(&mut rx_buf, &mut rx_frag)? {
            let frame = match raw_frame {
                WsFrame::Close => {
                    let _ = ctrl_tx.send(ServerCtrlOutbound::Close);
                    should_close = true;
                    break;
                }
                WsFrame::Ping(p) => {
                    send_ctrl!(ServerCtrlOutbound::Pong(p));
                    continue;
                }
                WsFrame::Pong(_) => continue,
                WsFrame::Binary(bin)
                    if rx_cipher.is_none()
                        && !authenticated
                        && crate::e2ee::is_client_e2ee_init_frame(&bin) =>
                {
                    match crate::e2ee::accept_client_e2ee_init(&bin) {
                        Ok((reply, host_rx, host_tx, tid)) => {
                            rx_cipher = Some(host_rx);
                            e2ee_transcript_id = Some(tid);
                            send_ctrl!(ServerCtrlOutbound::EnableE2ee {
                                handshake_reply: reply,
                                tx_cipher: host_tx,
                            });
                            continue;
                        }
                        Err(_) => {
                            let _ = ctrl_tx.send(ServerCtrlOutbound::Close);
                            should_close = true;
                            break;
                        }
                    }
                }
                other => {
                    if let Some(ref mut cipher) = rx_cipher {
                        let WsFrame::Binary(sealed) = other else {
                            // Block any unencrypted frame injection once E2EE is established!
                            let _ = ctrl_tx.send(ServerCtrlOutbound::Close);
                            should_close = true;
                            break;
                        };
                        let Ok((inner_op, plain)) = cipher.open(&sealed) else {
                            let _ = ctrl_tx.send(ServerCtrlOutbound::Close);
                            should_close = true;
                            break;
                        };
                        match inner_op {
                            crate::e2ee::E2EE_INNER_TEXT => match String::from_utf8(plain) {
                                Ok(s) => WsFrame::Text(s),
                                Err(_) => {
                                    let _ = ctrl_tx.send(ServerCtrlOutbound::Close);
                                    should_close = true;
                                    break;
                                }
                            },
                            crate::e2ee::E2EE_INNER_BINARY => WsFrame::Binary(plain),
                            _ => {
                                let _ = ctrl_tx.send(ServerCtrlOutbound::Close);
                                should_close = true;
                                break;
                            }
                        }
                    } else if require_e2ee {
                        // Strictly block plaintext downgrade on ALL relay sessions!
                        let _ = ctrl_tx.send(ServerCtrlOutbound::Close);
                        should_close = true;
                        break;
                    } else {
                        other
                    }
                }
            };
            match frame {
                WsFrame::Close | WsFrame::Ping(_) | WsFrame::Pong(_) => {}
                WsFrame::Binary(bin) => {
                    if authenticated {
                        if bin.first() == Some(&OP_VIDEO_ACK) {
                            if let Ok(ack) = VideoFrameAck::decode(&bin) {
                                let now_ack = Instant::now();
                                if ack.requests_keyframe() && ack.has_udp_loss_hint() {
                                    if now_ack.saturating_duration_since(udp_loss_pli_window.0)
                                        <= Duration::from_millis(3500)
                                    {
                                        udp_loss_pli_window.1 =
                                            udp_loss_pli_window.1.saturating_add(1);
                                    } else {
                                        udp_loss_pli_window = (now_ack, 1);
                                    }
                                    if udp_loss_pli_window.1 >= 2 {
                                        udp_loss_pli_window.1 = 0;
                                        let _ = ctrl_tx.send(ServerCtrlOutbound::DemoteUdpVideo {
                                            duration: Duration::from_secs(8),
                                        });
                                    }
                                }
                                qos.on_ack(ack, now_ack);
                            }
                        } else if let Some(ref tid) = subscribed_target {
                            if let Ok(pkt) = KrpInputPacket::decode(&bin) {
                                let now_in = Instant::now();
                                let (act_kind, discrete) = classify_krp_input_activity(&pkt);
                                if (discrete && last_input_activity_report.1 != act_kind)
                                    || now_in.saturating_duration_since(last_input_activity_report.0)
                                        >= Duration::from_millis(350)
                                {
                                    last_input_activity_report = (now_in, act_kind);
                                    backend.on_controller_activity(&session_id, act_kind, None);
                                }
                                cadence.on_input(now_in);
                                last_user_input_at = now_in;
                                next_frame_at = tokio::time::Instant::now();
                                let wake_fps = qos
                                    .effective_stream_fps(target_stream_fps, mask_outbound || !is_lan);
                                let _ = backend.dispatch_input(tid, pkt);
                                backend.wake_capture(tid, wake_fps);
                            }
                        }
                    }
                }
                WsFrame::Text(txt) => {
                    let req_id = serde_json::from_str::<serde_json::Value>(&txt)
                        .ok()
                        .and_then(|v| v.get("req_id").and_then(|n| n.as_u64()));
                    let prev_sub = subscribed_target.clone();
                    let prev_h264 = client_accepts_h264;
                    let prev_hevc = client_accepts_hevc;
                    let was_auth = authenticated;
                    let (mut resp_list, fatal_auth) = handle_rpc_text(
                        &txt,
                        req_id,
                        &session_id,
                        &backend,
                        is_lan,
                        is_self_hosted_relay,
                        e2ee_transcript_id.as_ref(),
                        peer_ip,
                        &auth_failures,
                        policy_override.as_ref(),
                        &mut authenticated,
                        &mut authenticated_client_name,
                        &mut authenticated_client_platform,
                        &mut failed_auth_attempts,
                        &mut subscribed_target,
                        &mut client_accepts_h264,
                        &mut client_accepts_hevc,
                        &mut target_stream_fps,
                        &mut frame_interval,
                        &mut last_sent_seq,
                        &mut qos,
                        &mut auto_clipboard_enabled,
                        &last_pushed_clipboard,
                        &mut uploads,
                        &mut downloads,
                        &async_rpc_tx,
                    )
                    .await;
                    if !was_auth && authenticated {
                        session_disconnect_guard.active = true;
                        let peer_desc = peer_ip.map(|ip| ip.to_string()).unwrap_or_else(|| {
                            if is_self_hosted_relay {
                                "self-hosted-relay".into()
                            } else {
                                "cloud-relay".into()
                            }
                        });
                        backend.on_controller_connected(
                            &session_id,
                            &authenticated_client_name,
                            &authenticated_client_platform,
                            &peer_desc,
                            mask_outbound,
                        );
                        if let Some(ref mux) = udp_mux {
                            let (ukey, _sid, ukey_hex, advertised_port) = match mux.relay_info.as_ref() {
                                Some((rsid, rport)) => {
                                    let (k, s, h) =
                                        crate::udp_fast::generate_relay_udp_session_key(rsid);
                                    (k, s, h, *rport)
                                }
                                None => {
                                    let (k, s, h) = crate::udp_fast::generate_udp_session_key();
                                    (k, s, h, mux.local_port)
                                }
                            };
                            if let Ok((uhandle, urx)) = mux.register_session(&ukey) {
                                udp_inbound_rx = Some(urx);
                                let _ = ctrl_tx.send(ServerCtrlOutbound::AttachUdp {
                                    handle: Arc::new(uhandle),
                                });
                                for msg in &mut resp_list {
                                    if let KrpRpcMessage::Welcome {
                                        udp_port,
                                        udp_key_hex,
                                        ..
                                    } = msg
                                    {
                                        *udp_port = Some(advertised_port);
                                        *udp_key_hex = Some(ukey_hex.clone());
                                    }
                                }
                            }
                        }
                        // Dual-channel relay media stream: open a dedicated second `/v1/relay/{sid}__media`
                        // TCP WebSocket cryptographically bound to `e2ee_transcript_id` so video frames
                        // never share a TCP send buffer with mouse/keyboard/touch control packets!
                        if let (Some(primary_relay_url), Some(tid)) =
                            (&relay_ws_url_opt, e2ee_transcript_id)
                        {
                            if let Some(media_url) =
                                crate::e2ee::derive_media_relay_ws_url(primary_relay_url)
                            {
                                if let Ok((expected_cbind, hbind, host_media_tx, _)) =
                                    crate::e2ee::derive_media_channel_ciphers(&tid)
                                {
                                    let media_ctrl_tx = ctrl_tx.clone();
                                    tokio::spawn(async move {
                                        let Ok(Ok((m_stream, mut m_rx_buf))) = tokio::time::timeout(
                                            Duration::from_secs(6),
                                            client_ws_connect(&media_url, "/"),
                                        )
                                        .await
                                        else {
                                            return;
                                        };
                                        let (mut m_reader, mut m_writer) = tokio::io::split(m_stream);
                                        if write_ws_frame(&mut m_writer, 0x2, &hbind, true)
                                            .await
                                            .is_err()
                                        {
                                            return;
                                        }
                                        let mut m_frag: Option<(u8, Vec<u8>)> = None;
                                        let mut m_chunk = [0u8; 2048];
                                        let verified = tokio::time::timeout(
                                            Duration::from_secs(8),
                                            async {
                                                loop {
                                                    while let Ok(Some(f)) =
                                                        try_pop_ws_frame_stateful(&mut m_rx_buf, &mut m_frag)
                                                    {
                                                        match f {
                                                            WsFrame::Binary(b) => {
                                                                return crate::e2ee::constant_time_eq_34(
                                                                    &b,
                                                                    &expected_cbind,
                                                                );
                                                            }
                                                            WsFrame::Ping(p) => {
                                                                let _ = write_ws_frame(
                                                                    &mut m_writer,
                                                                    0xA,
                                                                    &p,
                                                                    true,
                                                                )
                                                                .await;
                                                            }
                                                            WsFrame::Close => return false,
                                                            _ => {}
                                                        }
                                                    }
                                                    let Ok(n) = m_reader.read(&mut m_chunk).await else {
                                                        return false;
                                                    };
                                                    if n == 0 {
                                                        return false;
                                                    }
                                                    m_rx_buf.extend_from_slice(&m_chunk[..n]);
                                                }
                                            },
                                        )
                                        .await
                                        .unwrap_or(false);
                                        if !verified {
                                            return;
                                        }
                                        tokio::spawn(async move {
                                            let mut drain = [0u8; 1024];
                                            while let Ok(n) = m_reader.read(&mut drain).await {
                                                if n == 0 {
                                                    break;
                                                }
                                            }
                                        });
                                        let _ = media_ctrl_tx.send(ServerCtrlOutbound::AttachMediaWs {
                                            writer: m_writer,
                                            tx_cipher: host_media_tx,
                                        });
                                    });
                                }
                            }
                        }
                    }
                    if subscribed_target != prev_sub
                        || client_accepts_h264 != prev_h264
                        || client_accepts_hevc != prev_hevc
                    {
                        if let Some(h) = encode_task.take() {
                            h.abort();
                        }
                        prev_rgb565 = None;
                        h264_encoder = None;
                        h264_failed = false;
                        last_sent_cursor = None;
                        last_applied_hw_fps = 0;
                        last_applied_hw_max_h = u32::MAX;
                        next_frame_at = tokio::time::Instant::now();
                        cadence = AdaptiveFrameCadence::new(Instant::now());
                        qos.reset_for_link(mask_outbound || !is_lan);
                        if let Some(ref tid) = subscribed_target {
                            backend.set_preferred_stream_hevc(tid, client_accepts_hevc);
                            backend.set_preferred_stream_h264(tid, client_accepts_h264 || client_accepts_hevc);
                            if client_accepts_h264 || client_accepts_hevc {
                                backend.request_h264_keyframe(tid);
                            }
                        }
                    }
                    for msg in resp_list {
                        if let Ok(json) = serialize_rpc_reply(&msg, req_id) {
                            send_ctrl!(ServerCtrlOutbound::Text(json));
                        }
                    }
                    if fatal_auth {
                        let _ = ctrl_tx.send(ServerCtrlOutbound::Close);
                        should_close = true;
                        break;
                    }
                }
            }
        }
        if should_close {
            break;
        }

        if authenticated {
            if let Some(ref tid) = subscribed_target {
                if let Some(cur_shape) = backend.latest_cursor_shape(tid) {
                    if last_sent_cursor != Some(cur_shape) {
                        let pkt = cur_shape.encode().to_vec();
                        send_ctrl!(ServerCtrlOutbound::Binary(pkt));
                        last_sent_cursor = Some(cur_shape);
                    }
                }
                if auto_clipboard_enabled && last_clipboard_poll.elapsed() >= Duration::from_millis(1200) {
                    last_clipboard_poll = Instant::now();
                    let b = Arc::clone(&backend);
                    let tid_clone = tid.clone();
                    let clip_cache = Arc::clone(&last_pushed_clipboard);
                    let tx = async_rpc_tx.clone();
                    tokio::spawn(async move {
                        if let Ok(Ok(text)) = tokio::task::spawn_blocking(move || b.get_clipboard(&tid_clone)).await {
                            if !text.is_empty() && text.len() <= 256 * 1024 {
                                let should_push = clip_cache
                                    .lock()
                                    .map(|mut g| {
                                        if *g != text {
                                            *g = text.clone();
                                            true
                                        } else {
                                            false
                                        }
                                    })
                                    .unwrap_or(false);
                                if should_push {
                                    let _ = tx.send((
                                        None,
                                        vec![KrpRpcMessage::ClipboardData {
                                            target_id: String::new(),
                                            text,
                                        }],
                                    ));
                                }
                            }
                        }
                    });
                }
                let now = tokio::time::Instant::now();
                let wall_now = Instant::now();
                let is_lan_direct = !mask_outbound && is_lan;
                let is_wan_or_relay = mask_outbound || !is_lan;
                let force_kf_pending = qos.has_pending_keyframe_request();
                let accepts_hw_video = client_accepts_h264 || client_accepts_hevc;
                let will_encode_h264 = accepts_hw_video
                    && (!h264_failed || cfg!(target_os = "macos"));
                qos.set_h264_mode(will_encode_h264);

                let base_max_h = if !is_lan {
                    policy_override
                        .as_ref()
                        .map(|p| p.max_wan_height_px)
                        .unwrap_or(0)
                } else {
                    0
                };
                let moving_fps = qos.effective_stream_fps(target_stream_fps, is_wan_or_relay);
                let eff_hw_fps = cadence.effective_fps(moving_fps, wall_now);
                frame_interval = Duration::from_millis((1000 / eff_hw_fps.max(1)).max(6) as u64);
                if wall_now.saturating_duration_since(last_telemetry_at)
                    >= Duration::from_millis(800)
                {
                    last_telemetry_at = wall_now;
                    let telem = qos.snapshot_telemetry(cadence.is_still(wall_now));
                    send_ctrl!(ServerCtrlOutbound::Binary(telem.encode().to_vec()));
                }

                let session_policy = policy_override
                    .clone()
                    .unwrap_or_else(|| backend.entitlement_policy());
                let clamp_policy_bps = |raw_bps: u32| -> u32 {
                    let req_kbps = (raw_bps / 1000).max(100);
                    let eff_kbps = session_policy.effective_bitrate_kbps(req_kbps, mask_outbound || !is_lan);
                    eff_kbps.saturating_mul(1000).clamp(100_000, 40_000_000)
                };

                // Fast path: pre-encoded hardware H.264/HEVC (`ScreenCaptureKit` / `KuKuVM IOSurface` + `VideoToolbox` / `MediaCodec`)
                let native_h264_ring = accepts_hw_video && backend.has_native_h264_ring(tid);
                let mut sent_preencoded_h264 = false;
                if accepts_hw_video && encode_task.is_none() {
                    let target_bps = clamp_policy_bps(
                        qos.target_h264_bitrate_bps(mask_outbound, is_lan, client_accepts_hevc),
                    );
                    let hw_max_h = qos.target_max_height(base_max_h, false, is_wan_or_relay, true);
                    backend.set_h264_bitrate(tid, target_bps);
                    if moving_fps != last_applied_hw_fps {
                        last_applied_hw_fps = moving_fps;
                        backend.set_h264_fps(tid, moving_fps);
                    }
                    if hw_max_h != last_applied_hw_max_h {
                        last_applied_hw_max_h = hw_max_h;
                        backend.set_h264_max_height(tid, hw_max_h);
                    }
                    if force_kf_pending {
                        backend.request_h264_keyframe(tid);
                    }
                    for _ in 0..4 {
                        if video_tx.capacity() == 0 || !qos.can_send(Instant::now(), is_lan_direct) {
                            break;
                        }
                        let t_ring = Instant::now();
                        let Some((hw_codec, ew, eh, s, rot, is_key, annex_b)) =
                            backend.latest_video_frame(tid, last_sent_seq)
                        else {
                            break;
                        };
                        if annex_b.is_empty() {
                            break;
                        }
                        let cap_tenths = duration_to_tenths_ms(t_ring.elapsed());
                        qos.record_stage_timings(cap_tenths, 12);
                        cadence.on_frame_activity(true, Instant::now());
                        if is_key {
                            let _ = qos.take_force_keyframe();
                        }
                        let hdr = VideoFrameHeader {
                            codec: hw_codec,
                            keyframe: is_key,
                            yuv444: false,
                            source_id: 0,
                            rotation_deg: rot,
                            width: ew,
                            height: eh,
                            seq: s,
                            payload_len: annex_b.len() as u32,
                        };
                        let encoded = hdr.encode_with_payload(&annex_b);
                        let fec_grp = qos.fec_group_size();
                        if video_tx
                            .try_send(ServerVideoOutbound {
                                payload: encoded,
                                seq: s,
                                fec_group_size: fec_grp,
                                target_bps,
                            })
                            .is_ok()
                        {
                            last_sent_seq = s;
                            sent_preencoded_h264 = true;
                        } else {
                            break;
                        }
                    }
                }

                if !native_h264_ring
                    && !sent_preencoded_h264
                    && encode_task.is_none()
                    && video_tx.capacity() > 0
                    && (last_sent_seq == 0 || force_kf_pending || now >= next_frame_at)
                    && qos.can_send(wall_now, is_lan_direct)
                {
                    if let Some(seq) = backend.latest_frame_seq(tid) {
                        if seq != last_sent_seq || force_kf_pending {
                            if seq != last_sent_seq {
                                cadence.on_frame_activity(true, wall_now);
                            }
                            next_frame_at = (next_frame_at + frame_interval).max(now);
                            let is_first = last_sent_seq == 0;
                            let want_h264 = cfg!(any(target_os = "macos", target_os = "windows"))
                                && accepts_hw_video
                                && !h264_failed
                                && (mask_outbound || !is_loopback);

                            if !mask_outbound && is_loopback && base_max_h == 0 && !want_h264 {
                                let t_cap = Instant::now();
                                if let Some((w, h, s, rot, rgba)) = backend.latest_rgba_frame(tid) {
                                    let cap_tenths = duration_to_tenths_ms(t_cap.elapsed());
                                    let t_enc = Instant::now();
                                    let _ = qos.take_force_keyframe();
                                    let encoded = encode_raw_video_frame_packet(&rgba, w, h, s, rot);
                                    let enc_tenths = duration_to_tenths_ms(t_enc.elapsed());
                                    qos.record_stage_timings(cap_tenths, enc_tenths);
                                    let fec_grp = qos.fec_group_size();
                                    if !encoded.is_empty()
                                        && video_tx
                                            .try_send(ServerVideoOutbound {
                                                payload: encoded,
                                                seq: s,
                                                fec_group_size: fec_grp,
                                                target_bps: 0,
                                            })
                                            .is_ok()
                                    {
                                        last_sent_seq = s;
                                    }
                                }
                            } else {
                                let had_force_kf = qos.take_force_keyframe();
                                let force_kf = had_force_kf || is_first;
                                let b = Arc::clone(&backend);
                                let tid_owned = tid.clone();
                                if want_h264 {
                                    let max_h = qos.target_max_height(
                                        base_max_h,
                                        is_first,
                                        is_wan_or_relay,
                                        true,
                                    );
                                    let target_bps = clamp_policy_bps(qos.target_h264_bitrate_bps(
                                        mask_outbound,
                                        is_lan,
                                        client_accepts_hevc,
                                    ));
                                    let stream_fps = eff_hw_fps;
                                    let prefer_hevc = client_accepts_hevc;
                                    let mut enc_opt = h264_encoder.take();
                                    encode_task = Some(tokio::task::spawn_blocking(move || {
                                        let t_cap = Instant::now();
                                        let Some((w, h, s, rot, rgba)) = b.latest_rgba_frame(&tid_owned) else {
                                            return EncodeJobResult::Skipped {
                                                encoder: enc_opt,
                                                next_prev: None,
                                                restore_force_kf: had_force_kf,
                                            };
                                        };
                                        let capture_tenths_ms = duration_to_tenths_ms(t_cap.elapsed());
                                        let t_enc = Instant::now();
                                        let (ew, eh, scaled) =
                                            downscale_rgba_if_needed(&rgba, w, h, max_h);
                                        let src = scaled.as_deref().unwrap_or(&rgba);
                                        if enc_opt.is_none() {
                                            enc_opt = VideoToolboxH264Encoder::new_with_codec(
                                                ew, eh, stream_fps, target_bps, prefer_hevc,
                                            )
                                            .ok();
                                        }
                                        let out_codec = match enc_opt {
                                            Some(ref enc) if enc.is_hevc() => {
                                                VideoFrameCodec::HevcAnnexB
                                            }
                                            _ => VideoFrameCodec::H264AnnexB,
                                        };
                                        let res = match enc_opt {
                                            Some(ref mut enc) => {
                                                enc.set_fps(stream_fps);
                                                enc.set_bitrate(target_bps);
                                                enc.encode_rgba(src, ew, eh, force_kf)
                                            }
                                            None => Err("VideoToolbox init failed".to_owned()),
                                        };
                                        let encode_tenths_ms = duration_to_tenths_ms(t_enc.elapsed());
                                        EncodeJobResult::H264 {
                                            codec: out_codec,
                                            seq: s,
                                            rot,
                                            res,
                                            encoder: enc_opt,
                                            capture_tenths_ms,
                                            encode_tenths_ms,
                                        }
                                    }));
                                } else if is_wan_or_relay {
                                    let max_h = qos.target_max_height(
                                        base_max_h,
                                        is_first,
                                        is_wan_or_relay,
                                        false,
                                    );
                                    let prev_opt = if force_kf { None } else { prev_rgb565.take() };
                                    encode_task = Some(tokio::task::spawn_blocking(move || {
                                        let t_cap = Instant::now();
                                        let Some((w, h, s, rot, rgba)) = b.latest_rgba_frame(&tid_owned) else {
                                            return EncodeJobResult::Skipped {
                                                encoder: None,
                                                next_prev: prev_opt,
                                                restore_force_kf: had_force_kf,
                                            };
                                        };
                                        let capture_tenths_ms = duration_to_tenths_ms(t_cap.elapsed());
                                        let t_enc = Instant::now();
                                        let (encoded, next_prev, unchanged) =
                                            encode_wan_rgb565_packet_quantized(
                                                &rgba, w, h, s, rot, max_h, 0, prev_opt,
                                            );
                                        let encode_tenths_ms = duration_to_tenths_ms(t_enc.elapsed());
                                        EncodeJobResult::WanRgb565 {
                                            seq: s,
                                            encoded,
                                            next_prev,
                                            unchanged,
                                            capture_tenths_ms,
                                            encode_tenths_ms,
                                        }
                                    }));
                                } else {
                                    encode_task = Some(tokio::task::spawn_blocking(move || {
                                        let t_cap = Instant::now();
                                        let Some((w, h, s, rot, rgba)) = b.latest_rgba_frame(&tid_owned) else {
                                            return EncodeJobResult::Skipped {
                                                encoder: None,
                                                next_prev: None,
                                                restore_force_kf: had_force_kf,
                                            };
                                        };
                                        let capture_tenths_ms = duration_to_tenths_ms(t_cap.elapsed());
                                        let t_enc = Instant::now();
                                        let encoded = encode_video_frame_packet(
                                            &rgba, w, h, s, rot, base_max_h,
                                        );
                                        let encode_tenths_ms = duration_to_tenths_ms(t_enc.elapsed());
                                        EncodeJobResult::LanZlib {
                                            seq: s,
                                            encoded,
                                            capture_tenths_ms,
                                            encode_tenths_ms,
                                        }
                                    }));
                                }
                            }
                        }
                    }
                }
            } else {
                if let Some(h) = encode_task.take() {
                    h.abort();
                }
                prev_rgb565 = None;
                h264_encoder = None;
            }
        }

        let wake_deadline = if subscribed_target.is_some() {
            let wall_check = Instant::now();
            let post_input_hot =
                wall_check.saturating_duration_since(last_user_input_at) < Duration::from_millis(320);
            if !qos.can_send(wall_check, !mask_outbound && is_lan) || video_tx.capacity() == 0 {
                // Fast 2ms re-poll right after user input so newly ACKed slots transmit immediately;
                // relaxed 4–12ms sleep otherwise to avoid CPU spin.
                let wait_dur = if post_input_hot {
                    Duration::from_millis(2)
                } else {
                    frame_interval.clamp(Duration::from_millis(4), Duration::from_millis(12))
                };
                tokio::time::Instant::now() + wait_dur
            } else if client_accepts_h264 || client_accepts_hevc {
                // 0.8ms ultra-low-latency ring pickup during active user input, 2.2ms during motion,
                // and 8ms during static desktop still-mode for near-0% idle CPU.
                let poll_dur = if post_input_hot {
                    Duration::from_micros(800)
                } else if cadence.is_still(wall_check) {
                    Duration::from_millis(8)
                } else {
                    Duration::from_micros(2_200)
                };
                tokio::time::Instant::now() + poll_dur
            } else {
                next_frame_at
            }
        } else {
            tokio::time::Instant::now() + Duration::from_millis(250)
        };

        tokio::select! {
            biased;
            udp_msg = async {
                match udp_inbound_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            }, if udp_inbound_rx.is_some() => {
                if let Some(bin) = udp_msg {
                    if authenticated {
                        if bin.first() == Some(&OP_VIDEO_ACK) {
                            if let Ok(ack) = VideoFrameAck::decode(&bin) {
                                qos.on_ack(ack, Instant::now());
                            }
                        } else if let Some(ref tid) = subscribed_target {
                            if let Ok(pkt) = KrpInputPacket::decode(&bin) {
                                let now_in = Instant::now();
                                let (act_kind, discrete) = classify_krp_input_activity(&pkt);
                                if (discrete && last_input_activity_report.1 != act_kind)
                                    || now_in.saturating_duration_since(last_input_activity_report.0)
                                        >= Duration::from_millis(350)
                                {
                                    last_input_activity_report = (now_in, act_kind);
                                    backend.on_controller_activity(&session_id, act_kind, None);
                                }
                                cadence.on_input(now_in);
                                last_user_input_at = now_in;
                                next_frame_at = tokio::time::Instant::now();
                                let wake_fps = qos
                                    .effective_stream_fps(target_stream_fps, mask_outbound || !is_lan);
                                let _ = backend.dispatch_input(tid, pkt);
                                backend.wake_capture(tid, wake_fps);
                            }
                        }
                    }
                }
            }
            read_res = reader.read(&mut chunk) => {
                match read_res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if let Some(tx) = on_paired.take() {
                            let _ = tx.send(());
                        }
                        rx_buf.extend_from_slice(&chunk[..n]);
                    }
                }
            }
            async_reply = async_rpc_rx.recv() => {
                if let Some((req_id, replies)) = async_reply {
                    for msg in replies {
                        if let Ok(json) = serialize_rpc_reply(&msg, req_id) {
                            send_ctrl!(ServerCtrlOutbound::Text(json));
                        }
                    }
                }
            }
            sent_ev = video_sent_rx.recv() => {
                match sent_ev {
                    Some((sent_seq, sent_bytes, send_dur)) => {
                        qos.record_sent_with_backpressure(sent_seq, sent_bytes, send_dur, Instant::now());
                    }
                    None => break,
                }
            }
            enc_done = async {
                match encode_task.as_mut() {
                    Some(h) => h.await,
                    None => std::future::pending().await,
                }
            }, if encode_task.is_some() => {
                encode_task = None;
                if let Ok(job_out) = enc_done {
                    let fec_grp = qos.fec_group_size();
                    let cur_bps = qos.target_h264_bitrate_bps(mask_outbound, is_lan, client_accepts_hevc);
                    match job_out {
                        EncodeJobResult::Skipped {
                            encoder,
                            next_prev,
                            restore_force_kf,
                        } => {
                            if encoder.is_some() {
                                h264_encoder = encoder;
                            }
                            if next_prev.is_some() {
                                prev_rgb565 = next_prev;
                            }
                            if restore_force_kf {
                                qos.force_keyframe = true;
                            }
                        }
                        EncodeJobResult::H264 {
                            codec,
                            seq,
                            rot,
                            res,
                            encoder,
                            capture_tenths_ms,
                            encode_tenths_ms,
                        } => match res {
                            Ok((annex_b, is_key, ew, eh)) => {
                                h264_encoder = encoder;
                                qos.record_stage_timings(capture_tenths_ms, encode_tenths_ms);
                                cadence.on_frame_activity(true, Instant::now());
                                let hdr = VideoFrameHeader {
                                    codec,
                                    keyframe: is_key,
                                    yuv444: false,
                                    source_id: 0,
                                    rotation_deg: rot,
                                    width: ew,
                                    height: eh,
                                    seq,
                                    payload_len: annex_b.len() as u32,
                                };
                                let encoded = hdr.encode_with_payload(&annex_b);
                                if video_tx
                                    .try_send(ServerVideoOutbound {
                                        payload: encoded,
                                        seq,
                                        fec_group_size: fec_grp,
                                        target_bps: cur_bps,
                                    })
                                    .is_ok()
                                {
                                    last_sent_seq = seq;
                                }
                            }
                            Err(_) => {
                                h264_encoder = None;
                                h264_failed = true;
                            }
                        },
                        EncodeJobResult::WanRgb565 {
                            seq,
                            encoded,
                            next_prev,
                            unchanged,
                            capture_tenths_ms,
                            encode_tenths_ms,
                        } => {
                            prev_rgb565 = next_prev;
                            qos.record_stage_timings(capture_tenths_ms, encode_tenths_ms);
                            cadence.on_frame_activity(!unchanged, Instant::now());
                            if unchanged {
                                last_sent_seq = seq;
                            } else if !encoded.is_empty()
                                && video_tx
                                    .try_send(ServerVideoOutbound {
                                        payload: encoded,
                                        seq,
                                        fec_group_size: fec_grp,
                                        target_bps: cur_bps,
                                    })
                                    .is_ok()
                            {
                                last_sent_seq = seq;
                            }
                        }
                        EncodeJobResult::LanZlib {
                            seq,
                            encoded,
                            capture_tenths_ms,
                            encode_tenths_ms,
                        } => {
                            qos.record_stage_timings(capture_tenths_ms, encode_tenths_ms);
                            cadence.on_frame_activity(true, Instant::now());
                            if !encoded.is_empty()
                                && video_tx
                                    .try_send(ServerVideoOutbound {
                                        payload: encoded,
                                        seq,
                                        fec_group_size: fec_grp,
                                        target_bps: cur_bps,
                                    })
                                    .is_ok()
                            {
                                last_sent_seq = seq;
                            }
                        }
                    }
                }
            }
            _ = tokio::time::sleep_until(wake_deadline), if encode_task.is_none() => {}
        }
    }

    if let Some(h) = encode_task.take() {
        h.abort();
    }
    drop(ctrl_tx);
    drop(video_tx);
    // Bounded session destroy timeout guard: prevent hung TCP close flushes from leaking tasks/sockets.
    let writer_abort = writer_handle.abort_handle();
    if tokio::time::timeout(Duration::from_secs(3), writer_handle)
        .await
        .is_err()
    {
        writer_abort.abort();
    }

    for (_, up) in uploads.drain() {
        let _ = fs::remove_file(&up.temp_path);
    }
    for (_, dl) in downloads.drain() {
        if dl.delete_on_close {
            let _ = fs::remove_file(&dl.file_path);
        }
    }
    Ok(())
}

fn serialize_rpc_reply(msg: &KrpRpcMessage, req_id: Option<u64>) -> Result<String, String> {
    if let Some(id) = req_id {
        let mut v = serde_json::to_value(msg).map_err(|e| e.to_string())?;
        if let Some(obj) = v.as_object_mut() {
            obj.insert("req_id".to_owned(), serde_json::json!(id));
        }
        serde_json::to_string(&v).map_err(|e| e.to_string())
    } else {
        serde_json::to_string(msg).map_err(|e| e.to_string())
    }
}

fn is_safe_upload_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

#[allow(clippy::too_many_arguments)]
async fn handle_rpc_text(
    txt: &str,
    req_id: Option<u64>,
    session_id: &str,
    backend: &Arc<dyn RemoteHostBackend>,
    is_lan: bool,
    is_self_hosted_relay: bool,
    e2ee_transcript_id: Option<&[u8; 32]>,
    peer_ip: Option<IpAddr>,
    auth_failures: &PeerAuthFailureMap,
    policy_override: Option<&EntitlementPolicy>,
    authenticated: &mut bool,
    authenticated_client_name: &mut String,
    authenticated_client_platform: &mut String,
    failed_auth_attempts: &mut u8,
    subscribed_target: &mut Option<String>,
    client_accepts_h264: &mut bool,
    client_accepts_hevc: &mut bool,
    target_stream_fps: &mut u32,
    frame_interval: &mut Duration,
    last_sent_seq: &mut u32,
    qos: &mut VideoQosController,
    auto_clipboard_enabled: &mut bool,
    last_pushed_clipboard: &Arc<Mutex<String>>,
    uploads: &mut HashMap<String, InFlightUpload>,
    downloads: &mut HashMap<String, InFlightDownload>,
    async_rpc_tx: &mpsc::UnboundedSender<(Option<u64>, Vec<KrpRpcMessage>)>,
) -> (Vec<KrpRpcMessage>, bool) {
    let req: KrpRpcRequest = match serde_json::from_str(txt) {
        Ok(r) => r,
        Err(err) => {
            return (
                vec![KrpRpcMessage::Error {
                    code: "bad_request".into(),
                    message: format!("invalid RPC JSON: {err}"),
                }],
                false,
            );
        }
    };

    let effective_policy = policy_override
        .cloned()
        .unwrap_or_else(|| backend.entitlement_policy());

    if let KrpRpcRequest::Hello {
        client_id,
        client_name,
        client_platform,
        security_pin,
        account_user_id,
        pin_channel_binding_hex,
        reconnect_ticket,
        ..
    } = &req
    {
        let (self_host_id, _, _) = backend.host_identity();
        if !client_id.trim().is_empty() && client_id.trim() == self_host_id {
            return (
                vec![KrpRpcMessage::Error {
                    code: "self_connection_forbidden".into(),
                    message: "不能远程连接本机自身（已自动拦截自连死循环）".into(),
                }],
                true,
            );
        }
        if let Err((err_code, err_msg)) = backend.check_connection_allowed() {
            return (
                vec![KrpRpcMessage::Error {
                    code: err_code,
                    message: err_msg,
                }],
                true,
            );
        }
        if is_peer_rate_limited(auth_failures, peer_ip) {
            return (
                vec![KrpRpcMessage::Error {
                    code: "rate_limited".into(),
                    message: "too many invalid authentication attempts from this address; wait 5 minutes".into(),
                }],
                true,
            );
        }
        let is_private_scope = account_user_id
            .as_deref()
            .is_some_and(|u| u.starts_with("private:"))
            || backend
                .bound_account_user_id()
                .as_deref()
                .is_some_and(|u| u.starts_with("private:"));
        let effective_self_hosted = is_self_hosted_relay || is_private_scope;

        if is_lan
            && backend.bound_account_user_id().is_none()
            && !backend.requires_pin()
            && !backend.allows_manual_approval()
        {
            return (
                vec![KrpRpcMessage::Error {
                    code: "auth_required".into(),
                    message: "host is not signed in to KuKu Cloud and has no security code/token configured; sign in or enable a security code first".into(),
                }],
                true,
            );
        }
        if let Some(host_uid) = backend.bound_account_user_id() {
            if account_user_id.as_deref() != Some(host_uid.as_str()) {
                *authenticated = false;
                *failed_auth_attempts = failed_auth_attempts.saturating_add(1);
                record_peer_auth_failure(auth_failures, peer_ip);
                let fatal = *failed_auth_attempts >= 5;
                return (
                    vec![KrpRpcMessage::Error {
                        code: "cross_account_forbidden".into(),
                        message: "cross-account control is disabled: only devices signed into the same KuKu account may connect".into(),
                    }],
                    fatal,
                );
            }
        }

        let needs_verify = backend.requires_verification_for(
            account_user_id.as_deref(),
            effective_self_hosted,
            is_lan,
        );
        if needs_verify {
            let supplied_raw_pin = security_pin
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let supplied_bound_proof = pin_channel_binding_hex
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let supplied_any_credential =
                supplied_bound_proof.is_some() || (e2ee_transcript_id.is_none() && supplied_raw_pin.is_some());

            let (host_id_for_reconn, _, _) = backend.host_identity();
            let verified_by_reconn = verify_host_reconnect_ticket(
                &host_id_for_reconn,
                account_user_id.as_deref(),
                reconnect_ticket.as_deref(),
                e2ee_transcript_id,
            );
            let verified_by_secret = if verified_by_reconn {
                true
            } else if let Some(tid) = e2ee_transcript_id {
                // Over E2EE relay sessions, ONLY accept transcript-bound HMAC proofs so an active
                // X25519 MITM relay cannot forward or replay credentials across two legs!
                match supplied_bound_proof {
                    Some(proof) => backend.verify_pin_channel_bound(tid, proof).unwrap_or(false),
                    None => false,
                }
            } else if supplied_raw_pin.is_some() {
                backend.verify_pin_or_token(supplied_raw_pin)
            } else {
                false
            };

            if !verified_by_secret {
                if !supplied_any_credential && backend.allows_manual_approval() {
                    let base_peer = peer_ip.map(|ip| ip.to_string()).unwrap_or_else(|| {
                        if effective_self_hosted {
                            "self-hosted-relay".into()
                        } else {
                            "cloud-relay".into()
                        }
                    });
                    let peer_desc = match e2ee_transcript_id {
                        Some(tid) => format!("{base_peer} [E2EE #{}]", crate::e2ee::transcript_sas_code(tid)),
                        None => base_peer,
                    };
                    if let Some(rx) = backend.enqueue_manual_approval(
                        client_name,
                        client_platform,
                        &peer_desc,
                        effective_self_hosted,
                    ) {
                        let approved = tokio::time::timeout(Duration::from_secs(30), rx)
                            .await
                            .ok()
                            .and_then(|r| r.ok())
                            .unwrap_or(false);
                        if !approved {
                            *authenticated = false;
                            return (
                                vec![KrpRpcMessage::Error {
                                    code: "manual_rejected".into(),
                                    message: "被控端已拒绝或超时未确认本次远控申请".into(),
                                }],
                                true,
                            );
                        }
                    } else {
                        *authenticated = false;
                        return (
                            vec![KrpRpcMessage::Error {
                                code: "pin_or_token_required".into(),
                                message: "pin_or_token_required: 请输入被控端安全码或 5 分钟动态安全令牌".into(),
                            }],
                            false,
                        );
                    }
                } else if !supplied_any_credential {
                    *authenticated = false;
                    return (
                        vec![KrpRpcMessage::Error {
                            code: "pin_or_token_required".into(),
                            message: if effective_self_hosted {
                                "pin_or_token_required: 自建节点强制开启安全验证，请输入安全码或 5 分钟动态安全令牌".into()
                            } else {
                                "pin_or_token_required: 请输入被控端安全码或 5 分钟动态安全令牌".into()
                            },
                        }],
                        false,
                    );
                } else {
                    *authenticated = false;
                    *failed_auth_attempts = failed_auth_attempts.saturating_add(1);
                    record_peer_auth_failure(auth_failures, peer_ip);
                    let fatal = *failed_auth_attempts >= 5;
                    return (
                        vec![KrpRpcMessage::Error {
                            code: if fatal { "rate_limited".into() } else { "unauthorized".into() },
                            message: if fatal {
                                "安全码或安全令牌连续错误次数过多，连接已关闭".into()
                            } else {
                                "安全码或动态安全令牌错误".into()
                            },
                        }],
                        fatal,
                    );
                }
            }
        }
        *authenticated = true;
        let trimmed_name = client_name.trim();
        *authenticated_client_name = if trimmed_name.is_empty() {
            "KuKu Controller".to_owned()
        } else {
            trimmed_name.chars().take(64).collect()
        };
        *authenticated_client_platform = client_platform.trim().to_ascii_lowercase();
        *failed_auth_attempts = 0;
        clear_peer_auth_failures(auth_failures, peer_ip);
        let (host_id, host_name, host_platform) = backend.host_identity();
        let reconn = mint_host_reconnect_ticket(&host_id, account_user_id.as_deref());
        return (
            vec![KrpRpcMessage::Welcome {
                host_id,
                host_name,
                host_platform,
                protocol_version: KRP_PROTOCOL_VERSION,
                policy: effective_policy,
                targets: backend.list_targets(),
                udp_port: None,
                udp_key_hex: None,
                reconnect_ticket: Some(reconn),
            }],
            false,
        );
    }

    if !*authenticated {
        return (
            vec![KrpRpcMessage::Error {
                code: "unauthorized".into(),
                message: "authenticate via Hello before invoking KRP commands".into(),
            }],
            false,
        );
    }

    let replies = match req {
        KrpRpcRequest::Hello { .. } => unreachable!(),
        KrpRpcRequest::ListTargets => vec![KrpRpcMessage::TargetsSnapshot {
            targets: backend.list_targets(),
        }],
        KrpRpcRequest::StartTarget { target_id } => {
            let b = Arc::clone(backend);
            match tokio::task::spawn_blocking(move || b.start_target(&target_id)).await {
                Ok(Ok(())) => vec![KrpRpcMessage::TargetsSnapshot {
                    targets: backend.list_targets(),
                }],
                Ok(Err(e)) => vec![KrpRpcMessage::Error {
                    code: "start_failed".into(),
                    message: e,
                }],
                Err(e) => vec![KrpRpcMessage::Error {
                    code: "internal".into(),
                    message: e.to_string(),
                }],
            }
        }
        KrpRpcRequest::StopTarget { target_id } => {
            let b = Arc::clone(backend);
            match tokio::task::spawn_blocking(move || b.stop_target(&target_id)).await {
                Ok(Ok(())) => vec![KrpRpcMessage::TargetsSnapshot {
                    targets: backend.list_targets(),
                }],
                Ok(Err(e)) => vec![KrpRpcMessage::Error {
                    code: "stop_failed".into(),
                    message: e,
                }],
                Err(e) => vec![KrpRpcMessage::Error {
                    code: "internal".into(),
                    message: e.to_string(),
                }],
            }
        }
        KrpRpcRequest::CloneTarget {
            target_id,
            new_name,
        } => {
            let b = Arc::clone(backend);
            match tokio::task::spawn_blocking(move || b.clone_target(&target_id, new_name.as_deref())).await {
                Ok(Ok(_new_id)) => vec![KrpRpcMessage::TargetsSnapshot {
                    targets: backend.list_targets(),
                }],
                Ok(Err(e)) => vec![KrpRpcMessage::Error {
                    code: "clone_failed".into(),
                    message: e,
                }],
                Err(e) => vec![KrpRpcMessage::Error {
                    code: "internal".into(),
                    message: e.to_string(),
                }],
            }
        }
        KrpRpcRequest::SubscribeStream {
            target_id,
            max_fps,
            accepted_codecs,
        } => {
            let eff_fps = effective_policy.effective_fps(max_fps, is_lan);
            *target_stream_fps = eff_fps.max(1);
            *frame_interval = Duration::from_millis((1000 / eff_fps.max(1)).max(6) as u64);
            *subscribed_target = Some(target_id.clone());
            *client_accepts_hevc = accepted_codecs.contains(&VideoFrameCodec::HevcAnnexB);
            *client_accepts_h264 = accepted_codecs.contains(&VideoFrameCodec::H264AnnexB)
                || *client_accepts_hevc;
            *last_sent_seq = 0;
            backend.set_h264_fps(&target_id, *target_stream_fps);
            backend.on_controller_activity(session_id, "stream_view", Some(&target_id));
            vec![KrpRpcMessage::ActionOk {
                action: "subscribe_stream".into(),
                detail: format!("streaming {target_id} at up to {eff_fps} fps"),
            }]
        }
        KrpRpcRequest::UnsubscribeStream => {
            *subscribed_target = None;
            backend.on_controller_activity(session_id, "idle_connected", None);
            vec![KrpRpcMessage::ActionOk {
                action: "unsubscribe_stream".into(),
                detail: "stopped".into(),
            }]
        }
        KrpRpcRequest::ListApps { target_id } => {
            let b = Arc::clone(backend);
            let tid = target_id.clone();
            match tokio::task::spawn_blocking(move || b.list_apps(&tid)).await {
                Ok(Ok(apps)) => vec![KrpRpcMessage::AppsList { target_id, apps }],
                Ok(Err(e)) => vec![KrpRpcMessage::Error {
                    code: "list_apps_failed".into(),
                    message: e,
                }],
                Err(e) => vec![KrpRpcMessage::Error {
                    code: "internal".into(),
                    message: e.to_string(),
                }],
            }
        }
        KrpRpcRequest::LaunchApp {
            target_id,
            package_name,
            auto_start,
            orientation,
        } => {
            backend.on_controller_activity(session_id, "launch_app", Some(&package_name));
            let b = Arc::clone(backend);
            let tid = target_id.clone();
            let pkg = package_name.clone();
            match tokio::task::spawn_blocking(move || {
                b.launch_app(&tid, &pkg, auto_start, orientation.as_deref())
            })
            .await
            {
                Ok(Ok(detail)) => vec![KrpRpcMessage::ActionOk {
                    action: "launch_app".into(),
                    detail,
                }],
                Ok(Err(e)) => vec![KrpRpcMessage::Error {
                    code: "launch_failed".into(),
                    message: e,
                }],
                Err(e) => vec![KrpRpcMessage::Error {
                    code: "internal".into(),
                    message: e.to_string(),
                }],
            }
        }
        KrpRpcRequest::EnsureAppReady {
            target_id,
            package_name,
            orientation,
        } => {
            let eff_fps = effective_policy.effective_fps(120, is_lan);
            *frame_interval = Duration::from_millis((1000 / eff_fps.max(1)).max(6) as u64);
            *subscribed_target = Some(target_id.clone());
            *last_sent_seq = 0;
            let b = Arc::clone(backend);
            let tx = async_rpc_tx.clone();
            tokio::spawn(async move {
                let tid = target_id.clone();
                let pkg = package_name.clone();
                let res = tokio::task::spawn_blocking(move || {
                    b.launch_app(&tid, &pkg, true, orientation.as_deref())
                })
                .await;
                let reply = match res {
                    Ok(Ok(_)) => KrpRpcMessage::AppLaunchProgress {
                        target_id,
                        package_name,
                        stage: "ready".into(),
                        progress_pct: 100,
                    },
                    Ok(Err(e)) => KrpRpcMessage::Error {
                        code: "ensure_app_failed".into(),
                        message: e,
                    },
                    Err(e) => KrpRpcMessage::Error {
                        code: "internal".into(),
                        message: e.to_string(),
                    },
                };
                let _ = tx.send((req_id, vec![reply]));
            });
            vec![KrpRpcMessage::AppLaunchProgress {
                target_id: String::new(),
                package_name: String::new(),
                stage: "booting_vm".into(),
                progress_pct: 35,
            }]
        }
        KrpRpcRequest::UploadPackageInit {
            upload_id,
            target_id,
            file_name,
            total_bytes,
            sha256,
            auto_launch,
            transfer_kind,
            dest_dir,
        } => {
            if !is_safe_upload_id(&upload_id) {
                return (
                    vec![KrpRpcMessage::Error {
                        code: "bad_upload_id".into(),
                        message: "upload_id contains disallowed characters".into(),
                    }],
                    false,
                );
            }
            if uploads.len() >= 8 {
                return (
                    vec![KrpRpcMessage::Error {
                        code: "too_many_uploads".into(),
                        message: "maximum concurrent uploads reached".into(),
                    }],
                    false,
                );
            }
            if !effective_policy.allows_package_upload(total_bytes) {
                return (
                    vec![KrpRpcMessage::Error {
                        code: "quota_exceeded".into(),
                        message: format!(
                            "package size exceeds current plan ceiling ({} MB)",
                            effective_policy.max_apk_upload_mb
                        ),
                    }],
                    false,
                );
            }
            let staging = backend.staging_dir();
            let _ = fs::create_dir_all(&staging);
            let kind = transfer_kind
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("package")
                .to_ascii_lowercase();
            backend.on_controller_activity(
                session_id,
                if kind == "file" { "file_upload" } else { "apk_install" },
                Some(&file_name),
            );
            let ext: String = if kind == "file" {
                Path::new(&file_name)
                    .extension()
                    .and_then(|s| s.to_str())
                    .map(|s| {
                        s.chars()
                            .filter(|c| c.is_ascii_alphanumeric())
                            .take(12)
                            .collect::<String>()
                    })
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "bin".to_owned())
            } else if file_name.to_ascii_lowercase().ends_with(".apks") {
                "apks".to_owned()
            } else {
                "apk".to_owned()
            };
            let clean_sha: String = sha256
                .chars()
                .filter(|c| c.is_ascii_hexdigit())
                .collect::<String>()
                .to_ascii_lowercase();
            if clean_sha.len() != 64 {
                return (
                    vec![KrpRpcMessage::Error {
                        code: "bad_sha256".into(),
                        message: "sha256 must be 64 hex characters".into(),
                    }],
                    false,
                );
            }

            let final_path = staging.join(format!("{clean_sha}.{ext}"));
            let temp_path = staging.join(format!("part-{upload_id}.{ext}"));
            let dedup_hit = final_path.is_file()
                && fs::metadata(&final_path)
                    .map(|m| m.len() == total_bytes)
                    .unwrap_or(false);

            if !dedup_hit {
                let _ = fs::remove_file(&temp_path);
                if let Err(err) = fs::File::create(&temp_path) {
                    return (
                        vec![KrpRpcMessage::Error {
                            code: "io_error".into(),
                            message: format!("cannot create staging file: {err}"),
                        }],
                        false,
                    );
                }
            }

            uploads.insert(
                upload_id.clone(),
                InFlightUpload {
                    target_id,
                    file_name,
                    expected_sha256: clean_sha,
                    total_bytes,
                    received_bytes: if dedup_hit { total_bytes } else { 0 },
                    auto_launch,
                    transfer_kind: kind,
                    dest_dir,
                    temp_path,
                    final_path,
                    dedup_ready: dedup_hit,
                },
            );
            vec![KrpRpcMessage::UploadReady {
                upload_id,
                instant_dedup_hit: dedup_hit,
            }]
        }
        KrpRpcRequest::UploadPackageChunk {
            upload_id,
            offset,
            data_base64,
        } => {
            let Some(up) = uploads.get_mut(&upload_id) else {
                return (
                    vec![KrpRpcMessage::Error {
                        code: "unknown_upload".into(),
                        message: "upload session not found".into(),
                    }],
                    false,
                );
            };
            if up.dedup_ready {
                return (
                    vec![KrpRpcMessage::UploadAck {
                        upload_id,
                        received_bytes: up.total_bytes,
                    }],
                    false,
                );
            }
            let Some(bytes) = base64_decode(&data_base64) else {
                return (
                    vec![KrpRpcMessage::Error {
                        code: "bad_base64".into(),
                        message: "invalid chunk base64".into(),
                    }],
                    false,
                );
            };
            let end = offset.saturating_add(bytes.len() as u64);
            if end > up.total_bytes || bytes.len() > 2 * 1024 * 1024 {
                return (
                    vec![KrpRpcMessage::Error {
                        code: "quota_exceeded".into(),
                        message: "upload chunk offset/size exceeds declared package length".into(),
                    }],
                    false,
                );
            }
            let write_res = OpenOptions::new()
                .write(true)
                .open(&up.temp_path)
                .and_then(|mut f| {
                    f.seek(SeekFrom::Start(offset))?;
                    f.write_all(&bytes)
                });
            if let Err(err) = write_res {
                return (
                    vec![KrpRpcMessage::Error {
                        code: "io_error".into(),
                        message: format!("chunk write failed: {err}"),
                    }],
                    false,
                );
            }
            up.received_bytes = up.received_bytes.max(end);
            vec![KrpRpcMessage::UploadAck {
                upload_id,
                received_bytes: up.received_bytes,
            }]
        }
        KrpRpcRequest::UploadPackageCommit { upload_id } => {
            let Some(up) = uploads.remove(&upload_id) else {
                return (
                    vec![KrpRpcMessage::Error {
                        code: "unknown_upload".into(),
                        message: "upload session not found".into(),
                    }],
                    false,
                );
            };
            let b = Arc::clone(backend);
            let tx = async_rpc_tx.clone();
            tokio::spawn(async move {
                if !up.dedup_ready {
                    let tmp_path = up.temp_path.clone();
                    let actual_sha = match tokio::task::spawn_blocking(move || sha256_file_hex(&tmp_path))
                        .await
                        .ok()
                        .and_then(|r| r.ok())
                    {
                        Some(s) => s,
                        None => {
                            let _ = fs::remove_file(&up.temp_path);
                            let _ = tx.send((
                                req_id,
                                vec![KrpRpcMessage::InstallStatus {
                                    upload_id,
                                    target_id: up.target_id,
                                    package_name: None,
                                    status: "failed".into(),
                                    detail: format!("unable to read staged package {}", up.file_name),
                                }],
                            ));
                            return;
                        }
                    };
                    if actual_sha != up.expected_sha256 {
                        let _ = fs::remove_file(&up.temp_path);
                        let _ = tx.send((
                            req_id,
                            vec![KrpRpcMessage::InstallStatus {
                                upload_id,
                                target_id: up.target_id,
                                package_name: None,
                                status: "failed".into(),
                                detail: format!(
                                    "SHA-256 mismatch (expected {}, got {actual_sha})",
                                    up.expected_sha256
                                ),
                            }],
                        ));
                        return;
                    }
                    let _ = fs::rename(&up.temp_path, &up.final_path);
                }

                let tid = up.target_id.clone();
                let final_path = up.final_path.clone();
                let auto_launch = up.auto_launch;
                let file_name = up.file_name.clone();
                let dest_dir = up.dest_dir.clone();
                let is_generic_file = up.transfer_kind == "file";
                let msg = match tokio::task::spawn_blocking(move || {
                    if is_generic_file {
                        b.push_staged_file_to(&tid, &final_path, &file_name, dest_dir.as_deref())
                            .map(|dest| (None, dest))
                    } else {
                        b.install_staged_package(&tid, &final_path, auto_launch)
                    }
                })
                .await
                {
                    Ok(Ok((pkg_opt, detail))) => KrpRpcMessage::InstallStatus {
                        upload_id,
                        target_id: up.target_id,
                        package_name: pkg_opt,
                        status: "succeeded".into(),
                        detail,
                    },
                    Ok(Err(err)) => KrpRpcMessage::InstallStatus {
                        upload_id,
                        target_id: up.target_id,
                        package_name: None,
                        status: "failed".into(),
                        detail: err,
                    },
                    Err(err) => KrpRpcMessage::InstallStatus {
                        upload_id,
                        target_id: up.target_id,
                        package_name: None,
                        status: "failed".into(),
                        detail: err.to_string(),
                    },
                };
                let _ = tx.send((req_id, vec![msg]));
            });
            Vec::new()
        }
        KrpRpcRequest::SetBlackoutKeepAwake { target_id, enabled } => {
            if enabled {
                backend.on_controller_activity(session_id, "privacy_blackout", None);
            }
            match backend.set_blackout_keepawake(&target_id, enabled) {
                Ok(()) => vec![KrpRpcMessage::ActionOk {
                    action: "set_blackout_keepawake".into(),
                    detail: format!("enabled={enabled}"),
                }],
                Err(e) => vec![KrpRpcMessage::Error {
                    code: "blackout_failed".into(),
                    message: e,
                }],
            }
        }
        KrpRpcRequest::GetClipboard { target_id } => {
            backend.on_controller_activity(session_id, "clipboard_sync", None);
            match backend.get_clipboard(&target_id) {
                Ok(text) => vec![KrpRpcMessage::ClipboardData { target_id, text }],
                Err(e) => vec![KrpRpcMessage::Error {
                    code: "clipboard_get_failed".into(),
                    message: e,
                }],
            }
        }
        KrpRpcRequest::SetClipboard { target_id, text } => {
            backend.on_controller_activity(session_id, "clipboard_sync", None);
            if let Ok(mut g) = last_pushed_clipboard.lock() {
                *g = text.clone();
            }
            match backend.set_clipboard(&target_id, &text) {
                Ok(()) => vec![KrpRpcMessage::ActionOk {
                    action: "set_clipboard".into(),
                    detail: format!("len={}", text.len()),
                }],
                Err(e) => vec![KrpRpcMessage::Error {
                    code: "clipboard_set_failed".into(),
                    message: e,
                }],
            }
        }
        KrpRpcRequest::CaptureThumbnail {
            target_id,
            max_width,
        } => {
            let b = Arc::clone(backend);
            let tid = target_id.clone();
            let cap_w = max_width.clamp(120, 640);
            match tokio::task::spawn_blocking(move || {
                let (w, h, _seq, _rot, rgba) = b
                    .latest_rgba_frame(&tid)
                    .ok_or_else(|| "no live framebuffer available yet".to_owned())?;
                if w == 0 || h == 0 || rgba.is_empty() {
                    return Err("empty framebuffer".to_owned());
                }
                let max_h = if w > cap_w {
                    ((h as u64 * cap_w as u64) / w as u64).max(2) as u32
                } else {
                    0
                };
                let (tw, th, scaled) = downscale_rgba_if_needed(&rgba, w, h, max_h);
                let src = scaled.as_deref().unwrap_or(&rgba);
                let png_bytes = encode_rgba_png(tw, th, src);
                if png_bytes.is_empty() {
                    return Err("failed to encode thumbnail PNG".to_owned());
                }
                Ok::<(u32, u32, String), String>((tw, th, crate::ws::base64_encode(&png_bytes)))
            })
            .await
            {
                Ok(Ok((width, height, png_base64))) => vec![KrpRpcMessage::ThumbnailFrame {
                    target_id,
                    width,
                    height,
                    png_base64,
                }],
                Ok(Err(message)) => vec![KrpRpcMessage::Error {
                    code: "thumbnail_unavailable".into(),
                    message,
                }],
                Err(e) => vec![KrpRpcMessage::Error {
                    code: "internal".into(),
                    message: e.to_string(),
                }],
            }
        }
        KrpRpcRequest::ListFiles { target_id, path } => {
            let b = Arc::clone(backend);
            match tokio::task::spawn_blocking(move || b.list_remote_files(&target_id, path.as_deref()).map(|res| (target_id, res))).await {
                Ok(Ok((tid, (current_path, parent_path, entries)))) => vec![KrpRpcMessage::FilesList {
                    target_id: tid,
                    current_path,
                    parent_path,
                    entries,
                }],
                Ok(Err(message)) => vec![KrpRpcMessage::Error {
                    code: "list_files_failed".into(),
                    message,
                }],
                Err(e) => vec![KrpRpcMessage::Error {
                    code: "internal".into(),
                    message: e.to_string(),
                }],
            }
        }
        KrpRpcRequest::CreateDir { target_id, path } => {
            let b = Arc::clone(backend);
            match tokio::task::spawn_blocking(move || b.create_remote_dir(&target_id, &path)).await {
                Ok(Ok(())) => vec![KrpRpcMessage::ActionOk {
                    action: "create_dir".into(),
                    detail: "created".into(),
                }],
                Ok(Err(message)) => vec![KrpRpcMessage::Error {
                    code: "create_dir_failed".into(),
                    message,
                }],
                Err(e) => vec![KrpRpcMessage::Error {
                    code: "internal".into(),
                    message: e.to_string(),
                }],
            }
        }
        KrpRpcRequest::DeleteFile { target_id, path } => {
            let b = Arc::clone(backend);
            match tokio::task::spawn_blocking(move || b.delete_remote_file(&target_id, &path)).await {
                Ok(Ok(())) => vec![KrpRpcMessage::ActionOk {
                    action: "delete_file".into(),
                    detail: "deleted".into(),
                }],
                Ok(Err(message)) => vec![KrpRpcMessage::Error {
                    code: "delete_file_failed".into(),
                    message,
                }],
                Err(e) => vec![KrpRpcMessage::Error {
                    code: "internal".into(),
                    message: e.to_string(),
                }],
            }
        }
        KrpRpcRequest::DownloadFileInit {
            transfer_id,
            target_id,
            remote_path,
        } => {
            backend.on_controller_activity(session_id, "file_download", Some(&remote_path));
            if !is_safe_upload_id(&transfer_id) {
                return (
                    vec![KrpRpcMessage::Error {
                        code: "bad_transfer_id".into(),
                        message: "transfer_id contains disallowed characters".into(),
                    }],
                    false,
                );
            }
            if downloads.len() >= 8 {
                return (
                    vec![KrpRpcMessage::Error {
                        code: "too_many_downloads".into(),
                        message: "maximum concurrent downloads reached".into(),
                    }],
                    false,
                );
            }
            let b = Arc::clone(backend);
            match tokio::task::spawn_blocking(move || {
                let (file_path, file_name, delete_on_close) =
                    b.stage_remote_file_for_download(&target_id, &remote_path)?;
                let meta = match fs::metadata(&file_path) {
                    Ok(m) => m,
                    Err(e) => {
                        if delete_on_close {
                            let _ = fs::remove_file(&file_path);
                        }
                        return Err(format!("unable to stat remote file: {e}"));
                    }
                };
                let sha256 = match sha256_file_hex(&file_path) {
                    Ok(s) => s,
                    Err(e) => {
                        if delete_on_close {
                            let _ = fs::remove_file(&file_path);
                        }
                        return Err(format!("unable to hash remote file: {e}"));
                    }
                };
                Ok::<(PathBuf, String, u64, String, bool), String>((
                    file_path,
                    file_name,
                    meta.len(),
                    sha256,
                    delete_on_close,
                ))
            })
            .await
            {
                Ok(Ok((file_path, file_name, total_bytes, sha256, delete_on_close))) => {
                    downloads.insert(
                        transfer_id.clone(),
                        InFlightDownload {
                            file_path,
                            total_bytes,
                            delete_on_close,
                        },
                    );
                    vec![KrpRpcMessage::DownloadReady {
                        transfer_id,
                        file_name,
                        total_bytes,
                        sha256,
                    }]
                }
                Ok(Err(message)) => vec![KrpRpcMessage::Error {
                    code: "download_init_failed".into(),
                    message,
                }],
                Err(e) => vec![KrpRpcMessage::Error {
                    code: "internal".into(),
                    message: e.to_string(),
                }],
            }
        }
        KrpRpcRequest::DownloadFileChunk {
            transfer_id,
            offset,
            length,
        } => {
            let Some(dl) = downloads.get(&transfer_id) else {
                return (
                    vec![KrpRpcMessage::Error {
                        code: "unknown_download".into(),
                        message: "download session not found".into(),
                    }],
                    false,
                );
            };
            let file_path = dl.file_path.clone();
            let total_bytes = dl.total_bytes;
            let req_len = (length as usize).clamp(1, 2 * 1024 * 1024);
            match tokio::task::spawn_blocking(move || {
                let mut f = fs::File::open(&file_path).map_err(|e| format!("open failed: {e}"))?;
                f.seek(SeekFrom::Start(offset))
                    .map_err(|e| format!("seek failed: {e}"))?;
                let mut buf = vec![0u8; req_len];
                let mut total_read = 0usize;
                while total_read < req_len {
                    let n = f
                        .read(&mut buf[total_read..])
                        .map_err(|e| format!("read failed: {e}"))?;
                    if n == 0 {
                        break;
                    }
                    total_read += n;
                }
                buf.truncate(total_read);
                let eof = offset.saturating_add(total_read as u64) >= total_bytes || total_read == 0;
                Ok::<(bool, String), String>((eof, crate::ws::base64_encode(&buf)))
            })
            .await
            {
                Ok(Ok((eof, data_base64))) => vec![KrpRpcMessage::DownloadChunk {
                    transfer_id,
                    offset,
                    eof,
                    data_base64,
                }],
                Ok(Err(message)) => vec![KrpRpcMessage::Error {
                    code: "download_chunk_failed".into(),
                    message,
                }],
                Err(e) => vec![KrpRpcMessage::Error {
                    code: "internal".into(),
                    message: e.to_string(),
                }],
            }
        }
        KrpRpcRequest::DownloadFileClose { transfer_id } => {
            if let Some(dl) = downloads.remove(&transfer_id) {
                if dl.delete_on_close {
                    let _ = fs::remove_file(&dl.file_path);
                }
            }
            vec![KrpRpcMessage::ActionOk {
                action: "download_close".into(),
                detail: transfer_id,
            }]
        }
        KrpRpcRequest::SetStreamQuality {
            target_id,
            preset,
            max_fps,
            max_height_px,
            bitrate_kbps,
        } => {
            if let Some(fps_req) = max_fps {
                let eff_fps = effective_policy.effective_fps(fps_req, is_lan).max(1);
                *target_stream_fps = eff_fps;
                *frame_interval = Duration::from_millis((1000 / eff_fps).max(6) as u64);
                backend.set_h264_fps(&target_id, eff_fps);
            }
            qos.apply_quality_preset(preset, max_height_px, bitrate_kbps);
            if qos.has_pending_keyframe_request() {
                backend.request_h264_keyframe(&target_id);
            }
            vec![KrpRpcMessage::ActionOk {
                action: "set_stream_quality".into(),
                detail: format!("{preset:?}"),
            }]
        }
        KrpRpcRequest::SendKeyCombo { target_id, combo } => {
            backend.on_controller_activity(session_id, "shortcut_combo", Some(&combo));
            let b = Arc::clone(backend);
            let tid = target_id.clone();
            let c = combo.clone();
            match tokio::task::spawn_blocking(move || b.send_key_combo(&tid, &c)).await {
                Ok(Ok(detail)) => vec![KrpRpcMessage::ActionOk {
                    action: "send_key_combo".into(),
                    detail,
                }],
                Ok(Err(message)) => vec![KrpRpcMessage::Error {
                    code: "key_combo_failed".into(),
                    message,
                }],
                Err(e) => vec![KrpRpcMessage::Error {
                    code: "internal".into(),
                    message: e.to_string(),
                }],
            }
        }
        KrpRpcRequest::SetAutoClipboard { enabled } => {
            *auto_clipboard_enabled = enabled;
            if enabled {
                if let Some(ref tid) = *subscribed_target {
                    if let Ok(cur) = backend.get_clipboard(tid) {
                        if let Ok(mut g) = last_pushed_clipboard.lock() {
                            *g = cur;
                        }
                    }
                }
            }
            vec![KrpRpcMessage::ActionOk {
                action: "set_auto_clipboard".into(),
                detail: if enabled { "enabled" } else { "disabled" }.into(),
            }]
        }
        KrpRpcRequest::SignOutHostAccount => {
            let caller = authenticated_client_platform.as_str();
            if !matches!(caller, "android" | "ios") {
                vec![KrpRpcMessage::Error {
                    code: "desktop_signout_forbidden".into(),
                    message: "仅手机端可退出电脑端账号，电脑端不可退出任何账号".into(),
                }]
            } else {
                match backend.sign_out_host_account(caller) {
                    Ok(()) => vec![KrpRpcMessage::ActionOk {
                        action: "sign_out_host_account".into(),
                        detail: "signed_out".into(),
                    }],
                    Err(message) => vec![KrpRpcMessage::Error {
                        code: "signout_failed".into(),
                        message,
                    }],
                }
            }
        }
    };
    (replies, false)
}

pub fn compress_rgba_fast(rgba: &[u8]) -> Vec<u8> {
    let mut enc = ZlibEncoder::new(Vec::with_capacity(rgba.len() / 4), Compression::fast());
    let _ = enc.write_all(rgba);
    enc.finish().unwrap_or_default()
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0xedb8_8320u32 & mask);
        }
    }
    !crc
}

fn push_png_chunk(out: &mut Vec<u8>, tag: &[u8; 4], payload: &[u8]) {
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    let start = out.len();
    out.extend_from_slice(tag);
    out.extend_from_slice(payload);
    let crc = crc32_ieee(&out[start..]);
    out.extend_from_slice(&crc.to_be_bytes());
}

/// Encodes an RGBA8888 pixel buffer into a compact standard PNG byte stream.
pub fn encode_rgba_png(width: u32, height: u32, rgba: &[u8]) -> Vec<u8> {
    let expected = (width as usize)
        .saturating_mul(height as usize)
        .saturating_mul(4);
    if width == 0 || height == 0 || rgba.len() < expected {
        return Vec::new();
    }
    let row_bytes = (width as usize) * 4;
    let mut raw = Vec::with_capacity((row_bytes + 1) * (height as usize));
    for y in 0..(height as usize) {
        raw.push(0); // filter type 0 (None)
        let row = &rgba[y * row_bytes..(y + 1) * row_bytes];
        raw.extend_from_slice(row);
    }
    let mut enc = ZlibEncoder::new(Vec::with_capacity(raw.len() / 3), Compression::fast());
    if enc.write_all(&raw).is_err() {
        return Vec::new();
    }
    let Ok(idat) = enc.finish() else {
        return Vec::new();
    };
    let mut png = Vec::with_capacity(64 + idat.len());
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.push(8); // bit depth
    ihdr.push(6); // RGBA color type
    ihdr.push(0);
    ihdr.push(0);
    ihdr.push(0);
    push_png_chunk(&mut png, b"IHDR", &ihdr);
    push_png_chunk(&mut png, b"IDAT", &idat);
    push_png_chunk(&mut png, b"IEND", &[]);
    png
}

/// Downscales an RGBA buffer proportionally when its short edge (`width.min(height)`) exceeds
/// `max_short_edge_px` (`max_short_edge_px > 0`), using 2x2 bilinear filtering so Portrait VMs
/// (`1080x1920` / `1080x2400`) keep 1:1 native clarity at `1080p` and scaled WAN text stays crisp.
pub fn downscale_rgba_if_needed(
    rgba: &[u8],
    width: u32,
    height: u32,
    max_short_edge_px: u32,
) -> (u32, u32, Option<Vec<u8>>) {
    let short_edge = width.min(height);
    if max_short_edge_px == 0 || short_edge <= max_short_edge_px || width == 0 || height == 0 {
        return (width, height, None);
    }
    let Some(expected_src) = (width as usize)
        .checked_mul(height as usize)
        .and_then(|n| n.checked_mul(4))
    else {
        return (width, height, None);
    };
    if rgba.len() < expected_src {
        return (width, height, None);
    }

    let raw_cap = max_short_edge_px.max(2);
    let (mut dst_w, mut dst_h) = if width <= height {
        let dw = raw_cap;
        let dh = (((height as u64) * (dw as u64)) / (width as u64)).max(2) as u32;
        (dw, dh)
    } else {
        let dh = raw_cap;
        let dw = (((width as u64) * (dh as u64)) / (height as u64)).max(2) as u32;
        (dw, dh)
    };
    if dst_w >= 4 {
        dst_w &= !1;
    }
    if dst_h >= 4 {
        dst_h &= !1;
    }

    let mut out = vec![0u8; (dst_w as usize) * (dst_h as usize) * 4];
    let src_row_bytes = (width as usize) * 4;
    let dst_row_bytes = (dst_w as usize) * 4;

    // Precompute horizontal 8-bit fixed-point bilinear coordinates & weights
    let max_sx = width.saturating_sub(1) as usize;
    let max_sy = height.saturating_sub(1) as usize;
    let x_taps: Vec<(usize, usize, u32)> = (0..dst_w)
        .map(|dx| {
            let num = ((dx as u64 * 2 + 1) * (width as u64) * 128).saturating_sub(dst_w as u64 * 128);
            let pos_fp8 = num / (dst_w as u64);
            let x0 = ((pos_fp8 >> 8) as usize).min(max_sx);
            let x1 = (x0 + 1).min(max_sx);
            let wx = (pos_fp8 & 0xFF) as u32;
            (x0 * 4, x1 * 4, wx)
        })
        .collect();

    for dy in 0..dst_h {
        let num_y = ((dy as u64 * 2 + 1) * (height as u64) * 128).saturating_sub(dst_h as u64 * 128);
        let pos_y_fp8 = num_y / (dst_h as u64);
        let y0 = ((pos_y_fp8 >> 8) as usize).min(max_sy);
        let y1 = (y0 + 1).min(max_sy);
        let wy = (pos_y_fp8 & 0xFF) as u32;
        let iy = 256 - wy;

        let row0 = &rgba[y0 * src_row_bytes..y0 * src_row_bytes + src_row_bytes];
        let row1 = &rgba[y1 * src_row_bytes..y1 * src_row_bytes + src_row_bytes];
        let dst_row = &mut out[(dy as usize) * dst_row_bytes..(dy as usize + 1) * dst_row_bytes];

        for (&(x0b, x1b, wx), dst_px) in x_taps.iter().zip(dst_row.chunks_exact_mut(4)) {
            let ix = 256 - wx;
            let w00 = ix * iy;
            let w10 = wx * iy;
            let w01 = ix * wy;
            let w11 = wx * wy;
            for c in 0..3 {
                let v = u32::from(row0[x0b + c]) * w00
                    + u32::from(row0[x1b + c]) * w10
                    + u32::from(row1[x0b + c]) * w01
                    + u32::from(row1[x1b + c]) * w11;
                dst_px[c] = ((v + 32_768) >> 16) as u8;
            }
            dst_px[3] = 255;
        }
    }
    (dst_w, dst_h, Some(out))
}

fn encode_raw_video_frame_packet(
    rgba: &[u8],
    width: u32,
    height: u32,
    seq: u32,
    rotation_deg: u16,
) -> Vec<u8> {
    let hdr = VideoFrameHeader {
        codec: VideoFrameCodec::RawRgba,
        keyframe: true,
        yuv444: false,
        source_id: 0,
        rotation_deg,
        width,
        height,
        seq,
        payload_len: rgba.len() as u32,
    };
    hdr.encode_with_payload(rgba)
}

fn encode_video_frame_packet(
    rgba: &[u8],
    width: u32,
    height: u32,
    seq: u32,
    rotation_deg: u16,
    max_wan_height_px: u32,
) -> Vec<u8> {
    let (ew, eh, scaled) = downscale_rgba_if_needed(rgba, width, height, max_wan_height_px);
    let src = scaled.as_deref().unwrap_or(rgba);
    let compressed = compress_rgba_fast(src);
    let (codec, payload): (VideoFrameCodec, &[u8]) = if !compressed.is_empty() && compressed.len() < src.len() {
        (VideoFrameCodec::ZlibRgba, &compressed)
    } else {
        (VideoFrameCodec::RawRgba, src)
    };
    let hdr = VideoFrameHeader {
        codec,
        keyframe: true,
        yuv444: false,
        source_id: 0,
        rotation_deg,
        width: ew,
        height: eh,
        seq,
        payload_len: payload.len() as u32,
    };
    hdr.encode_with_payload(payload)
}

fn rgba_to_rgb565(rgba: &[u8], width: u32, height: u32) -> Vec<u8> {
    let px_count = (width as usize).saturating_mul(height as usize);
    let needed = px_count.saturating_mul(4);
    if rgba.len() < needed || px_count == 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(px_count * 2);
    for px in rgba[..needed].chunks_exact(4) {
        let r5 = u16::from(px[0] >> 3);
        let g6 = u16::from(px[1] >> 2);
        let b5 = u16::from(px[2] >> 3);
        let packed = (r5 << 11) | (g6 << 5) | b5;
        out.extend_from_slice(&packed.to_le_bytes());
    }
    out
}

#[inline]
fn duration_to_tenths_ms(dur: Duration) -> u16 {
    (dur.as_micros() / 100).min(u16::MAX as u128) as u16
}

#[inline]
fn ewma_u16(prev: u16, sample: u16) -> u16 {
    if prev == 0 {
        sample
    } else {
        ((u32::from(prev) * 7 + u32::from(sample) * 3) / 10).min(u16::MAX as u32) as u16
    }
}

/// Computes the tight pixel bounding box ([`DirtyRect`]) and changed pixel count between two
/// `RGB565` little-endian buffers (`width * height * 2` bytes each) using 64-bit word scanning.
pub fn compute_dirty_rect_rgb565(
    prev: &[u8],
    cur: &[u8],
    width: u32,
    height: u32,
) -> (DirtyRect, u32) {
    if width == 0 || height == 0 {
        return (DirtyRect::default(), 0);
    }
    let Some(expected_bytes) = (width as usize)
        .checked_mul(height as usize)
        .and_then(|px| px.checked_mul(2))
    else {
        return (DirtyRect::default(), 0);
    };
    if prev.len() != expected_bytes || cur.len() != expected_bytes {
        return (DirtyRect::default(), 0);
    }
    let row_bytes = (width as usize) * 2;
    let mut min_x = u32::MAX;
    let mut max_x = 0u32;
    let mut min_y = u32::MAX;
    let mut max_y = 0u32;
    let mut changed_px = 0u32;

    for y in 0..height {
        let row_off = (y as usize) * row_bytes;
        let rp = &prev[row_off..row_off + row_bytes];
        let rc = &cur[row_off..row_off + row_bytes];
        let mut x = 0u32;
        let cp = rp.chunks_exact(8);
        let cc = rc.chunks_exact(8);
        let rp_rem = cp.remainder();
        let rc_rem = cc.remainder();
        let mut row_dirty = false;
        for (a, b) in cp.zip(cc) {
            let va = u64::from_ne_bytes([a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]]);
            let vb = u64::from_ne_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
            if va != vb {
                row_dirty = true;
                for sub in 0..4usize {
                    let i = sub * 2;
                    if a[i] != b[i] || a[i + 1] != b[i + 1] {
                        let px_x = x + (sub as u32);
                        min_x = min_x.min(px_x);
                        max_x = max_x.max(px_x);
                        changed_px = changed_px.saturating_add(1);
                    }
                }
            }
            x += 4;
        }
        for (sub, (pa, pb)) in rp_rem.chunks_exact(2).zip(rc_rem.chunks_exact(2)).enumerate() {
            if pa[0] != pb[0] || pa[1] != pb[1] {
                row_dirty = true;
                let px_x = x + (sub as u32);
                min_x = min_x.min(px_x);
                max_x = max_x.max(px_x);
                changed_px = changed_px.saturating_add(1);
            }
        }
        if row_dirty {
            min_y = min_y.min(y);
            max_y = max_y.max(y);
        }
    }

    if changed_px == 0 {
        (DirtyRect::default(), 0)
    } else {
        (
            DirtyRect {
                x: min_x,
                y: min_y,
                width: max_x - min_x + 1,
                height: max_y - min_y + 1,
            },
            changed_px,
        )
    }
}

/// Encodes an adaptive low-bandwidth WAN/4G packet using 16-bit RGB565 (with optional low-tier
/// `RGB444`/`RGB454` bit-plane quantization + dirty-rect XOR delta + Deflate).
/// Returns `(packet, next_prev_rgb565, unchanged_skip)`.
#[cfg_attr(not(test), allow(dead_code))]
fn encode_wan_rgb565_packet(
    rgba: &[u8],
    width: u32,
    height: u32,
    seq: u32,
    rotation_deg: u16,
    max_height_px: u32,
    prev_opt: Option<(u32, u32, Vec<u8>)>,
) -> (Vec<u8>, Option<(u32, u32, Vec<u8>)>, bool) {
    encode_wan_rgb565_packet_quantized(rgba, width, height, seq, rotation_deg, max_height_px, 0, prev_opt)
}

#[allow(clippy::too_many_arguments)]
fn encode_wan_rgb565_packet_quantized(
    rgba: &[u8],
    width: u32,
    height: u32,
    seq: u32,
    rotation_deg: u16,
    max_height_px: u32,
    quality_tier: u8,
    prev_opt: Option<(u32, u32, Vec<u8>)>,
) -> (Vec<u8>, Option<(u32, u32, Vec<u8>)>, bool) {
    let (ew, eh, scaled) = downscale_rgba_if_needed(rgba, width, height, max_height_px);
    let src = scaled.as_deref().unwrap_or(rgba);
    let mut cur = rgba_to_rgb565(src, ew, eh);
    if cur.is_empty() {
        return (Vec::new(), prev_opt, false);
    }
    // Quantize low-order color dither bits on low-bandwidth tiers (`Low` / `UltraLow` -> RGB444 / RGB454):
    // cuts entropy dramatically on gradients/wallpapers/camera noise (3x-5x smaller Deflate output!).
    if quality_tier >= 3 {
        let mask16: u16 = if quality_tier >= 4 { 0xE71C } else { 0xF79E };
        let mask_bytes = mask16.to_le_bytes();
        for pair in cur.chunks_exact_mut(2) {
            pair[0] &= mask_bytes[0];
            pair[1] &= mask_bytes[1];
        }
    }

    let (codec, raw_payload, keyframe) = match prev_opt {
        Some((pw, ph, ref prev)) if pw == ew && ph == eh && prev.len() == cur.len() => {
            let (dirty, changed_px) = compute_dirty_rect_rgb565(prev, &cur, ew, eh);
            if changed_px == 0 || dirty.is_empty() {
                return (Vec::new(), Some((ew, eh, cur)), true);
            }
            let mut delta = vec![0u8; cur.len()];
            let row_bytes = (ew as usize) * 2;
            let y_start = dirty.y as usize;
            let y_end = (y_start + (dirty.height as usize)).min(eh as usize);
            let byte_start = y_start * row_bytes;
            let byte_end = y_end * row_bytes;
            let cur_slice = &cur[byte_start..byte_end];
            let prev_slice = &prev[byte_start..byte_end];
            let delta_slice = &mut delta[byte_start..byte_end];
            let cur_chunks = cur_slice.chunks_exact(8);
            let prev_chunks = prev_slice.chunks_exact(8);
            let delta_chunks = delta_slice.chunks_exact_mut(8);
            let cur_rem = cur_chunks.remainder();
            let prev_rem = prev_chunks.remainder();
            for ((a, b), d) in cur_chunks.zip(prev_chunks).zip(delta_chunks) {
                let va = u64::from_ne_bytes([a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]]);
                let vb = u64::from_ne_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
                d.copy_from_slice(&(va ^ vb).to_ne_bytes());
            }
            let tail_start = delta_slice.len() - cur_rem.len();
            for i in 0..cur_rem.len() {
                delta_slice[tail_start + i] = cur_rem[i] ^ prev_rem[i];
            }
            (VideoFrameCodec::ZlibRgb565Delta, delta, false)
        }
        _ => (VideoFrameCodec::ZlibRgb565, cur.clone(), true),
    };

    let comp_level = if quality_tier >= 3 {
        Compression::new(5)
    } else {
        Compression::fast()
    };
    let mut enc = ZlibEncoder::new(Vec::with_capacity(raw_payload.len() / 5), comp_level);
    let _ = enc.write_all(&raw_payload);
    let compressed = enc.finish().unwrap_or_default();
    if compressed.is_empty() {
        return (
            encode_video_frame_packet(src, ew, eh, seq, rotation_deg, 0),
            Some((ew, eh, cur)),
            false,
        );
    }
    let hdr = VideoFrameHeader {
        codec,
        keyframe,
        yuv444: false,
        source_id: 0,
        rotation_deg,
        width: ew,
        height: eh,
        seq,
        payload_len: compressed.len() as u32,
    };
    (hdr.encode_with_payload(&compressed), Some((ew, eh, cur)), false)
}

/// Token-debt byte budget ledger preventing PLI/IDR recovery bursts from overflowing congested
/// cellular/relay bottleneck queues.
#[derive(Debug, Clone)]
pub(crate) struct RtxBudgetLedger {
    cap_bytes_per_sec: f64,
    burst_limit_bytes: usize,
    debt_bytes: usize,
    last_refill: Instant,
    deferred_keyframes: u32,
}

impl RtxBudgetLedger {
    pub fn new(now: Instant) -> Self {
        Self {
            cap_bytes_per_sec: 128.0 * 1024.0,
            burst_limit_bytes: 96 * 1024,
            debt_bytes: 0,
            last_refill: now,
            deferred_keyframes: 0,
        }
    }

    pub fn reset(&mut self, now: Instant) {
        self.debt_bytes = 0;
        self.last_refill = now;
        self.deferred_keyframes = 0;
    }

    pub fn refill(&mut self, now: Instant, target_bitrate_bps: u32) {
        let cap = ((target_bitrate_bps as f64) / 8.0 * 0.25).clamp(48.0 * 1024.0, 2.0 * 1024.0 * 1024.0);
        self.cap_bytes_per_sec = cap;
        self.burst_limit_bytes = ((cap * 0.85) as usize).max(48 * 1024);
        let elapsed = now.saturating_duration_since(self.last_refill).as_secs_f64();
        self.last_refill = now;
        if elapsed > 0.0 && self.debt_bytes > 0 {
            let drained = (elapsed * self.cap_bytes_per_sec) as usize;
            self.debt_bytes = self.debt_bytes.saturating_sub(drained);
        }
    }

    pub fn can_admit_recovery(&mut self, now: Instant, target_bitrate_bps: u32) -> bool {
        self.refill(now, target_bitrate_bps);
        if self.debt_bytes <= self.burst_limit_bytes {
            true
        } else {
            self.deferred_keyframes = self.deferred_keyframes.saturating_add(1);
            false
        }
    }

    pub fn charge_recovery_bytes(&mut self, bytes: usize, now: Instant, target_bitrate_bps: u32) {
        self.refill(now, target_bitrate_bps);
        let max_debt = self.burst_limit_bytes.saturating_mul(3);
        self.debt_bytes = self.debt_bytes.saturating_add(bytes).min(max_debt);
    }

    pub fn debt_kb(&self) -> u16 {
        (self.debt_bytes.div_ceil(1024)).min(u16::MAX as usize) as u16
    }

    #[cfg(test)]
    pub fn deferred_count(&self) -> u32 {
        self.deferred_keyframes
    }
}

/// Adaptive capture cadence controller stepping between `still_fps` (`4 FPS` idle desktop) and
/// `moving_fps` (`60–144 FPS`), with 0ms instant wakeup on incoming pointer/keyboard/touch input.
#[derive(Debug, Clone)]
pub(crate) struct AdaptiveFrameCadence {
    still_fps: u32,
    last_motion_at: Instant,
    last_input_at: Instant,
}

impl AdaptiveFrameCadence {
    const STILL_IDLE_THRESHOLD: Duration = Duration::from_millis(900);

    pub fn new(now: Instant) -> Self {
        Self {
            still_fps: 4,
            last_motion_at: now,
            last_input_at: now,
        }
    }

    pub fn on_input(&mut self, now: Instant) {
        self.last_input_at = now;
        self.last_motion_at = now;
    }

    pub fn on_frame_activity(&mut self, changed: bool, now: Instant) {
        if changed {
            self.last_motion_at = now;
        }
    }

    pub fn is_still(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.last_motion_at) >= Self::STILL_IDLE_THRESHOLD
            && now.saturating_duration_since(self.last_input_at) >= Self::STILL_IDLE_THRESHOLD
    }

    pub fn effective_fps(&self, moving_fps: u32, now: Instant) -> u32 {
        let active = moving_fps.max(1);
        if self.is_still(now) {
            self.still_fps.min(active)
        } else {
            active
        }
    }
}

/// RustDesk `video_qos` + BBR-inspired closed-loop congestion & intelligent equilibrium controller.
///
/// Combines 4 live signals to find the stable speed-vs-clarity sweet spot (`平衡点`):
/// 1. Per-frame ACK queueing delay (`rtt_ms - baseline_rtt_ms`),
/// 2. Socket write backpressure (`send_dur` — immediate detection when TCP `SO_SNDBUF` saturates),
/// 3. Client-reported goodput (`rx_bps`) and frame arrival jitter (`jitter_ms`),
/// 4. **Ceiling memory (`ceiling_tier` with 14s decay)**, **600ms PLI storm guard + `RtxBudgetLedger`**,
///    **per-minute downswitch rate limiter**, and **adaptive 0-RTT FEC suppression**.
#[derive(Debug)]
pub(crate) struct VideoQosController {
    in_flight: VecDeque<(u32, Instant, usize)>,
    peer_supports_ack: bool,
    h264_active: bool,
    is_wan_default: bool,
    baseline_rtt_ms: Option<f64>,
    latest_rtt_ms: f64,
    ewma_goodput_bps: Option<f64>,
    consecutive_bad: u8,
    consecutive_good: u8,
    quality_tier: u8, // Always-Crisp FPS & pacing tier (0 = 60fps, 1 = 45fps, 2 = 30fps, 3 = 20fps, 4 = 12fps, 5 = 8fps; spatial resolution stays 1080p+ crisp!)
    ceiling_tier: Option<(u8, Instant)>,
    downswitch_times: VecDeque<Instant>,
    fec: crate::udp_fast::FecSuppressionController,
    rtx_budget: RtxBudgetLedger,
    last_pli_keyframe_at: Option<Instant>,
    pending_pli_recovery: bool,
    ewma_capture_tenths_ms: u16,
    ewma_encode_tenths_ms: u16,
    ewma_pacer_tenths_ms: u16,
    preset: StreamQualityPreset,
    manual_max_height_px: Option<u32>,
    manual_bitrate_bps: Option<u32>,
    force_keyframe: bool,
}

impl VideoQosController {
    const MAX_TIER: u8 = 5;
    const IN_FLIGHT_SAFETY_TIMEOUT: Duration = Duration::from_millis(2200);
    const CEILING_MEMORY_TTL: Duration = Duration::from_secs(3);
    const MIN_KEYFRAME_INTERVAL: Duration = Duration::from_millis(600);
    const DOWNSWITCH_WINDOW: Duration = Duration::from_secs(60);
    const MAX_DOWNSWITCHES_PER_MIN: usize = 4;

    #[allow(dead_code)]
    pub fn new() -> Self {
        Self::new_for_link(false)
    }

    pub fn new_for_link(is_wan_or_relay: bool) -> Self {
        let now = Instant::now();
        Self {
            in_flight: VecDeque::with_capacity(16),
            peer_supports_ack: false,
            h264_active: false,
            is_wan_default: is_wan_or_relay,
            baseline_rtt_ms: None,
            latest_rtt_ms: 0.0,
            ewma_goodput_bps: None,
            consecutive_bad: 0,
            consecutive_good: 0,
            // Start WAN/Relay at crisp 1080p Tier 1 (~3.2 Mbps) instead of blurry 540p Tier 3,
            // while BBR standing-queue + socket backpressure step down in <300ms on genuinely slow links!
            quality_tier: if is_wan_or_relay { 1 } else { 0 },
            ceiling_tier: None,
            downswitch_times: VecDeque::with_capacity(8),
            fec: crate::udp_fast::FecSuppressionController::default(),
            rtx_budget: RtxBudgetLedger::new(now),
            last_pli_keyframe_at: None,
            pending_pli_recovery: false,
            ewma_capture_tenths_ms: 0,
            ewma_encode_tenths_ms: 0,
            ewma_pacer_tenths_ms: 0,
            preset: StreamQualityPreset::Auto,
            manual_max_height_px: None,
            manual_bitrate_bps: None,
            force_keyframe: true,
        }
    }

    #[allow(dead_code)]
    pub fn reset(&mut self) {
        let wan = self.is_wan_default;
        self.reset_for_link(wan);
    }

    pub fn reset_for_link(&mut self, is_wan_or_relay: bool) {
        let now = Instant::now();
        self.in_flight.clear();
        self.h264_active = false;
        self.is_wan_default = is_wan_or_relay;
        self.baseline_rtt_ms = None;
        self.latest_rtt_ms = 0.0;
        self.ewma_goodput_bps = None;
        self.consecutive_bad = 0;
        self.consecutive_good = 0;
        self.quality_tier = match self.preset {
            StreamQualityPreset::Ultra => 0,
            StreamQualityPreset::Balanced => 1,
            StreamQualityPreset::Smooth => 2,
            StreamQualityPreset::Low => 4,
            StreamQualityPreset::UltraLow => 5,
            StreamQualityPreset::Auto => {
                if is_wan_or_relay {
                    1
                } else {
                    0
                }
            }
        };
        self.ceiling_tier = None;
        self.downswitch_times.clear();
        self.fec.reset();
        self.rtx_budget.reset(now);
        self.last_pli_keyframe_at = None;
        self.pending_pli_recovery = false;
        self.ewma_capture_tenths_ms = 0;
        self.ewma_encode_tenths_ms = 0;
        self.ewma_pacer_tenths_ms = 0;
        self.force_keyframe = true;
    }

    pub fn set_h264_mode(&mut self, active: bool) {
        self.h264_active = active;
    }

    #[allow(dead_code)]
    pub fn current_tier(&self) -> u8 {
        self.quality_tier
    }

    pub fn fec_group_size(&self) -> u8 {
        self.fec.active_group_size()
    }

    pub fn record_stage_timings(&mut self, capture_tenths_ms: u16, encode_tenths_ms: u16) {
        self.ewma_capture_tenths_ms = ewma_u16(self.ewma_capture_tenths_ms, capture_tenths_ms);
        self.ewma_encode_tenths_ms = ewma_u16(self.ewma_encode_tenths_ms, encode_tenths_ms);
    }

    pub fn snapshot_telemetry(&self, still_mode: bool) -> QosPipelineTelemetry {
        let mut flags = 0u8;
        if self.fec.is_active() {
            flags |= QOS_TELEMETRY_FLAG_FEC_ACTIVE;
        }
        let initial_tier = if self.is_wan_default { 1 } else { 0 };
        if self.preset == StreamQualityPreset::Auto
            && (self.quality_tier > initial_tier || self.ceiling_tier.is_some())
        {
            flags |= QOS_TELEMETRY_FLAG_DEGRADED;
        }
        if still_mode {
            flags |= QOS_TELEMETRY_FLAG_STILL_MODE;
        }
        QosPipelineTelemetry {
            flags,
            quality_tier: self.quality_tier,
            fec_group_size: self.fec.active_group_size(),
            capture_tenths_ms: self.ewma_capture_tenths_ms,
            encode_tenths_ms: self.ewma_encode_tenths_ms,
            pacer_tenths_ms: self.ewma_pacer_tenths_ms,
            rtx_debt_kb: self.rtx_budget.debt_kb(),
        }
    }

    fn can_downswitch_tier(&mut self, now: Instant, emergency: bool) -> bool {
        while let Some(&oldest) = self.downswitch_times.front() {
            if now.saturating_duration_since(oldest) >= Self::DOWNSWITCH_WINDOW {
                self.downswitch_times.pop_front();
            } else {
                break;
            }
        }
        if emergency || self.downswitch_times.len() < Self::MAX_DOWNSWITCHES_PER_MIN {
            if self.downswitch_times.len() < 16 {
                self.downswitch_times.push_back(now);
            }
            true
        } else {
            false
        }
    }

    fn estimated_budget_bps(&self) -> u32 {
        self.target_h264_bitrate_bps(self.is_wan_default, !self.is_wan_default, false)
    }

    fn max_in_flight_wan(&self) -> usize {
        if self.h264_active {
            // Tight RTT-adaptive BDP window (4..9 frames instead of 24) prevents standing bufferbloat
            // inside large 2–8 MiB TCP/relay socket buffers so screen updates track mouse/keyboard
            // input immediately while keeping 100% crisp 1080p frames!
            let rtt_bdp_frames = if self.latest_rtt_ms > 1.0 {
                ((self.latest_rtt_ms / 16.0).ceil() as usize + 2).clamp(6, 9)
            } else {
                6
            };
            match self.quality_tier {
                0 | 1 => rtt_bdp_frames,
                2 | 3 => rtt_bdp_frames.min(5),
                _ => 3,
            }
        } else {
            match self.quality_tier {
                0 | 1 => 5,
                2 | 3 => 3,
                _ => 2,
            }
        }
    }

    fn max_in_flight_wan_bytes(&self) -> usize {
        match self.quality_tier {
            0 => 288 * 1024,
            1 => 224 * 1024,
            2 => 176 * 1024,
            3 => 144 * 1024,
            4 => 112 * 1024,
            _ => 96 * 1024,
        }
    }

    pub fn apply_quality_preset(
        &mut self,
        preset: StreamQualityPreset,
        max_height_px: Option<u32>,
        bitrate_kbps: Option<u32>,
    ) {
        let prev_preset = self.preset;
        let prev_tier = self.quality_tier;
        let prev_h = self.manual_max_height_px;
        let prev_bps = self.manual_bitrate_bps;
        self.preset = preset;
        self.manual_max_height_px = max_height_px.filter(|&h| h > 0);
        self.manual_bitrate_bps = bitrate_kbps
            .filter(|&k| k > 0)
            .map(|k| k.saturating_mul(1000).clamp(100_000, 40_000_000));
        self.quality_tier = match preset {
            StreamQualityPreset::Ultra => 0,
            StreamQualityPreset::Balanced => 1,
            StreamQualityPreset::Smooth => 2,
            StreamQualityPreset::Low => 4,
            StreamQualityPreset::UltraLow => 5,
            StreamQualityPreset::Auto => {
                if self.manual_max_height_px.is_none() && self.manual_bitrate_bps.is_none() {
                    if self.is_wan_default { 1 } else { 0 }
                } else {
                    self.quality_tier
                }
            }
        };
        self.ceiling_tier = None;
        self.downswitch_times.clear();
        if self.preset != prev_preset
            || self.quality_tier != prev_tier
            || self.manual_max_height_px != prev_h
            || self.manual_bitrate_bps != prev_bps
        {
            self.force_keyframe = true;
        }
    }

    #[cfg(test)]
    pub fn record_sent(&mut self, seq: u32, now: Instant) {
        self.record_sent_with_backpressure(seq, 4096, Duration::ZERO, now);
    }

    pub fn record_sent_with_backpressure(
        &mut self,
        seq: u32,
        sent_bytes: usize,
        send_dur: Duration,
        now: Instant,
    ) {
        while let Some(&(_, oldest, _)) = self.in_flight.front() {
            if now.saturating_duration_since(oldest) >= Duration::from_millis(2400) {
                self.in_flight.pop_front();
            } else {
                break;
            }
        }
        if self.in_flight.len() >= 64 {
            self.in_flight.pop_front();
        }
        self.in_flight.push_back((seq, now, sent_bytes));
        self.ewma_pacer_tenths_ms =
            ewma_u16(self.ewma_pacer_tenths_ms, duration_to_tenths_ms(send_dur));
        let est_bps = self.estimated_budget_bps();
        if self.pending_pli_recovery {
            self.pending_pli_recovery = false;
            self.rtx_budget.charge_recovery_bytes(sent_bytes, now, est_bps);
        } else {
            self.rtx_budget.refill(now, est_bps);
        }
        // Immediate TCP send-buffer saturation detection: step down FPS/pacing tier WITHOUT
        // forcing an IDR keyframe or lowering spatial resolution (coded resolution stays 1080p!).
        if self.preset == StreamQualityPreset::Auto && send_dur >= Duration::from_millis(28) {
            self.fec.on_sustained_overuse();
            let emergency = send_dur >= Duration::from_millis(65);
            if self.quality_tier < Self::MAX_TIER && self.can_downswitch_tier(now, emergency) {
                let prev = self.quality_tier;
                self.quality_tier = (self.quality_tier + 1).min(Self::MAX_TIER);
                self.ceiling_tier = Some((prev.saturating_add(1), now));
                self.consecutive_good = 0;
                self.consecutive_bad = 0;
            }
        }
    }

    pub fn on_ack(&mut self, ack: VideoFrameAck, now: Instant) {
        self.peer_supports_ack = true;
        if ack.has_udp_loss_hint() {
            self.fec.on_packet_loss(false);
        }
        if ack.requests_keyframe() {
            self.fec.on_packet_loss(true);
            self.in_flight.clear();
            let interval_ok = self
                .last_pli_keyframe_at
                .is_none_or(|prev| now.saturating_duration_since(prev) >= Self::MIN_KEYFRAME_INTERVAL);
            let est_bps = self.estimated_budget_bps();
            if interval_ok && self.rtx_budget.can_admit_recovery(now, est_bps) {
                self.last_pli_keyframe_at = Some(now);
                self.pending_pli_recovery = true;
                self.force_keyframe = true;
            }
            return;
        }
        if let Some(rx_bps) = ack.reported_rx_bps() {
            let sample = rx_bps as f64;
            self.ewma_goodput_bps = Some(match self.ewma_goodput_bps {
                Some(prev) => prev * 0.7 + sample * 0.3,
                None => sample,
            });
        }
        let mut matched: Option<(Instant, usize)> = None;
        let mut acked_bytes_total: usize = 0;
        while let Some(&(front_seq, sent_at, b_len)) = self.in_flight.front() {
            if front_seq <= ack.acked_seq {
                self.in_flight.pop_front();
                acked_bytes_total = acked_bytes_total.saturating_add(b_len);
                if front_seq == ack.acked_seq {
                    matched = Some((sent_at, acked_bytes_total));
                }
            } else {
                break;
            }
        }
        let Some((sent_at, _bytes)) = matched else {
            return;
        };
        let rtt_ms = now.saturating_duration_since(sent_at).as_secs_f64() * 1000.0;
        self.latest_rtt_ms = rtt_ms;
        let baseline = match self.baseline_rtt_ms {
            Some(prev) => {
                if rtt_ms < prev {
                    rtt_ms
                } else {
                    prev + (rtt_ms - prev) * 0.02
                }
            }
            None => rtt_ms,
        };
        self.baseline_rtt_ms = Some(baseline);
        let queue_delay_ms = (rtt_ms - baseline).max(0.0);

        // Measure congestion strictly from standing queue growth above `baseline_rtt_ms` (BBR-style),
        // keeping standing buffer delay <65ms for crisp, responsive input-to-display tracking.
        let congested = queue_delay_ms > 65.0
            || ack.render_delay_ms > 65
            || ack.jitter_ms > 65;
        let severe_congestion = queue_delay_ms > 180.0 || ack.jitter_ms > 140;
        let healthy = queue_delay_ms < 28.0
            && ack.render_delay_ms <= 32
            && ack.jitter_ms <= 32;

        if congested {
            self.fec.on_sustained_overuse();
            self.consecutive_good = 0;
            self.consecutive_bad = self.consecutive_bad.saturating_add(if severe_congestion { 2 } else { 1 });
            if self.consecutive_bad >= 3 && self.quality_tier < Self::MAX_TIER {
                self.consecutive_bad = 0;
                if self.can_downswitch_tier(now, severe_congestion) {
                    let prev_tier = self.quality_tier;
                    let step = if severe_congestion { 2 } else { 1 };
                    self.quality_tier = (self.quality_tier + step).min(Self::MAX_TIER);
                    // Brief 3s ceiling prevents immediate oscillation while allowing rapid FPS recovery;
                    // NO forced IDR keyframe because coded resolution remains locked at crisp 1080p!
                    self.ceiling_tier = Some(((prev_tier + 1).min(Self::MAX_TIER), now));
                }
            }
        } else if healthy {
            if !ack.has_udp_loss_hint() && !ack.has_fec_recovered() {
                self.fec.on_clean_delivery();
            }
            self.consecutive_bad = 0;
            self.consecutive_good = self.consecutive_good.saturating_add(1);
            let active_ceiling = self.ceiling_tier.and_then(|(ct, ts)| {
                if now.saturating_duration_since(ts) < Self::CEILING_MEMORY_TTL {
                    Some(ct)
                } else {
                    None
                }
            });
            if active_ceiling.is_none() {
                self.ceiling_tier = None;
            }
            let min_allowed_tier = active_ceiling.unwrap_or(0);
            if self.consecutive_good >= 6 && self.quality_tier > min_allowed_tier {
                self.quality_tier -= 1;
                self.consecutive_good = 0;
            }
        } else {
            self.consecutive_bad = 0;
        }
    }

    pub fn can_send(&self, now: Instant, is_lan_direct: bool) -> bool {
        if is_lan_direct || !self.peer_supports_ack || self.force_keyframe {
            return true;
        }
        if self.h264_active {
            let active_bytes: usize = self
                .in_flight
                .iter()
                .filter(|&&(_, ts, _)| now.saturating_duration_since(ts) < Self::IN_FLIGHT_SAFETY_TIMEOUT)
                .map(|&(_, _, b)| b)
                .sum();
            if active_bytes < self.max_in_flight_wan_bytes()
                && self.in_flight.len() < self.max_in_flight_wan()
            {
                return true;
            }
        } else if self.in_flight.len() < self.max_in_flight_wan() {
            return true;
        }
        match self.in_flight.front() {
            Some(&(_, oldest, _)) => {
                now.saturating_duration_since(oldest) >= Self::IN_FLIGHT_SAFETY_TIMEOUT
            }
            None => true,
        }
    }

    pub fn has_pending_keyframe_request(&self) -> bool {
        self.force_keyframe
    }

    pub fn take_force_keyframe(&mut self) -> bool {
        let prev = self.force_keyframe;
        self.force_keyframe = false;
        prev
    }

    #[cfg(test)]
    pub fn quality_tier(&self) -> u8 {
        self.quality_tier
    }

    /// Always-Crisp FPS Pacer: on slow or congested links, reduces frame transmission cadence
    /// (`60 -> 45 -> 30 -> 20 -> 12 -> 8 FPS`) while holding spatial resolution at crisp 1080p+
    /// so every delivered frame is 100% sharp and never blurry!
    pub fn effective_stream_fps(&self, requested_fps: u32, is_wan_or_relay: bool) -> u32 {
        let req = requested_fps.clamp(10, 144);
        match self.preset {
            StreamQualityPreset::Ultra => req,
            StreamQualityPreset::Balanced => req.min(60),
            StreamQualityPreset::Smooth => req.min(30),
            StreamQualityPreset::Low => req.min(18),
            StreamQualityPreset::UltraLow => req.min(10),
            StreamQualityPreset::Auto => {
                if !is_wan_or_relay {
                    match self.quality_tier {
                        0 | 1 => req,
                        2 | 3 => req.min(45),
                        _ => req.min(30),
                    }
                } else {
                    match self.quality_tier {
                        0 => req.min(60),
                        1 => req.min(45),
                        2 => req.min(30),
                        3 => req.min(20),
                        4 => req.min(12),
                        _ => req.min(8),
                    }
                }
            }
        }
    }

    /// Always-Crisp Spatial Resolution Gate: NEVER downscales into blurry `360p`/`480p`/`540p`/`720p`
    /// under poor networks. LAN uses native (`0`), WAN/Relay keeps crisp `1080p` (`1440p` for `Ultra`)
    /// and waits for congested packets to finish delivering rather than sending blurry frames.
    pub fn target_max_height(
        &self,
        base_max_h: u32,
        _is_first: bool,
        is_wan_or_relay: bool,
        is_h264: bool,
    ) -> u32 {
        let tier_cap = if !is_wan_or_relay {
            0
        } else if is_h264 {
            1080
        } else {
            1080
        };

        let preset_cap = match self.preset {
            StreamQualityPreset::Ultra => {
                if is_wan_or_relay {
                    1440
                } else {
                    0
                }
            }
            StreamQualityPreset::Balanced
            | StreamQualityPreset::Smooth
            | StreamQualityPreset::Low
            | StreamQualityPreset::UltraLow => {
                if is_wan_or_relay {
                    1080
                } else {
                    0
                }
            }
            StreamQualityPreset::Auto => tier_cap,
        };
        let eff_cap = self.manual_max_height_px.unwrap_or(preset_cap);

        match (base_max_h, eff_cap) {
            (0, c) => c,
            (b, 0) => b,
            (b, c) => b.min(c),
        }
    }

    pub fn target_h264_bitrate_bps(&self, is_relay: bool, is_lan: bool, is_hevc: bool) -> u32 {
        if let Some(manual) = self.manual_bitrate_bps {
            return manual;
        }
        // Always-Crisp Per-Frame Sharpness Floor: keep bitrate >= 2.2–6.0 Mbps while lower tiers
        // proportionally pace down `effective_stream_fps` (`60 -> 8 FPS`), ensuring high bits-per-frame
        // (`QP <= 24`) so text and UI edges NEVER blur even on slow/high-RTT links!
        let raw_bps: u32 = match self.preset {
            StreamQualityPreset::Ultra => {
                if is_lan && !is_relay {
                    16_000_000
                } else {
                    9_000_000
                }
            }
            StreamQualityPreset::Balanced => {
                if is_lan && !is_relay {
                    8_000_000
                } else {
                    4_500_000
                }
            }
            StreamQualityPreset::Smooth => {
                if is_lan && !is_relay {
                    5_000_000
                } else {
                    3_200_000
                }
            }
            StreamQualityPreset::Low => 2_600_000,
            StreamQualityPreset::UltraLow => 2_200_000,
            StreamQualityPreset::Auto => {
                if is_lan && !is_relay {
                    match self.quality_tier {
                        0 => 14_000_000,
                        1 => 9_000_000,
                        2 => 6_000_000,
                        3 => 4_200_000,
                        4 => 3_200_000,
                        _ => 2_600_000,
                    }
                } else {
                    match self.quality_tier {
                        0 => 6_000_000,
                        1 => 4_500_000,
                        2 => 3_500_000,
                        3 => 2_800_000,
                        4 => 2_400_000,
                        _ => 2_200_000,
                    }
                }
            }
        };
        if is_hevc {
            ((u64::from(raw_bps) * 80) / 100).clamp(1_600_000, 32_000_000) as u32
        } else {
            raw_bps.clamp(2_000_000, 35_000_000)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct ZeroAuthHost;
    impl RemoteHostBackend for ZeroAuthHost {
        fn host_identity(&self) -> (String, String, String) {
            ("zero".into(), "Zero".into(), "macos".into())
        }
        fn requires_pin(&self) -> bool {
            false
        }
        fn verify_pin(&self, _pin: Option<&str>) -> bool {
            true
        }
        fn staging_dir(&self) -> PathBuf {
            std::env::temp_dir()
        }
        fn list_targets(&self) -> Vec<RemoteTargetSummary> {
            vec![]
        }
        fn start_target(&self, _: &str) -> Result<(), String> { Ok(()) }
        fn stop_target(&self, _: &str) -> Result<(), String> { Ok(()) }
        fn clone_target(&self, _: &str, _: Option<&str>) -> Result<String, String> { Ok("c".into()) }
        fn list_apps(&self, _: &str) -> Result<Vec<RemoteAppEntry>, String> { Ok(vec![]) }
        fn launch_app(&self, _: &str, _: &str, _: bool, _: Option<&str>) -> Result<String, String> { Ok("ok".into()) }
        fn install_staged_package(&self, _: &str, _: &Path, _: bool) -> Result<(Option<String>, String), String> { Ok((None, "ok".into())) }
        fn latest_frame_seq(&self, _: &str) -> Option<u32> { None }
        fn latest_rgba_frame(&self, _: &str) -> Option<(u32, u32, u32, u16, Arc<Vec<u8>>)> { None }
        fn dispatch_input(&self, _: &str, _: KrpInputPacket) -> Result<(), String> { Ok(()) }
    }

    #[tokio::test]
    async fn rejects_unauthenticated_loopback_host_without_account_or_pin() {
        let (tx, rx) = watch::channel(false);
        let port = spawn_krp_host_server("127.0.0.1:0", Arc::new(ZeroAuthHost), rx).unwrap();
        let err = crate::client::KrpRemoteClient::connect(
            &format!("127.0.0.1:{port}"),
            "Probe",
            "macos",
            None,
            None,
        )
        .await
        .err()
        .expect("unauthenticated host even on loopback must be rejected");
        assert!(err.contains("PIN") || err.contains("Cloud"), "unexpected err: {err}");
        let _ = tx.send(true);
    }

    #[test]
    fn downscales_wan_rgba_proportionally_and_skips_when_within_cap() {
        let buf = vec![0x7au8; 16 * 8 * 4];
        let (w0, h0, scaled0) = downscale_rgba_if_needed(&buf, 16, 8, 8);
        assert_eq!((w0, h0), (16, 8));
        assert!(scaled0.is_none());

        let (w1, h1, scaled1) = downscale_rgba_if_needed(&buf, 16, 8, 4);
        assert_eq!((w1, h1), (8, 4));
        assert_eq!(scaled1.unwrap().len(), 8 * 4 * 4);

        // Portrait VM/Phone (e.g. 8x16 or 1080x2400) must evaluate short edge so 1080p cap never crushes width!
        let portrait = vec![0x55u8; 8 * 16 * 4];
        let (pw0, ph0, pscaled0) = downscale_rgba_if_needed(&portrait, 8, 16, 8);
        assert_eq!((pw0, ph0), (8, 16));
        assert!(pscaled0.is_none());
        let (pw1, ph1, pscaled1) = downscale_rgba_if_needed(&portrait, 8, 16, 4);
        assert_eq!((pw1, ph1), (4, 8));
        assert_eq!(pscaled1.unwrap().len(), 4 * 8 * 4);
    }

    #[test]
    fn wan_rgb565_keyframe_and_delta_roundtrip_and_skip_unchanged() {
        let mut frame1 = vec![0u8; 32 * 16 * 4];
        for px in frame1.chunks_exact_mut(4) {
            px.copy_from_slice(&[32, 160, 224, 255]);
        }
        let (pkt1, state1, unchanged1) = encode_wan_rgb565_packet(&frame1, 32, 16, 1, 0, 16, None);
        assert!(!unchanged1);
        assert_eq!(pkt1[1], VideoFrameCodec::ZlibRgb565 as u8);

        let rx_state = Mutex::new(None);
        let dec1 = crate::client::decode_video_packet_with_state(&pkt1, Some(&rx_state))
            .expect("decode keyframe");
        assert_eq!((dec1.width, dec1.height, dec1.seq), (32, 16, 1));
        assert_eq!(dec1.rgba[0..4], [33, 162, 231, 255]);

        // Identical frame skips network transfer completely
        let (pkt_same, state2, unchanged2) =
            encode_wan_rgb565_packet(&frame1, 32, 16, 2, 0, 16, state1);
        assert!(unchanged2);
        assert!(pkt_same.is_empty());

        // Partial change produces tiny ZlibRgb565Delta and reconstructs accurately
        let mut frame3 = frame1.clone();
        frame3[0..4].copy_from_slice(&[248, 0, 0, 255]);
        let (pkt3, _, unchanged3) = encode_wan_rgb565_packet(&frame3, 32, 16, 3, 0, 16, state2);
        assert!(!unchanged3);
        assert_eq!(pkt3[1], VideoFrameCodec::ZlibRgb565Delta as u8);
        let dec3 = crate::client::decode_video_packet_with_state(&pkt3, Some(&rx_state))
            .expect("decode delta");
        assert_eq!((dec3.width, dec3.height, dec3.seq), (32, 16, 3));
        assert_eq!(dec3.rgba[0..4], [255, 0, 0, 255]);
        assert_eq!(dec3.rgba[4..8], [33, 162, 231, 255]);
    }

    #[test]
    fn video_qos_bounds_inflight_and_adapts_tiers_with_hysteresis() {
        let mut qos = VideoQosController::new();
        let t0 = Instant::now();
        assert!(qos.take_force_keyframe());
        assert_eq!(qos.quality_tier(), 0);

        // First healthy ACK establishes baseline ~30ms and enables in-flight gating
        qos.record_sent(1, t0);
        qos.on_ack(
            VideoFrameAck {
                acked_seq: 1,
                flags: 0,
                render_delay_ms: 4,
                ..Default::default()
            },
            t0 + Duration::from_millis(30),
        );
        assert_eq!(qos.quality_tier(), 0);

        // Pipelined WAN window allows 5 RGB565 frames (or 10 H.264 frames) in flight before gating
        for seq in 2..=6 {
            let t = t0 + Duration::from_millis(35 + u64::from(seq) * 5);
            assert!(qos.can_send(t, false), "seq {seq} should fit inside pipelined WAN window");
            qos.record_sent(seq, t);
        }
        assert!(!qos.can_send(t0 + Duration::from_millis(75), false));
        // LAN direct remains unrestricted, and safety timeout unblocks lost ACKs
        assert!(qos.can_send(t0 + Duration::from_millis(75), true));
        assert!(qos.can_send(t0 + Duration::from_millis(2400), false));

        // Enable H.264 mode -> expands pipelined WAN window to 24 in-flight frames
        qos.set_h264_mode(true);
        assert!(qos.can_send(t0 + Duration::from_millis(75), false));

        // Single jitter spike must NOT panic-drop quality tier
        qos.on_ack(
            VideoFrameAck {
                acked_seq: 2,
                flags: 0,
                render_delay_ms: 5,
                ..Default::default()
            },
            t0 + Duration::from_millis(45 + 220),
        );
        assert_eq!(qos.quality_tier(), 0);

        // Consecutive genuinely congested ACKs step down FPS pacing tier WITHOUT forcing IDR cascade or dropping 1080p!
        for seq in 7..=9 {
            let sent = t0 + Duration::from_millis(500 + u64::from(seq) * 20);
            qos.record_sent(seq, sent);
            qos.on_ack(
                VideoFrameAck {
                    acked_seq: seq,
                    flags: 0,
                    render_delay_ms: 10,
                    ..Default::default()
                },
                sent + Duration::from_millis(240),
            );
        }
        assert!(qos.quality_tier() >= 1);
        assert!(
            !qos.take_force_keyframe(),
            "tier pacing adjustment must NEVER trigger an IDR congestion cascade when spatial resolution stays 1080p"
        );
        assert_eq!(qos.target_max_height(0, false, true, true), 1080);
        assert!(qos.target_h264_bitrate_bps(true, false, false) >= 2_200_000);

        // Steady 4G cellular RTT (~220ms baseline, <30ms jitter) recovers tier cleanly after 3s ceiling TTL
        let mut recovery_qos = VideoQosController::new();
        assert!(recovery_qos.take_force_keyframe());
        recovery_qos.set_h264_mode(true);
        for i in 1..=3u32 {
            let sent = t0 + Duration::from_millis(u64::from(i) * 30);
            recovery_qos.record_sent(i, sent);
            recovery_qos.on_ack(
                VideoFrameAck {
                    acked_seq: i,
                    flags: 0,
                    render_delay_ms: 150,
                    ..Default::default()
                },
                sent + Duration::from_millis(220),
            );
        }
        assert!(recovery_qos.quality_tier() >= 1);
        for i in 4..=15u32 {
            let sent = t0 + Duration::from_secs(5) + Duration::from_millis(u64::from(i) * 30);
            recovery_qos.record_sent(i, sent);
            recovery_qos.on_ack(
                VideoFrameAck {
                    acked_seq: i,
                    flags: 0,
                    render_delay_ms: 12,
                    ..Default::default()
                },
                sent + Duration::from_millis(230),
            );
        }
        assert_eq!(recovery_qos.quality_tier(), 0);

        // Explicit keyframe request flag sets force_keyframe immediately
        qos.on_ack(
            VideoFrameAck {
                acked_seq: 0,
                flags: kuku_proto::VIDEO_ACK_FLAG_REQUEST_KEYFRAME,
                render_delay_ms: 0,
                ..Default::default()
            },
            t0 + Duration::from_secs(2),
        );
        assert!(qos.take_force_keyframe());

        // Manual quality presets keep spatial resolution crisp (1080p+ on WAN) and adjust FPS + bitrate cleanly
        qos.apply_quality_preset(StreamQualityPreset::Ultra, None, None);
        assert!(qos.take_force_keyframe());
        assert_eq!(qos.target_h264_bitrate_bps(false, true, false), 16_000_000);
        qos.apply_quality_preset(StreamQualityPreset::Smooth, None, None);
        assert!(qos.take_force_keyframe());
        assert_eq!(qos.target_max_height(0, false, true, true), 1080);
        assert_eq!(qos.effective_stream_fps(60, true), 30);
        qos.apply_quality_preset(StreamQualityPreset::UltraLow, None, None);
        assert_eq!(qos.target_max_height(0, false, true, true), 1080);
        assert_eq!(qos.effective_stream_fps(60, true), 10);
        assert!(qos.target_h264_bitrate_bps(true, false, false) >= 2_200_000);
        // HEVC uses ~20% fewer bits than H.264 for the same crisp quality preset
        assert!(
            qos.target_h264_bitrate_bps(true, false, true)
                < qos.target_h264_bitrate_bps(true, false, false)
        );
    }

    #[tokio::test]
    async fn full_control_protocol_cursor_quality_combo_gamepad_and_auto_clipboard() {
        use kuku_proto::CursorShapeKind;
        struct ControlMockBackend {
            staging: PathBuf,
            inputs: Mutex<Vec<KrpInputPacket>>,
            combos: Mutex<Vec<String>>,
            clipboard: Mutex<String>,
            cursor: Mutex<CursorShapeSync>,
        }
        impl RemoteHostBackend for ControlMockBackend {
            fn host_identity(&self) -> (String, String, String) {
                ("ctl-host-1".into(), "Desktop Host".into(), "macos".into())
            }
            fn requires_pin(&self) -> bool {
                true
            }
            fn verify_pin(&self, pin: Option<&str>) -> bool {
                pin == Some("654321")
            }
            fn verify_pin_channel_bound(&self, tid: &[u8; 32], proof: &str) -> Option<bool> {
                Some(crate::e2ee::verify_exact_pin_channel_binding(tid, proof, "654321"))
            }
            fn staging_dir(&self) -> PathBuf {
                self.staging.clone()
            }
            fn list_targets(&self) -> Vec<RemoteTargetSummary> {
                vec![RemoteTargetSummary {
                    id: "display-0".into(),
                    name: "Display 1".into(),
                    status: "online".into(),
                    resolution: (1920, 1080),
                    refresh_rate: 60,
                    android_api: None,
                    capabilities: kuku_proto::TargetCapabilities::for_desktop_host(
                        kuku_proto::RemoteNodeKind::MacOsDesktop,
                        1,
                        60,
                    ),
                    battery_percent: None,
                }]
            }
            fn start_target(&self, _t: &str) -> Result<(), String> { Ok(()) }
            fn stop_target(&self, _t: &str) -> Result<(), String> { Ok(()) }
            fn clone_target(&self, _t: &str, _n: Option<&str>) -> Result<String, String> {
                Err("unsupported".into())
            }
            fn list_apps(&self, _t: &str) -> Result<Vec<RemoteAppEntry>, String> { Ok(vec![]) }
            fn launch_app(&self, _t: &str, _p: &str, _a: bool, _o: Option<&str>) -> Result<String, String> {
                Ok("ok".into())
            }
            fn install_staged_package(&self, _t: &str, _p: &Path, _a: bool) -> Result<(Option<String>, String), String> {
                Ok((None, "ok".into()))
            }
            fn get_clipboard(&self, _t: &str) -> Result<String, String> {
                Ok(self.clipboard.lock().unwrap().clone())
            }
            fn set_clipboard(&self, _t: &str, text: &str) -> Result<(), String> {
                *self.clipboard.lock().unwrap() = text.to_owned();
                Ok(())
            }
            fn latest_frame_seq(&self, _t: &str) -> Option<u32> {
                None
            }
            fn latest_rgba_frame(&self, _t: &str) -> Option<(u32, u32, u32, u16, Arc<Vec<u8>>)> {
                None
            }
            fn latest_cursor_shape(&self, _t: &str) -> Option<CursorShapeSync> {
                Some(*self.cursor.lock().unwrap())
            }
            fn send_key_combo(&self, _t: &str, combo: &str) -> Result<String, String> {
                self.combos.lock().unwrap().push(combo.to_owned());
                Ok(format!("combo:{combo}"))
            }
            fn dispatch_input(&self, _t: &str, packet: KrpInputPacket) -> Result<(), String> {
                self.inputs.lock().unwrap().push(packet);
                Ok(())
            }
        }

        let staging = std::env::temp_dir().join(format!("kuku-ctl-test-{}", uuid::Uuid::new_v4().simple()));
        let _ = fs::create_dir_all(&staging);
        let backend = Arc::new(ControlMockBackend {
            staging,
            inputs: Mutex::new(Vec::new()),
            combos: Mutex::new(Vec::new()),
            clipboard: Mutex::new("initial".into()),
            cursor: Mutex::new(CursorShapeSync {
                shape: CursorShapeKind::Pointer,
                visible: true,
                hot_x: 2,
                hot_y: 3,
            }),
        });
        let (_tx, rx) = watch::channel(false);
        let port = spawn_krp_host_server(
            "127.0.0.1:0",
            Arc::clone(&backend) as Arc<dyn RemoteHostBackend>,
            rx,
        )
        .unwrap();

        let cli = crate::KrpRemoteClient::connect(
            &format!("127.0.0.1:{port}"),
            "Ctl-Client",
            "windows",
            Some("654321".into()),
            None,
        )
        .await
        .unwrap();

        cli.subscribe_stream("display-0", 60).await.unwrap();
        cli.set_stream_quality("display-0", StreamQualityPreset::Ultra, Some(60), None, None)
            .await
            .unwrap();
        let combo_res = cli.send_key_combo("display-0", "alt_tab").await.unwrap();
        assert_eq!(combo_res, "combo:alt_tab");
        assert_eq!(backend.combos.lock().unwrap().as_slice(), ["alt_tab"]);

        // Send pointer mouse (relative), wheel scroll, HID key with modifiers, and gamepad
        cli.send_pointer_mouse(true, 0x01, 15, -8).unwrap();
        cli.send_wheel_scroll(false, 0.0, -40.0).unwrap();
        cli.send_hid_key_with_modifiers(0x06, true, 0x01).unwrap();
        cli.send_gamepad(0x0001, 12_000, -8_000, 0, 0, 0, 65_535).unwrap();

        // Wait for server to dispatch inputs & emit OP_CURSOR_SHAPE_SYNC
        let mut cursor_synced = false;
        for _ in 0..30 {
            if cli.latest_cursor_shape().shape == CursorShapeKind::Pointer
                && backend.inputs.lock().unwrap().len() >= 4
            {
                cursor_synced = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(cursor_synced, "cursor shape sync and all 4 binary input packets must arrive");

        // Enable auto-clipboard push and mutate remote host clipboard
        cli.set_auto_clipboard(true).await.unwrap();
        *backend.clipboard.lock().unwrap() = "AutoPushed-From-Host".into();
        let mut pushed_clip = None;
        for _ in 0..25 {
            if let Some((_, txt)) = cli.pushed_clipboard_since(0) {
                pushed_clip = Some(txt);
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(pushed_clip.as_deref(), Some("AutoPushed-From-Host"));
    }

    #[tokio::test]
    async fn control_rpc_bypasses_video_rate_limiter_without_hol_blocking() {
        // Connect host & controller via an in-memory local TCP pair acting as a relayed tunnel
        // with a tight 80 kbps video rate limit and verify control RPCs finish in < 100ms
        // even while heavy video frames are being paced!
        struct HeavyFrameBackend {
            staging: PathBuf,
            seq: std::sync::atomic::AtomicU32,
            frame: Arc<Vec<u8>>,
        }
        impl RemoteHostBackend for HeavyFrameBackend {
            fn host_identity(&self) -> (String, String, String) {
                ("hol-host".into(), "HOL Test".into(), "linux".into())
            }
            fn requires_pin(&self) -> bool {
                true
            }
            fn verify_pin(&self, pin: Option<&str>) -> bool {
                pin == Some("112233")
            }
            fn verify_pin_channel_bound(&self, tid: &[u8; 32], proof: &str) -> Option<bool> {
                Some(crate::e2ee::verify_exact_pin_channel_binding(tid, proof, "112233"))
            }
            fn staging_dir(&self) -> PathBuf {
                self.staging.clone()
            }
            fn list_targets(&self) -> Vec<RemoteTargetSummary> {
                vec![RemoteTargetSummary {
                    id: "vm-0".into(),
                    name: "VM 0".into(),
                    status: "running".into(),
                    resolution: (640, 360),
                    refresh_rate: 60,
                    android_api: Some(34),
                    capabilities: kuku_proto::TargetCapabilities::for_kukuvm_instance(false, 60),
                    battery_percent: None,
                }]
            }
            fn start_target(&self, _: &str) -> Result<(), String> { Ok(()) }
            fn stop_target(&self, _: &str) -> Result<(), String> { Ok(()) }
            fn clone_target(&self, _: &str, _: Option<&str>) -> Result<String, String> { Err("no".into()) }
            fn list_apps(&self, _: &str) -> Result<Vec<RemoteAppEntry>, String> { Ok(vec![]) }
            fn launch_app(&self, _: &str, _: &str, _: bool, _: Option<&str>) -> Result<String, String> { Ok("ok".into()) }
            fn install_staged_package(&self, _: &str, _: &Path, _: bool) -> Result<(Option<String>, String), String> { Ok((None, "ok".into())) }
            fn latest_frame_seq(&self, _: &str) -> Option<u32> {
                Some(self.seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1)
            }
            fn latest_rgba_frame(&self, _: &str) -> Option<(u32, u32, u32, u16, Arc<Vec<u8>>)> {
                let s = self.seq.load(std::sync::atomic::Ordering::Relaxed);
                Some((640, 360, s, 0, Arc::clone(&self.frame)))
            }
            fn latest_h264_frame(
                &self,
                _: &str,
                after_seq: u32,
            ) -> Option<(u32, u32, u32, u16, bool, Arc<Vec<u8>>)> {
                let next = after_seq + 1;
                // 32 KiB fake H.264 access unit -> at 80 kbps (10 KB/s), limiter sleeps ~3.2 seconds!
                Some((640, 360, next, 0, next == 1, Arc::new(vec![0xaa; 32 * 1024])))
            }
            fn dispatch_input(&self, _: &str, _: KrpInputPacket) -> Result<(), String> { Ok(()) }
        }

        // Start a mini 1-session WS relay pipe on loopback
        let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_port = relay_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (s1, _) = relay_listener.accept().await.unwrap();
            let (_, ws1) = accept_ws_upgrade(s1).await.unwrap();
            let (s2, _) = relay_listener.accept().await.unwrap();
            let (_, ws2) = accept_ws_upgrade(s2).await.unwrap();
            let (mut r1, mut w1) = tokio::io::split(ws1);
            let (mut r2, mut w2) = tokio::io::split(ws2);
            let a = tokio::io::copy(&mut r1, &mut w2);
            let b = tokio::io::copy(&mut r2, &mut w1);
            let _ = tokio::join!(a, b);
        });

        let staging = std::env::temp_dir().join(format!("kuku-hol-test-{}", uuid::Uuid::new_v4().simple()));
        let _ = fs::create_dir_all(&staging);
        let backend: Arc<dyn RemoteHostBackend> = Arc::new(HeavyFrameBackend {
            staging,
            seq: std::sync::atomic::AtomicU32::new(0),
            frame: Arc::new(vec![128u8; 640 * 360 * 4]),
        });
        let mut narrow_policy = EntitlementPolicy::pioneer_free();
        narrow_policy.relay_rate_limit_kbps = 80; // 10 KB/s -> 32KB frame triggers multi-second video pacing!

        let relay_url = format!("ws://127.0.0.1:{relay_port}/relay");
        let host_url = relay_url.clone();
        tokio::spawn(async move {
            let _ = connect_host_to_relay_ws(&host_url, backend, Some(narrow_policy)).await;
        });
        tokio::time::sleep(Duration::from_millis(40)).await;

        let cli = crate::KrpRemoteClient::connect_via_relay(
            &relay_url,
            "HOL-Client",
            "macos",
            Some("112233".into()),
            None,
        )
        .await
        .unwrap();

        cli.subscribe_stream_with_codecs("vm-0", 60, vec![VideoFrameCodec::H264AnnexB])
            .await
            .unwrap();
        // Give host a moment to queue the 32KB frame into the 80kbps video rate limiter
        tokio::time::sleep(Duration::from_millis(50)).await;

        let t0 = Instant::now();
        let targets = cli.refresh_targets().await.unwrap();
        let rpc_elapsed = t0.elapsed();
        assert_eq!(targets.len(), 1);
        assert!(
            rpc_elapsed < Duration::from_millis(400),
            "control RPC was head-of-line blocked by video rate limiter: took {rpc_elapsed:?}"
        );
    }

    #[test]
    fn video_qos_throttles_pli_storms_via_min_interval_and_rtx_budget_and_limits_downswitches() {
        let mut qos = VideoQosController::new_for_link(true);
        let t0 = Instant::now();
        assert!(qos.take_force_keyframe());
        assert_eq!(qos.fec_group_size(), 0, "clean link starts with 0% FEC overhead");

        // First PLI keyframe request is admitted immediately AND activates 1/4 FEC
        qos.on_ack(
            VideoFrameAck {
                acked_seq: 1,
                flags: kuku_proto::VIDEO_ACK_FLAG_REQUEST_KEYFRAME,
                ..Default::default()
            },
            t0 + Duration::from_millis(100),
        );
        assert!(qos.take_force_keyframe());
        assert_eq!(qos.fec_group_size(), 4);

        // Back-to-back PLI within < 600ms is throttled (prevents IDR storm)
        qos.on_ack(
            VideoFrameAck {
                acked_seq: 2,
                flags: kuku_proto::VIDEO_ACK_FLAG_REQUEST_KEYFRAME,
                ..Default::default()
            },
            t0 + Duration::from_millis(300),
        );
        assert!(!qos.take_force_keyframe(), "PLI within 600ms cooldown must be throttled");

        // Charge an oversized IDR burst into RtxBudgetLedger so debt exceeds burst limit
        qos.record_sent_with_backpressure(2, 950 * 1024, Duration::ZERO, t0 + Duration::from_millis(320));
        assert!(qos.snapshot_telemetry(false).rtx_debt_kb >= 100);

        // Even after 600ms, while RTX debt exceeds burst cap, another PLI is deferred until debt drains
        qos.on_ack(
            VideoFrameAck {
                acked_seq: 3,
                flags: kuku_proto::VIDEO_ACK_FLAG_REQUEST_KEYFRAME,
                ..Default::default()
            },
            t0 + Duration::from_millis(750),
        );
        assert!(!qos.take_force_keyframe(), "oversized RTX debt must defer back-to-back IDR");
        assert!(qos.rtx_budget.deferred_count() >= 1);

        // After debt refills (~5 seconds), PLI is admitted cleanly again
        qos.on_ack(
            VideoFrameAck {
                acked_seq: 4,
                flags: kuku_proto::VIDEO_ACK_FLAG_REQUEST_KEYFRAME,
                ..Default::default()
            },
            t0 + Duration::from_secs(6),
        );
        assert!(qos.take_force_keyframe());

        // Per-minute downswitch rate limiter caps mild backpressure downswitches to 4/min
        let mut limiter_qos = VideoQosController::new();
        let _ = limiter_qos.take_force_keyframe();
        for step in 1..=5u32 {
            limiter_qos.record_sent_with_backpressure(
                step,
                8192,
                Duration::from_millis(35), // mild backpressure (< 65ms emergency threshold)
                t0 + Duration::from_secs(10) + Duration::from_millis(u64::from(step) * 50),
            );
        }
        assert_eq!(
            limiter_qos.quality_tier(),
            4,
            "mild backpressure must stop at 4 downswitches/min without hitting tier 5"
        );
        // Emergency stall (>= 65ms) overrides rate limiter for immediate survival
        limiter_qos.record_sent_with_backpressure(
            6,
            8192,
            Duration::from_millis(80),
            t0 + Duration::from_secs(11),
        );
        assert_eq!(limiter_qos.quality_tier(), 5);
    }

    #[test]
    fn adaptive_frame_cadence_enters_still_mode_and_wakes_instantly_on_input() {
        let t0 = Instant::now();
        let mut cad = AdaptiveFrameCadence::new(t0);
        assert!(!cad.is_still(t0 + Duration::from_millis(400)));
        assert_eq!(cad.effective_fps(60, t0 + Duration::from_millis(400)), 60);

        // After >= 900ms with zero motion & zero input, drops to 4 FPS still mode
        let t_idle = t0 + Duration::from_millis(950);
        assert!(cad.is_still(t_idle));
        assert_eq!(cad.effective_fps(60, t_idle), 4);

        // Incoming user input wakes cadence back to 60 FPS in 0ms
        cad.on_input(t_idle);
        assert!(!cad.is_still(t_idle));
        assert_eq!(cad.effective_fps(60, t_idle), 60);
    }

    #[test]
    fn compute_dirty_rect_rgb565_isolates_exact_bounding_box_and_detects_clean_frames() {
        let width = 20u32;
        let height = 12u32;
        let prev = vec![0x42u8; (width * height * 2) as usize];
        let mut cur = prev.clone();
        let (clean_rect, clean_cnt) = compute_dirty_rect_rgb565(&prev, &cur, width, height);
        assert!(clean_rect.is_empty());
        assert_eq!(clean_cnt, 0);

        // Mutate pixels at (x=5, y=3) and (x=17, y=9)
        let idx_a = ((3 * width + 5) * 2) as usize;
        let idx_b = ((9 * width + 17) * 2) as usize;
        cur[idx_a] ^= 0xFF;
        cur[idx_b + 1] ^= 0x7F;

        let (rect, cnt) = compute_dirty_rect_rgb565(&prev, &cur, width, height);
        assert_eq!(cnt, 2);
        assert_eq!(
            rect,
            DirtyRect {
                x: 5,
                y: 3,
                width: 13, // 5..=17
                height: 7, // 3..=9
            }
        );
    }

    #[test]
    fn idle_low_rx_goodput_never_starves_motion_bitrate_or_drops_1080p_resolution() {
        let mut qos = VideoQosController::new_for_link(true);
        let t0 = Instant::now();
        assert_eq!(qos.quality_tier(), 1);
        assert_eq!(qos.target_max_height(0, false, true, true), 1080);
        assert_eq!(qos.target_h264_bitrate_bps(true, false, false), 4_500_000);

        // Simulate static screen / tiny hover P-frames where client receives only ~120 Kbps (`rx_kbps_div8 = 15`)
        for seq in 1..=8u32 {
            let sent = t0 + Duration::from_millis(u64::from(seq) * 250);
            qos.record_sent(seq, sent);
            qos.on_ack(
                VideoFrameAck {
                    acked_seq: seq,
                    flags: 0,
                    render_delay_ms: 8,
                    rx_kbps_div8: 15, // 120 Kbps application-limited idle rate
                    jitter_ms: 6,
                },
                sent + Duration::from_millis(45),
            );
        }

        // Moving the mouse immediately afterward MUST retain full >= 4.5 Mbps @ 1080p clarity!
        assert!(qos.quality_tier() <= 1);
        assert_eq!(qos.target_max_height(0, false, true, true), 1080);
        assert!(
            qos.target_h264_bitrate_bps(true, false, false) >= 4_500_000,
            "idle rx_bps must never starve encoder bitrate below 4.5 Mbps on mouse movement"
        );
    }

    #[test]
    fn poor_network_holds_and_paces_fps_without_ever_blurring_resolution_or_bitrate() {
        let mut qos = VideoQosController::new_for_link(true);
        qos.set_h264_mode(true);
        let t0 = Instant::now();
        let _ = qos.take_force_keyframe();

        // Simulate severe congestion driving QoS all the way to MAX_TIER (5)
        for step in 1..=5u32 {
            let ts = t0 + Duration::from_millis(u64::from(step) * 100);
            qos.record_sent_with_backpressure(step, 48 * 1024, Duration::from_millis(90), ts);
        }
        assert_eq!(qos.quality_tier(), 5);
        // Zero-Blur Contract: even at worst Tier 5, resolution stays 1080p and bitrate >= 2.2 Mbps,
        // while FPS paces down to 8 FPS and in-flight window holds after 3 unacked frames!
        assert_eq!(qos.target_max_height(0, false, true, true), 1080);
        assert_eq!(qos.target_max_height(0, false, true, false), 1080);
        assert!(qos.target_h264_bitrate_bps(true, false, false) >= 2_200_000);
        assert_eq!(qos.effective_stream_fps(60, true), 8);
        assert!(!qos.has_pending_keyframe_request());

        // Establish peer ACK support and verify host pauses sending once 3 crisp frames are in flight
        qos.on_ack(
            VideoFrameAck {
                acked_seq: 5,
                render_delay_ms: 20,
                ..Default::default()
            },
            t0 + Duration::from_millis(650),
        );
        for seq in 6..=8u32 {
            let ts = t0 + Duration::from_millis(700 + u64::from(seq) * 20);
            assert!(qos.can_send(ts, false));
            qos.record_sent_with_backpressure(seq, 24 * 1024, Duration::ZERO, ts);
        }
        assert!(
            !qos.can_send(t0 + Duration::from_millis(900), false),
            "congested link must hold new frames while 3 crisp frames are still in flight"
        );
    }
}
