//! KRP v1 Host Server (`KrpHostServer` + `RemoteHostBackend` trait, `docs/08` §5 & §6.1).
//!
//! Demand-driven design:
//! - When 0 remote clients subscribe to `target_id`, zero frames are compressed or cloned (`0%` overhead).
//! - Chunked `.apk`/`.apks` uploads check `staging_dir/<sha256>.pkg` upfront for instant SHA-256 deduplication.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use flate2::Compression;
use flate2::write::ZlibEncoder;
use kuku_apk::sha256_hex;
use kuku_proto::{
    EntitlementPolicy, KRP_PROTOCOL_VERSION, KrpInputPacket, KrpRpcMessage, KrpRpcRequest,
    RemoteAppEntry, RemoteTargetSummary, VideoFrameCodec, VideoFrameHeader,
};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::ws::{
    WsFrame, accept_ws_upgrade, base64_decode, client_ws_connect, is_private_lan_ip,
    try_pop_ws_frame, write_ws_frame,
};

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
    fn dispatch_input(&self, target_id: &str, packet: KrpInputPacket) -> Result<(), String>;
}

struct InFlightUpload {
    target_id: String,
    file_name: String,
    expected_sha256: String,
    total_bytes: u64,
    received_bytes: u64,
    auto_launch: bool,
    temp_path: PathBuf,
    final_path: PathBuf,
    dedup_ready: bool,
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
    let port = std_listener
        .local_addr()
        .map_err(|err| format!("local_addr error: {err}"))?
        .port();
    std_listener
        .set_nonblocking(true)
        .map_err(|err| format!("set_nonblocking error: {err}"))?;

    crate::spawn_detached("kuku-krp-server", async move {
        let Ok(listener) = TcpListener::from_std(std_listener) else {
            return;
        };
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
                        let is_lan = peer_addr.ip().is_loopback() || is_private_lan_ip(&peer_addr.ip());
                        tokio::spawn(async move {
                            let _ = handle_krp_connection(stream, backend_clone, is_lan).await;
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
) -> std::io::Result<()> {
    let (_path, raw_stream) = accept_ws_upgrade(stream).await?;
    serve_krp_ws_stream(raw_stream, Vec::with_capacity(16 * 1024), false, backend, is_lan, None).await
}

/// Dials an outbound KRP host session over a `KuKu Cloud` relay tunnel (`docs/08` §5.1 Tier 2).
/// Runs the exact same `RemoteHostBackend` loop without opening any router ports on the host.
pub async fn connect_host_to_relay_ws(
    relay_ws_url: &str,
    backend: Arc<dyn RemoteHostBackend>,
    policy_override: Option<EntitlementPolicy>,
) -> Result<(), String> {
    let (stream, leftover) = client_ws_connect(relay_ws_url, "/")
        .await
        .map_err(|e| format!("failed to dial relay tunnel: {e}"))?;
    serve_krp_ws_stream(stream, leftover, true, backend, false, policy_override)
        .await
        .map_err(|e| format!("relay KRP session ended: {e}"))
}

async fn serve_krp_ws_stream(
    raw_stream: TcpStream,
    mut rx_buf: Vec<u8>,
    mask_outbound: bool,
    backend: Arc<dyn RemoteHostBackend>,
    is_lan: bool,
    policy_override: Option<EntitlementPolicy>,
) -> std::io::Result<()> {
    let (mut reader, mut writer) = raw_stream.into_split();
    let mut chunk = [0u8; 8192];

    let host_bound_uid = backend.bound_account_user_id();
    let mut authenticated = host_bound_uid.is_none() && !backend.requires_pin();
    let mut subscribed_target: Option<String> = None;
    let mut frame_interval = Duration::from_millis(16);
    let mut last_sent_seq: u32 = 0;
    let mut uploads: HashMap<String, InFlightUpload> = HashMap::new();
    let mut relay_limiter = if mask_outbound && !is_lan {
        policy_override
            .as_ref()
            .filter(|p| p.relay_rate_limit_kbps > 0)
            .map(|p| crate::cloud::RelayRateLimiter::from_kbps(p.relay_rate_limit_kbps))
    } else {
        None
    };

    loop {
        while let Some(frame) = try_pop_ws_frame(&mut rx_buf)? {
            match frame {
                WsFrame::Close => {
                    let _ = write_ws_frame(&mut writer, 0x8, &[], mask_outbound).await;
                    return Ok(());
                }
                WsFrame::Ping(p) => {
                    write_ws_frame(&mut writer, 0xA, &p, mask_outbound).await?;
                }
                WsFrame::Pong(_) => {}
                WsFrame::Binary(bin) => {
                    if authenticated {
                        if let Some(ref tid) = subscribed_target {
                            if let Ok(pkt) = KrpInputPacket::decode(&bin) {
                                let _ = backend.dispatch_input(tid, pkt);
                            }
                        }
                    }
                }
                WsFrame::Text(txt) => {
                    let resp_list = handle_rpc_text(
                        &txt,
                        &backend,
                        is_lan,
                        policy_override.as_ref(),
                        &mut authenticated,
                        &mut subscribed_target,
                        &mut frame_interval,
                        &mut last_sent_seq,
                        &mut uploads,
                    )
                    .await;
                    for msg in resp_list {
                        if let Ok(json) = serde_json::to_string(&msg) {
                            write_ws_frame(&mut writer, 0x1, json.as_bytes(), mask_outbound).await?;
                        }
                    }
                }
            }
        }

        if authenticated {
            if let Some(ref tid) = subscribed_target {
                if let Some(seq) = backend.latest_frame_seq(tid) {
                    if seq != last_sent_seq {
                        if let Some((w, h, s, rot, rgba)) = backend.latest_rgba_frame(tid) {
                            let max_h = if !is_lan {
                                policy_override
                                    .as_ref()
                                    .map(|p| p.max_wan_height_px)
                                    .unwrap_or(0)
                            } else {
                                0
                            };
                            let encoded = tokio::task::spawn_blocking(move || {
                                encode_video_frame_packet(&rgba, w, h, s, rot, max_h)
                            })
                            .await
                            .unwrap_or_default();
                            if !encoded.is_empty() {
                                if let Some(ref mut lim) = relay_limiter {
                                    let delay = lim.consume(encoded.len());
                                    if !delay.is_zero() {
                                        tokio::time::sleep(delay).await;
                                    }
                                }
                                write_ws_frame(&mut writer, 0x2, &encoded, mask_outbound).await?;
                                last_sent_seq = s;
                            }
                        }
                    }
                }
            }
        }

        let tick_sleep = if subscribed_target.is_some() {
            frame_interval
        } else {
            Duration::from_millis(250)
        };

        tokio::select! {
            biased;
            read_res = reader.read(&mut chunk) => {
                match read_res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => rx_buf.extend_from_slice(&chunk[..n]),
                }
            }
            _ = tokio::time::sleep(tick_sleep) => {}
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_rpc_text(
    txt: &str,
    backend: &Arc<dyn RemoteHostBackend>,
    is_lan: bool,
    policy_override: Option<&EntitlementPolicy>,
    authenticated: &mut bool,
    subscribed_target: &mut Option<String>,
    frame_interval: &mut Duration,
    last_sent_seq: &mut u32,
    uploads: &mut HashMap<String, InFlightUpload>,
) -> Vec<KrpRpcMessage> {
    let req: KrpRpcRequest = match serde_json::from_str(txt) {
        Ok(r) => r,
        Err(err) => {
            return vec![KrpRpcMessage::Error {
                code: "bad_request".into(),
                message: format!("invalid RPC JSON: {err}"),
            }];
        }
    };

    let effective_policy = policy_override
        .cloned()
        .unwrap_or_else(|| backend.entitlement_policy());

    if let KrpRpcRequest::Hello {
        security_pin,
        account_user_id,
        ..
    } = &req
    {
        if let Some(host_uid) = backend.bound_account_user_id() {
            if account_user_id.as_deref() != Some(host_uid.as_str()) {
                *authenticated = false;
                return vec![KrpRpcMessage::Error {
                    code: "cross_account_forbidden".into(),
                    message: "cross-account control is disabled: only devices signed into the same KuKu account may connect".into(),
                }];
            }
        }
        if !backend.verify_pin(security_pin.as_deref()) {
            *authenticated = false;
            return vec![KrpRpcMessage::Error {
                code: "unauthorized".into(),
                message: "invalid 6-digit remote security PIN".into(),
            }];
        }
        *authenticated = true;
        let (host_id, host_name, host_platform) = backend.host_identity();
        return vec![KrpRpcMessage::Welcome {
            host_id,
            host_name,
            host_platform,
            protocol_version: KRP_PROTOCOL_VERSION,
            policy: effective_policy,
            targets: backend.list_targets(),
        }];
    }

    if !*authenticated {
        return vec![KrpRpcMessage::Error {
            code: "unauthorized".into(),
            message: "authenticate via Hello before invoking KRP commands".into(),
        }];
    }

    match req {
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
        KrpRpcRequest::SubscribeStream { target_id, max_fps } => {
            let eff_fps = effective_policy.effective_fps(max_fps, is_lan);
            *frame_interval = Duration::from_millis((1000 / eff_fps.max(1)).max(6) as u64);
            *subscribed_target = Some(target_id.clone());
            *last_sent_seq = 0;
            vec![KrpRpcMessage::ActionOk {
                action: "subscribe_stream".into(),
                detail: format!("streaming {target_id} at up to {eff_fps} fps"),
            }]
        }
        KrpRpcRequest::UnsubscribeStream => {
            *subscribed_target = None;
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
            let mut events = vec![KrpRpcMessage::AppLaunchProgress {
                target_id: target_id.clone(),
                package_name: package_name.clone(),
                stage: "booting_vm".into(),
                progress_pct: 35,
            }];
            let b = Arc::clone(backend);
            let tid = target_id.clone();
            let pkg = package_name.clone();
            match tokio::task::spawn_blocking(move || {
                b.launch_app(&tid, &pkg, true, orientation.as_deref())
            })
            .await
            {
                Ok(Ok(_)) => {
                    let eff_fps = effective_policy.effective_fps(120, is_lan);
                    *frame_interval = Duration::from_millis((1000 / eff_fps.max(1)).max(6) as u64);
                    *subscribed_target = Some(target_id.clone());
                    *last_sent_seq = 0;
                    events.push(KrpRpcMessage::AppLaunchProgress {
                        target_id,
                        package_name,
                        stage: "ready".into(),
                        progress_pct: 100,
                    });
                }
                Ok(Err(e)) => events.push(KrpRpcMessage::Error {
                    code: "ensure_app_failed".into(),
                    message: e,
                }),
                Err(e) => events.push(KrpRpcMessage::Error {
                    code: "internal".into(),
                    message: e.to_string(),
                }),
            }
            events
        }
        KrpRpcRequest::UploadPackageInit {
            upload_id,
            target_id,
            file_name,
            total_bytes,
            sha256,
            auto_launch,
        } => {
            if !effective_policy.allows_package_upload(total_bytes) {
                return vec![KrpRpcMessage::Error {
                    code: "quota_exceeded".into(),
                    message: format!(
                        "package size exceeds current plan ceiling ({} MB)",
                        effective_policy.max_apk_upload_mb
                    ),
                }];
            }
            let staging = backend.staging_dir();
            let _ = fs::create_dir_all(&staging);
            let ext = if file_name.to_ascii_lowercase().ends_with(".apks") {
                "apks"
            } else {
                "apk"
            };
            let clean_sha: String = sha256
                .chars()
                .filter(|c| c.is_ascii_hexdigit())
                .collect::<String>()
                .to_ascii_lowercase();
            if clean_sha.len() != 64 {
                return vec![KrpRpcMessage::Error {
                    code: "bad_sha256".into(),
                    message: "sha256 must be 64 hex characters".into(),
                }];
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
                    return vec![KrpRpcMessage::Error {
                        code: "io_error".into(),
                        message: format!("cannot create staging file: {err}"),
                    }];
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
                return vec![KrpRpcMessage::Error {
                    code: "unknown_upload".into(),
                    message: "upload session not found".into(),
                }];
            };
            if up.dedup_ready {
                return vec![KrpRpcMessage::UploadAck {
                    upload_id,
                    received_bytes: up.total_bytes,
                }];
            }
            let Some(bytes) = base64_decode(&data_base64) else {
                return vec![KrpRpcMessage::Error {
                    code: "bad_base64".into(),
                    message: "invalid chunk base64".into(),
                }];
            };
            let write_res = OpenOptions::new()
                .write(true)
                .open(&up.temp_path)
                .and_then(|mut f| {
                    f.seek(SeekFrom::Start(offset))?;
                    f.write_all(&bytes)
                });
            if let Err(err) = write_res {
                return vec![KrpRpcMessage::Error {
                    code: "io_error".into(),
                    message: format!("chunk write failed: {err}"),
                }];
            }
            up.received_bytes = up.received_bytes.max(offset + bytes.len() as u64);
            vec![KrpRpcMessage::UploadAck {
                upload_id,
                received_bytes: up.received_bytes,
            }]
        }
        KrpRpcRequest::UploadPackageCommit { upload_id } => {
            let Some(up) = uploads.remove(&upload_id) else {
                return vec![KrpRpcMessage::Error {
                    code: "unknown_upload".into(),
                    message: "upload session not found".into(),
                }];
            };
            if !up.dedup_ready {
                let Ok(bytes) = fs::read(&up.temp_path) else {
                    return vec![KrpRpcMessage::InstallStatus {
                        upload_id,
                        target_id: up.target_id,
                        package_name: None,
                        status: "failed".into(),
                        detail: format!("unable to read staged package {}", up.file_name),
                    }];
                };
                let actual_sha = sha256_hex(&bytes);
                if actual_sha != up.expected_sha256 {
                    let _ = fs::remove_file(&up.temp_path);
                    return vec![KrpRpcMessage::InstallStatus {
                        upload_id,
                        target_id: up.target_id,
                        package_name: None,
                        status: "failed".into(),
                        detail: format!(
                            "SHA-256 mismatch (expected {}, got {actual_sha})",
                            up.expected_sha256
                        ),
                    }];
                }
                let _ = fs::rename(&up.temp_path, &up.final_path);
            }

            let b = Arc::clone(backend);
            let tid = up.target_id.clone();
            let final_path = up.final_path.clone();
            let auto_launch = up.auto_launch;
            match tokio::task::spawn_blocking(move || {
                b.install_staged_package(&tid, &final_path, auto_launch)
            })
            .await
            {
                Ok(Ok((pkg_opt, detail))) => vec![KrpRpcMessage::InstallStatus {
                    upload_id,
                    target_id: up.target_id,
                    package_name: pkg_opt,
                    status: "succeeded".into(),
                    detail,
                }],
                Ok(Err(err)) => vec![KrpRpcMessage::InstallStatus {
                    upload_id,
                    target_id: up.target_id,
                    package_name: None,
                    status: "failed".into(),
                    detail: err,
                }],
                Err(err) => vec![KrpRpcMessage::InstallStatus {
                    upload_id,
                    target_id: up.target_id,
                    package_name: None,
                    status: "failed".into(),
                    detail: err.to_string(),
                }],
            }
        }
        KrpRpcRequest::SetBlackoutKeepAwake { target_id, enabled } => {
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
        KrpRpcRequest::GetClipboard { target_id } => match backend.get_clipboard(&target_id) {
            Ok(text) => vec![KrpRpcMessage::ClipboardData { target_id, text }],
            Err(e) => vec![KrpRpcMessage::Error {
                code: "clipboard_get_failed".into(),
                message: e,
            }],
        },
        KrpRpcRequest::SetClipboard { target_id, text } => {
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
    }
}

pub fn compress_rgba_fast(rgba: &[u8]) -> Vec<u8> {
    let mut enc = ZlibEncoder::new(Vec::with_capacity(rgba.len() / 4), Compression::fast());
    let _ = enc.write_all(rgba);
    enc.finish().unwrap_or_default()
}

/// Downscales an RGBA buffer proportionally when `height > max_height_px` (`max_height_px > 0`).
pub fn downscale_rgba_if_needed(
    rgba: &[u8],
    width: u32,
    height: u32,
    max_height_px: u32,
) -> (u32, u32, Option<Vec<u8>>) {
    if max_height_px == 0 || height <= max_height_px || width == 0 || height == 0 {
        return (width, height, None);
    }
    let dst_h = max_height_px.max(2);
    let dst_w = (((width as u64) * (dst_h as u64)) / (height as u64)).max(2) as u32;
    let expected_src = (width as usize) * (height as usize) * 4;
    if rgba.len() < expected_src {
        return (width, height, None);
    }
    let mut out = vec![0u8; (dst_w as usize) * (dst_h as usize) * 4];
    for dy in 0..dst_h {
        let sy = ((dy as u64 * height as u64) / dst_h as u64).min((height - 1) as u64) as usize;
        let src_row = sy * (width as usize) * 4;
        let dst_row = (dy as usize) * (dst_w as usize) * 4;
        for dx in 0..dst_w {
            let sx = ((dx as u64 * width as u64) / dst_w as u64).min((width - 1) as u64) as usize;
            let sp = src_row + sx * 4;
            let dp = dst_row + (dx as usize) * 4;
            out[dp..dp + 4].copy_from_slice(&rgba[sp..sp + 4]);
        }
    }
    (dst_w, dst_h, Some(out))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn downscales_wan_rgba_proportionally_and_skips_when_within_cap() {
        let buf = vec![0x7au8; 16 * 8 * 4];
        let (w0, h0, scaled0) = downscale_rgba_if_needed(&buf, 16, 8, 8);
        assert_eq!((w0, h0), (16, 8));
        assert!(scaled0.is_none());

        let (w1, h1, scaled1) = downscale_rgba_if_needed(&buf, 16, 8, 4);
        assert_eq!((w1, h1), (8, 4));
        assert_eq!(scaled1.unwrap().len(), 8 * 4 * 4);
    }
}
