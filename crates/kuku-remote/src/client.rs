//! KRP v1 Client (`KrpRemoteClient`, `docs/08` §5 & §6).
//!
//! Connects to one or multiple `KuKuVM` Mac hosts or `kuku-remote` Android phone agents,
//! maintains a zero-blocking `LatestRemoteFrameStore` for 60–144Hz rendering, dispatches 16-byte
//! binary multitouch frames, and streams `.apk`/`.apks` packages with 256 KiB chunking + SHA-256
//! instant deduplication.

use std::collections::VecDeque;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use flate2::read::ZlibDecoder;
use kuku_apk::sha256_hex;
use kuku_core::TouchSlotCommand;
use kuku_proto::{
    APK_UPLOAD_CHUNK_BYTES, EntitlementPolicy, KrpInputPacket, KrpRpcMessage, KrpRpcRequest,
    NavActionCode, OP_VIDEO_FRAME, RemoteAppEntry, RemoteTargetSummary, TransportPathKind,
    VideoFrameCodec, VideoFrameHeader,
};
use tokio::io::AsyncReadExt;
use tokio::sync::{mpsc, oneshot};

use crate::ws::{WsFrame, base64_encode, client_ws_connect, try_pop_ws_frame, write_ws_frame};

#[derive(Debug, Clone)]
pub struct DecodedRemoteFrame {
    pub width: u32,
    pub height: u32,
    pub seq: u32,
    pub rotation_deg: u16,
    pub rgba: Arc<Vec<u8>>,
}

/// Shared lock-free-seq latest frame buffer consumed by UI canvas or `RemotePhoneVmControl`.
#[derive(Default)]
pub struct LatestRemoteFrameStore {
    inner: RwLock<Option<DecodedRemoteFrame>>,
}

impl LatestRemoteFrameStore {
    pub fn store(&self, frame: DecodedRemoteFrame) {
        if let Ok(mut g) = self.inner.write() {
            *g = Some(frame);
        }
    }

    pub fn latest_seq(&self) -> Option<u32> {
        self.inner.read().ok()?.as_ref().map(|f| f.seq)
    }

    pub fn latest(&self) -> Option<DecodedRemoteFrame> {
        self.inner.read().ok()?.clone()
    }

    /// Encodes `[width_le(4B), height_le(4B), seq_le(4B), rgba...]` matching `poll_live_frame`.
    pub fn encode_live_packet(&self, last_seq: u32) -> Vec<u8> {
        let Ok(guard) = self.inner.read() else {
            return Vec::new();
        };
        let Some(ref f) = *guard else {
            return Vec::new();
        };
        if f.seq == last_seq || f.rgba.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(12 + f.rgba.len());
        out.extend_from_slice(&f.width.to_le_bytes());
        out.extend_from_slice(&f.height.to_le_bytes());
        out.extend_from_slice(&f.seq.to_le_bytes());
        out.extend_from_slice(&f.rgba);
        out
    }
}

enum OutboundItem {
    Text(String),
    Binary(Vec<u8>),
    Pong(Vec<u8>),
    Close,
}

/// Connected session to a single `KuKuVM` host or `kuku-remote` Android phone agent.
pub struct KrpRemoteClient {
    pub addr: String,
    pub via_relay: bool,
    pub transport_kind: TransportPathKind,
    pub handshake_rtt_ms: u32,
    pub host_id: String,
    pub host_name: String,
    pub host_platform: String,
    pub policy: RwLock<EntitlementPolicy>,
    pub targets: RwLock<Vec<RemoteTargetSummary>>,
    pub frames: Arc<LatestRemoteFrameStore>,
    connected: Arc<AtomicBool>,
    tx: mpsc::UnboundedSender<OutboundItem>,
    rpc_waiters: Arc<Mutex<VecDeque<oneshot::Sender<KrpRpcMessage>>>>,
}

impl KrpRemoteClient {
    pub async fn connect(
        addr: &str,
        client_name: &str,
        client_platform: &str,
        security_pin: Option<String>,
        account_token: Option<String>,
    ) -> Result<Arc<Self>, String> {
        Self::connect_with_account(
            addr,
            client_name,
            client_platform,
            security_pin,
            account_token,
            None,
        )
        .await
    }

    pub async fn connect_with_account(
        addr: &str,
        client_name: &str,
        client_platform: &str,
        security_pin: Option<String>,
        account_token: Option<String>,
        account_user_id: Option<String>,
    ) -> Result<Arc<Self>, String> {
        Self::connect_internal(
            addr,
            false,
            TransportPathKind::DirectP2p,
            client_name,
            client_platform,
            security_pin,
            account_token,
            account_user_id,
        )
        .await
    }

    /// Connects through a `KuKu Cloud` or self-hosted relay WebSocket URL (`ws://host:port/v1/relay/{id}?role=controller&token=...`).
    pub async fn connect_via_relay(
        relay_ws_url: &str,
        client_name: &str,
        client_platform: &str,
        security_pin: Option<String>,
        account_token: Option<String>,
    ) -> Result<Arc<Self>, String> {
        Self::connect_via_relay_with_kind(
            relay_ws_url,
            TransportPathKind::OfficialRelay,
            client_name,
            client_platform,
            security_pin,
            account_token,
        )
        .await
    }

    pub async fn connect_via_relay_with_kind(
        relay_ws_url: &str,
        transport_kind: TransportPathKind,
        client_name: &str,
        client_platform: &str,
        security_pin: Option<String>,
        account_token: Option<String>,
    ) -> Result<Arc<Self>, String> {
        Self::connect_via_relay_with_account(
            relay_ws_url,
            transport_kind,
            client_name,
            client_platform,
            security_pin,
            account_token,
            None,
        )
        .await
    }

    pub async fn connect_via_relay_with_account(
        relay_ws_url: &str,
        transport_kind: TransportPathKind,
        client_name: &str,
        client_platform: &str,
        security_pin: Option<String>,
        account_token: Option<String>,
        account_user_id: Option<String>,
    ) -> Result<Arc<Self>, String> {
        Self::connect_internal(
            relay_ws_url,
            true,
            transport_kind,
            client_name,
            client_platform,
            security_pin,
            account_token,
            account_user_id,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn connect_internal(
        endpoint: &str,
        via_relay: bool,
        transport_kind: TransportPathKind,
        client_name: &str,
        client_platform: &str,
        security_pin: Option<String>,
        account_token: Option<String>,
        account_user_id: Option<String>,
    ) -> Result<Arc<Self>, String> {
        let (stream, leftover) = client_ws_connect(endpoint, "/krp")
            .await
            .map_err(|err| format!("failed to connect to {endpoint}: {err}"))?;
        let (mut reader, mut writer) = stream.into_split();

        let hello = KrpRpcRequest::Hello {
            client_id: uuid::Uuid::new_v4().to_string(),
            client_name: client_name.to_owned(),
            client_platform: client_platform.to_owned(),
            security_pin,
            account_token,
            account_user_id,
        };
        let t_hello = std::time::Instant::now();
        let hello_json = serde_json::to_string(&hello).map_err(|e| e.to_string())?;
        write_ws_frame(&mut writer, 0x1, hello_json.as_bytes(), true)
            .await
            .map_err(|e| format!("handshake send error: {e}"))?;

        let mut rx_buf = leftover;
        let mut chunk = [0u8; 8192];
        let welcome_msg = tokio::time::timeout(Duration::from_secs(8), async {
            loop {
                if let Some(frame) = try_pop_ws_frame(&mut rx_buf).map_err(|e| e.to_string())? {
                    if let WsFrame::Text(t) = frame {
                        let parsed: KrpRpcMessage =
                            serde_json::from_str(&t).map_err(|e| e.to_string())?;
                        return Ok::<KrpRpcMessage, String>(parsed);
                    }
                }
                let n = reader.read(&mut chunk).await.map_err(|e| e.to_string())?;
                if n == 0 {
                    return Err("connection closed during handshake".into());
                }
                rx_buf.extend_from_slice(&chunk[..n]);
            }
        })
        .await
        .map_err(|_| "KRP handshake timed out".to_owned())??;
        let handshake_rtt_ms = t_hello.elapsed().as_millis().min(u32::MAX as u128) as u32;

        let (host_id, host_name, host_platform, policy, targets) = match welcome_msg {
            KrpRpcMessage::Welcome {
                host_id,
                host_name,
                host_platform,
                policy,
                targets,
                ..
            } => (host_id, host_name, host_platform, policy, targets),
            KrpRpcMessage::Error { message, .. } => return Err(message),
            other => return Err(format!("unexpected handshake message: {other:?}")),
        };

        let (tx, mut rx) = mpsc::unbounded_channel::<OutboundItem>();
        let frames = Arc::new(LatestRemoteFrameStore::default());
        let connected = Arc::new(AtomicBool::new(true));
        let rpc_waiters: Arc<Mutex<VecDeque<oneshot::Sender<KrpRpcMessage>>>> =
            Arc::new(Mutex::new(VecDeque::new()));

        let connected_w = Arc::clone(&connected);
        tokio::spawn(async move {
            while let Some(item) = rx.recv().await {
                let res = match item {
                    OutboundItem::Text(s) => write_ws_frame(&mut writer, 0x1, s.as_bytes(), true).await,
                    OutboundItem::Binary(b) => write_ws_frame(&mut writer, 0x2, &b, true).await,
                    OutboundItem::Pong(p) => write_ws_frame(&mut writer, 0xA, &p, true).await,
                    OutboundItem::Close => {
                        let _ = write_ws_frame(&mut writer, 0x8, &[], true).await;
                        break;
                    }
                };
                if res.is_err() {
                    break;
                }
            }
            connected_w.store(false, Ordering::SeqCst);
        });

        let client = Arc::new(Self {
            addr: endpoint.to_owned(),
            via_relay,
            transport_kind,
            handshake_rtt_ms,
            host_id,
            host_name,
            host_platform,
            policy: RwLock::new(policy),
            targets: RwLock::new(targets),
            frames: Arc::clone(&frames),
            connected: Arc::clone(&connected),
            tx: tx.clone(),
            rpc_waiters: Arc::clone(&rpc_waiters),
        });

        let client_reader = Arc::clone(&client);
        tokio::spawn(async move {
            loop {
                while let Ok(Some(ws_frame)) = try_pop_ws_frame(&mut rx_buf) {
                    match ws_frame {
                        WsFrame::Close => {
                            client_reader.connected.store(false, Ordering::SeqCst);
                            return;
                        }
                        WsFrame::Ping(p) => {
                            let _ = tx.send(OutboundItem::Pong(p));
                        }
                        WsFrame::Binary(bin) => {
                            if bin.first() == Some(&OP_VIDEO_FRAME) {
                                if let Some(decoded) = decode_video_packet(&bin) {
                                    client_reader.frames.store(decoded);
                                }
                            }
                        }
                        WsFrame::Text(txt) => {
                            if let Ok(msg) = serde_json::from_str::<KrpRpcMessage>(&txt) {
                                if let KrpRpcMessage::TargetsSnapshot { ref targets } = msg {
                                    if let Ok(mut g) = client_reader.targets.write() {
                                        *g = targets.clone();
                                    }
                                }
                                // Intermediate `AppLaunchProgress` stages (< 100%) are informational;
                                // resolve RPC waiter on terminal message.
                                let is_intermediate = matches!(
                                    msg,
                                    KrpRpcMessage::AppLaunchProgress { progress_pct, .. } if progress_pct < 100
                                );
                                if !is_intermediate {
                                    if let Ok(mut q) = client_reader.rpc_waiters.lock() {
                                        if let Some(waiter) = q.pop_front() {
                                            let _ = waiter.send(msg);
                                        }
                                    }
                                }
                            }
                        }
                        WsFrame::Pong(_) => {}
                    }
                }

                match reader.read(&mut chunk).await {
                    Ok(0) | Err(_) => {
                        client_reader.connected.store(false, Ordering::SeqCst);
                        break;
                    }
                    Ok(n) => rx_buf.extend_from_slice(&chunk[..n]),
                }
            }
        });

        Ok(client)
    }

    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::SeqCst)
    }

    pub fn cached_targets(&self) -> Vec<RemoteTargetSummary> {
        self.targets.read().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn cached_policy(&self) -> EntitlementPolicy {
        self.policy.read().map(|g| g.clone()).unwrap_or_default()
    }

    /// Non-blocking binary input dispatch (`< 0.05ms` hot path, usable from sync `VmInstanceControl`).
    pub fn send_input_now(&self, packet: &KrpInputPacket) -> Result<(), String> {
        if !self.is_connected() {
            return Err("remote peer disconnected".into());
        }
        self.tx
            .send(OutboundItem::Binary(packet.encode()))
            .map_err(|_| "remote send channel closed".to_owned())
    }

    pub fn send_multitouch(&self, slots: &[TouchSlotCommand], normalized: bool) -> Result<(), String> {
        self.send_input_now(&KrpInputPacket::Multitouch {
            normalized,
            slots: slots.to_vec(),
        })
    }

    pub fn send_nav_action(&self, code: NavActionCode) -> Result<(), String> {
        self.send_input_now(&KrpInputPacket::NavAction(code))
    }

    pub async fn call_rpc(&self, req: KrpRpcRequest, timeout_secs: u64) -> Result<KrpRpcMessage, String> {
        let json = serde_json::to_string(&req).map_err(|e| e.to_string())?;
        let (wait_tx, wait_rx) = oneshot::channel();
        {
            let mut q = self
                .rpc_waiters
                .lock()
                .map_err(|_| "rpc_waiters poisoned".to_owned())?;
            q.push_back(wait_tx);
        }
        self.tx
            .send(OutboundItem::Text(json))
            .map_err(|_| "remote connection closed".to_owned())?;

        let msg = tokio::time::timeout(Duration::from_secs(timeout_secs.max(3)), wait_rx)
            .await
            .map_err(|_| "remote RPC timed out".to_owned())?
            .map_err(|_| "remote connection closed while awaiting RPC".to_owned())?;

        if let KrpRpcMessage::Error { message, .. } = msg {
            return Err(message);
        }
        Ok(msg)
    }

    pub async fn refresh_targets(&self) -> Result<Vec<RemoteTargetSummary>, String> {
        match self.call_rpc(KrpRpcRequest::ListTargets, 10).await? {
            KrpRpcMessage::TargetsSnapshot { targets } => Ok(targets),
            other => Err(format!("unexpected response: {other:?}")),
        }
    }

    pub async fn subscribe_stream(&self, target_id: &str, max_fps: u32) -> Result<(), String> {
        let clamped_fps = self.cached_policy().effective_fps(max_fps, !self.via_relay);
        let _ = self
            .call_rpc(
                KrpRpcRequest::SubscribeStream {
                    target_id: target_id.to_owned(),
                    max_fps: clamped_fps,
                },
                10,
            )
            .await?;
        Ok(())
    }

    pub async fn list_apps(&self, target_id: &str) -> Result<Vec<RemoteAppEntry>, String> {
        match self
            .call_rpc(
                KrpRpcRequest::ListApps {
                    target_id: target_id.to_owned(),
                },
                30,
            )
            .await?
        {
            KrpRpcMessage::AppsList { apps, .. } => Ok(apps),
            other => Err(format!("unexpected response: {other:?}")),
        }
    }

    pub async fn ensure_app_ready(
        &self,
        target_id: &str,
        package_name: &str,
        orientation: Option<String>,
    ) -> Result<(), String> {
        let _ = self
            .call_rpc(
                KrpRpcRequest::EnsureAppReady {
                    target_id: target_id.to_owned(),
                    package_name: package_name.to_owned(),
                    orientation,
                },
                90,
            )
            .await?;
        Ok(())
    }

    /// Streams a local `.apk` or `.apks` file in 256 KiB chunks with SHA-256 instant deduplication
    /// (`docs/08` §5.2) and installs it on `target_id`.
    pub async fn upload_and_install_package(
        &self,
        package_path: &Path,
        target_id: &str,
        auto_launch: bool,
    ) -> Result<(Option<String>, String, bool), String> {
        let bytes = fs::read(package_path)
            .map_err(|e| format!("unable to read {}: {e}", package_path.display()))?;
        let file_name = package_path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "app.apk".to_owned());
        let sha256 = sha256_hex(&bytes);
        let upload_id = uuid::Uuid::new_v4().to_string();

        let init_resp = self
            .call_rpc(
                KrpRpcRequest::UploadPackageInit {
                    upload_id: upload_id.clone(),
                    target_id: target_id.to_owned(),
                    file_name,
                    total_bytes: bytes.len() as u64,
                    sha256,
                    auto_launch,
                },
                15,
            )
            .await?;

        let dedup_hit = match init_resp {
            KrpRpcMessage::UploadReady {
                instant_dedup_hit, ..
            } => instant_dedup_hit,
            other => return Err(format!("unexpected UploadPackageInit reply: {other:?}")),
        };

        if !dedup_hit {
            let mut offset = 0usize;
            while offset < bytes.len() {
                let end = (offset + APK_UPLOAD_CHUNK_BYTES).min(bytes.len());
                let b64 = base64_encode(&bytes[offset..end]);
                let _ = self
                    .call_rpc(
                        KrpRpcRequest::UploadPackageChunk {
                            upload_id: upload_id.clone(),
                            offset: offset as u64,
                            data_base64: b64,
                        },
                        30,
                    )
                    .await?;
                offset = end;
            }
        }

        match self
            .call_rpc(KrpRpcRequest::UploadPackageCommit { upload_id }, 120)
            .await?
        {
            KrpRpcMessage::InstallStatus {
                package_name,
                status,
                detail,
                ..
            } => {
                if status == "succeeded" || status == "user_confirm_required" {
                    Ok((package_name, detail, dedup_hit))
                } else {
                    Err(detail)
                }
            }
            other => Err(format!("unexpected commit reply: {other:?}")),
        }
    }

    pub fn disconnect(&self) {
        self.connected.store(false, Ordering::SeqCst);
        let _ = self.tx.send(OutboundItem::Close);
    }

    pub fn send_hid_key(&self, usb_hid_usage: u16, pressed: bool) -> Result<(), String> {
        let encoded = KrpInputPacket::HidKey {
            usb_hid_usage,
            pressed,
            modifiers: 0,
        }
        .encode();
        self.tx
            .send(OutboundItem::Binary(encoded))
            .map_err(|_| "remote connection closed".to_owned())
    }

    pub fn send_text_commit(&self, text: &str) -> Result<(), String> {
        if text.is_empty() {
            return Ok(());
        }
        let encoded = KrpInputPacket::TextCommit(text.to_owned()).encode();
        self.tx
            .send(OutboundItem::Binary(encoded))
            .map_err(|_| "remote connection closed".to_owned())
    }

    pub async fn get_clipboard(&self, target_id: &str) -> Result<String, String> {
        match self
            .call_rpc(
                KrpRpcRequest::GetClipboard {
                    target_id: target_id.to_owned(),
                },
                5,
            )
            .await?
        {
            KrpRpcMessage::ClipboardData { text, .. } => Ok(text),
            other => Err(format!("unexpected GetClipboard reply: {other:?}")),
        }
    }

    pub async fn set_clipboard(&self, target_id: &str, text: &str) -> Result<(), String> {
        match self
            .call_rpc(
                KrpRpcRequest::SetClipboard {
                    target_id: target_id.to_owned(),
                    text: text.to_owned(),
                },
                5,
            )
            .await?
        {
            KrpRpcMessage::ActionOk { .. } => Ok(()),
            other => Err(format!("unexpected SetClipboard reply: {other:?}")),
        }
    }

    pub async fn set_blackout_keepawake(&self, target_id: &str, enabled: bool) -> Result<(), String> {
        match self
            .call_rpc(
                KrpRpcRequest::SetBlackoutKeepAwake {
                    target_id: target_id.to_owned(),
                    enabled,
                },
                5,
            )
            .await?
        {
            KrpRpcMessage::ActionOk { .. } => Ok(()),
            other => Err(format!("unexpected SetBlackoutKeepAwake reply: {other:?}")),
        }
    }
}

fn decode_video_packet(packet: &[u8]) -> Option<DecodedRemoteFrame> {
    let (hdr, body) = VideoFrameHeader::decode_packet(packet).ok()?;
    let expected_len = (hdr.width as usize)
        .checked_mul(hdr.height as usize)?
        .checked_mul(4)?;
    let rgba = match hdr.codec {
        VideoFrameCodec::RawRgba => {
            if body.len() < expected_len {
                return None;
            }
            body[..expected_len].to_vec()
        }
        VideoFrameCodec::ZlibRgba => {
            let mut out = Vec::with_capacity(expected_len);
            ZlibDecoder::new(body)
                .take((expected_len as u64) + 1)
                .read_to_end(&mut out)
                .ok()?;
            if out.len() != expected_len {
                return None;
            }
            out
        }
        _ => return None,
    };

    Some(DecodedRemoteFrame {
        width: hdr.width,
        height: hdr.height,
        seq: hdr.seq,
        rotation_deg: hdr.rotation_deg,
        rgba: Arc::new(rgba),
    })
}
