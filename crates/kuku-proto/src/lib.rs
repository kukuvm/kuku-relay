//! `kuku-proto`: Shared data contracts and binary wire codecs for KuKu Remote Protocol (`KRP v1`,
//! `docs/08-KUKU-REMOTE-ARCHITECTURE.md`).
//!
//! Shared identically across:
//! 1. `apps/kuku-remote` (Windows, Linux, macOS, iOS, Android 3 flavors)
//! 2. `apps/kukuvm` (Apple Silicon Host Agent & Outbound Phone Controller)
//! 3. `services/kuku-cloud` (100% Rust Account, Signaling, Relay & Admin Console)

pub mod cloud;
pub mod policy;
pub mod url;
pub mod wire;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use cloud::{
    CLOUD_DEFAULT_HTTP_PORT, CLOUD_LEASE_TTL_MS, CloudChangePasswordRequest,
    CloudDeleteAccountRequest, CloudFeedbackLookupRequest, CloudFeedbackLookupTicket,
    CloudFeedbackReplyPublic, CloudFeedbackStatusItem, CloudFeedbackSubmitRequest,
    CloudFeedbackSubmitResponse, CloudForgotPasswordRequest, CloudForgotPasswordResponse,
    CloudLoginRequest, CloudLoginResponse, CloudPolicyRefreshResponse, CloudQrConfirmRequest,
    CloudQrCreateRequest, CloudQrCreateResponse, CloudQrStatusResponse, CloudRefreshRequest,
    CloudRegisterRequest, CloudRemoteDeviceSignOutRequest, CloudResetPasswordRequest,
    DEFAULT_OFFICIAL_CLOUD_URL, DeviceMeshLease, DeviceTrustMode, FeedbackScreenshotUpload,
    FeedbackSystemDiagnostics, MIN_SELF_HOSTED_ACCESS_KEY_LEN, MeshDeviceRegistration,
    MeshNodeSummary, OfficialRelayNodeCert, PublicChangelogEntry, RELAY_DEFAULT_NODE_PORT,
    RelayNodeOwnership, RelayNodeRttProbe,
    RelaySessionRequest, RelaySessionTicket, SelfHostedPeerAnnounce, SelfHostedPeerSummary,
    SelfHostedPeersResponse, SelfHostedRelayNode, SignalEnvelope, SignedRelayUpdateManifest,
    TransportPathKind, account_hint_for_user, derive_peer_code, format_peer_code, hex_decode_vec,
    hex_encode, hmac_sha256_hex, is_newer_semver, normalize_peer_code,
    normalize_private_node_ws_url, parse_semver_triple, private_node_scope_id,
    validate_self_hosted_access_key, ws_to_http_base,
};
pub use policy::{DynamicNetworkProfile, EntitlementPolicy, KUKU_APP_DISPLAY_VERSION};
pub use url::{RemoteAppLaunchUri, is_safe_package_name, normalize_orientation, percent_decode, percent_encode};
pub use wire::{
    CURSOR_SHAPE_LEN, CursorShapeKind, CursorShapeSync, DirtyRect, KrpInputPacket, NavActionCode,
    OP_CURSOR_SHAPE_SYNC, OP_INPUT_GAMEPAD, OP_INPUT_HID_KEY, OP_INPUT_MULTITOUCH,
    OP_INPUT_NAV_ACTION, OP_INPUT_POINTER_MOUSE, OP_INPUT_TEXT_COMMIT, OP_INPUT_WHEEL_SCROLL,
    OP_QOS_TELEMETRY, OP_VIDEO_ACK, OP_VIDEO_FRAME, QOS_TELEMETRY_FLAG_DEGRADED,
    QOS_TELEMETRY_FLAG_FEC_ACTIVE, QOS_TELEMETRY_FLAG_STILL_MODE, QOS_TELEMETRY_LEN,
    QosPipelineTelemetry, SessionLifecycleState, VIDEO_ACK_EXT_LEN, VIDEO_ACK_FLAG_FEC_RECOVERED,
    VIDEO_ACK_FLAG_REQUEST_KEYFRAME, VIDEO_ACK_FLAG_UDP_LOSS_HINT, VIDEO_ACK_LEN,
    VIDEO_HEADER_LEN, VideoFrameAck, VideoFrameCodec, VideoFrameHeader,
};

pub const KRP_PROTOCOL_VERSION: u32 = 1;
pub const DEFAULT_KRP_PORT: u16 = 17582;
pub const DEFAULT_DISCOVERY_UDP_PORT: u16 = 17588;
pub const APK_UPLOAD_CHUNK_BYTES: usize = 256 * 1024;
pub const APK_UPLOAD_CHUNK_SIZE: usize = APK_UPLOAD_CHUNK_BYTES;

#[derive(Debug, Error)]
pub enum KrpError {
    #[error("invalid KRP wire packet: {0}")]
    InvalidWirePacket(String),

    #[error("KRP protocol error: {0}")]
    Protocol(String),

    #[error("unauthorized or invalid security PIN: {0}")]
    Unauthorized(String),

    #[error("policy quota exceeded: {0}")]
    QuotaExceeded(String),
}

/// Execution node kind (`docs/08` §4.3: first two active now; desktop OS variants reserved for future full-OS remote control).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteNodeKind {
    KukuVmInstance,
    AndroidDevice,
    WindowsDesktop,
    MacOsDesktop,
    LinuxDesktop,
}

/// Android 3-Flavor build & distribution identity (`docs/08` §6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AndroidApkFlavor {
    /// Store-compliant controller (`com.kukuvm.remote`, 0 sensitive permissions).
    Controller,
    /// Lightweight background accessibility + mediaProjection daemon (`com.kukuvm.remote.agent`).
    Agent,
    /// Website flagship all-in-one (`com.kukuvm.remote.full`).
    Full,
}

impl AndroidApkFlavor {
    pub fn application_id(self) -> &'static str {
        match self {
            Self::Controller => "com.kukuvm.remote",
            Self::Agent => "com.kukuvm.remote.agent",
            Self::Full => "com.kukuvm.remote.full",
        }
    }

    pub fn supports_controller_ui(self) -> bool {
        matches!(self, Self::Controller | Self::Full)
    }

    pub fn supports_agent_target(self) -> bool {
        matches!(self, Self::Agent | Self::Full)
    }
}

/// Display stream source identifier (`docs/08` §4.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StreamSourceId {
    PrimaryDisplay,
    AndroidVirtualApp { package_name: String },
    DesktopMonitor { monitor_index: u8 },
    DesktopWindow { window_id: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaCapabilities {
    pub codecs: Vec<VideoFrameCodec>,
    pub supports_yuv444: bool,
    pub supports_audio_capture: bool,
    pub max_refresh_rate: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputCapabilities {
    pub multitouch_slots: u8,
    pub hid_keyboard: bool,
    pub gamepad: bool,
    pub relative_mouse: bool,
    pub cursor_shape_sync: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferCapabilities {
    pub clipboard_sync: bool,
    pub chunked_file_transfer: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AndroidTargetCapabilities {
    pub silent_apk_install: bool,
    pub split_apks_install: bool,
    pub launch_package: bool,
    pub supports_root_su: bool,
    pub supports_vm_lifecycle: bool,
    pub supports_vm_hardware_ctl: bool,
    pub supports_amoled_blackout_keepawake: bool,
}

/// Reserved capability namespace for future Windows/macOS/Linux host remote desktop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopTargetCapabilities {
    pub monitor_count: u8,
    pub supports_session_lock: bool,
    pub supports_uac_elevation: bool,
}

/// Modular capability bitmap advertised by each controllable target (`docs/08` §2.2 & §4.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetCapabilities {
    pub node_kind: RemoteNodeKind,
    pub media: MediaCapabilities,
    pub input: InputCapabilities,
    pub transfer: TransferCapabilities,
    pub android: Option<AndroidTargetCapabilities>,
    pub desktop: Option<DesktopTargetCapabilities>,
}

impl TargetCapabilities {
    /// Capabilities advertised by a local `KuKuVM` virtual machine instance.
    pub fn for_kukuvm_instance(root_enabled: bool, max_hz: u32) -> Self {
        Self {
            node_kind: RemoteNodeKind::KukuVmInstance,
            media: MediaCapabilities {
                codecs: vec![
                    VideoFrameCodec::HevcAnnexB,
                    VideoFrameCodec::H264AnnexB,
                    VideoFrameCodec::ZlibRgb565,
                    VideoFrameCodec::ZlibRgba,
                    VideoFrameCodec::RawRgba,
                ],
                supports_yuv444: false,
                supports_audio_capture: true,
                max_refresh_rate: max_hz.clamp(30, 144),
            },
            input: InputCapabilities {
                multitouch_slots: 10,
                hid_keyboard: true,
                gamepad: true,
                relative_mouse: false,
                cursor_shape_sync: false,
            },
            transfer: TransferCapabilities {
                clipboard_sync: true,
                chunked_file_transfer: true,
            },
            android: Some(AndroidTargetCapabilities {
                silent_apk_install: true,
                split_apks_install: true,
                launch_package: true,
                supports_root_su: root_enabled,
                supports_vm_lifecycle: true,
                supports_vm_hardware_ctl: true,
                supports_amoled_blackout_keepawake: false,
            }),
            desktop: None,
        }
    }

    /// Capabilities advertised by a non-rooted physical Android phone running `agent` or `full` APK.
    pub fn for_physical_android_phone(max_hz: u32) -> Self {
        Self {
            node_kind: RemoteNodeKind::AndroidDevice,
            media: MediaCapabilities {
                codecs: vec![
                    VideoFrameCodec::HevcAnnexB,
                    VideoFrameCodec::H264AnnexB,
                    VideoFrameCodec::ZlibRgb565,
                    VideoFrameCodec::ZlibRgba,
                ],
                supports_yuv444: false,
                supports_audio_capture: true,
                max_refresh_rate: max_hz.clamp(30, 120),
            },
            input: InputCapabilities {
                multitouch_slots: 10,
                hid_keyboard: true,
                gamepad: true,
                relative_mouse: false,
                cursor_shape_sync: false,
            },
            transfer: TransferCapabilities {
                clipboard_sync: true,
                chunked_file_transfer: true,
            },
            android: Some(AndroidTargetCapabilities {
                silent_apk_install: false, // PackageInstaller.Session prompts user once on non-root phone
                split_apks_install: true,
                launch_package: true,
                supports_root_su: false,
                supports_vm_lifecycle: false,
                supports_vm_hardware_ctl: false,
                supports_amoled_blackout_keepawake: true,
            }),
            desktop: None,
        }
    }

    /// Capabilities advertised by a Windows / macOS / Linux desktop controlled host running `KuKu Remote`.
    /// Note: `KuKuVM` never acts as a macOS desktop host — desktop targets are hosted exclusively by `kuku-remote`.
    pub fn for_desktop_host(kind: RemoteNodeKind, monitor_count: u8, max_hz: u32) -> Self {
        Self {
            node_kind: kind,
            media: MediaCapabilities {
                codecs: vec![
                    VideoFrameCodec::HevcAnnexB,
                    VideoFrameCodec::H264AnnexB,
                    VideoFrameCodec::ZlibRgb565,
                    VideoFrameCodec::ZlibRgba,
                    VideoFrameCodec::RawRgba,
                ],
                supports_yuv444: false,
                supports_audio_capture: false,
                max_refresh_rate: max_hz.clamp(30, 144),
            },
            input: InputCapabilities {
                multitouch_slots: 0,
                hid_keyboard: true,
                gamepad: false,
                relative_mouse: true,
                cursor_shape_sync: true,
            },
            transfer: TransferCapabilities {
                clipboard_sync: true,
                chunked_file_transfer: true,
            },
            android: None,
            desktop: Some(DesktopTargetCapabilities {
                monitor_count: monitor_count.max(1),
                supports_session_lock: true,
                supports_uac_elevation: matches!(kind, RemoteNodeKind::WindowsDesktop),
            }),
        }
    }
}

/// Summary of one controllable target exposed by a `KuKuVM` host or standalone `kuku-remote` phone agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteTargetSummary {
    pub id: String,
    pub name: String,
    pub status: String, // "running" | "stopped" | "starting" | "online"
    pub resolution: (u32, u32),
    pub refresh_rate: u32,
    pub android_api: Option<u32>,
    pub capabilities: TargetCapabilities,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub battery_percent: Option<u8>,
}

/// Installed Android application entry synchronized over `ch-rpc`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteAppEntry {
    pub package_name: String,
    pub label: String,
    pub version_name: String,
    pub is_game: bool,
    pub recommended_orientation: String,
    /// Optional base64 `data:image/png;base64,...` icon URL for instant UI & desktop shortcut creation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_data_url: Option<String>,
}

/// File or directory entry returned by remote / local file browsers (`ListFiles`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteFileEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub modified_ms: u64,
}

/// Directory listing payload for dual-pane bidirectional file transfer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteFilesListing {
    pub target_id: String,
    pub current_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_path: Option<String>,
    pub entries: Vec<RemoteFileEntry>,
}

/// LAN UDP beacon broadcast packet (`_kuku-remote._udp`, port `17588`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanDiscoveryBeacon {
    pub protocol_version: u32,
    pub host_id: String,
    pub host_name: String,
    pub platform: String,
    pub krp_port: u16,
    pub requires_pin: bool,
    pub target_count: usize,
    pub running_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id_hint: Option<String>,
}

/// Dynamic stream quality preset adjusted live over `ch-rpc` without tearing down the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamQualityPreset {
    /// Adaptive closed-loop QoS (RustDesk-style goodput + RTT queueing equilibrium).
    #[default]
    Auto,
    /// Original / 1080p+ crisp text & desktop detail.
    Ultra,
    /// Balanced clarity & latency (up to 1080p / medium bitrate).
    Balanced,
    /// Smooth low-latency mode (540p–720p / ~1.0 Mbps).
    Smooth,
    /// Low-bandwidth fast mode for weak 4G / cross-carrier relay (480p / ~450 Kbps).
    Low,
    /// Extreme data-saver survival mode for congested/slow networks (360p / ~180–280 Kbps).
    UltraLow,
}

/// `ch-rpc` request envelope sent from controller to host/agent.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "method", content = "params", rename_all = "snake_case")]
pub enum KrpRpcRequest {
    Hello {
        client_id: String,
        client_name: String,
        client_platform: String,
        security_pin: Option<String>,
        account_token: Option<String>,
        /// Caller's signed-in KuKu account `user_id` used for strict same-account enforcement.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account_user_id: Option<String>,
        /// Transcript-bound `HMAC-SHA256(e2ee_transcript_id, pin_or_token)` proof for zero-knowledge
        /// relay verification. Defeats both passive sniffing and active X25519 MITM by a rogue relay.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pin_channel_binding_hex: Option<String>,
        /// Short-lived HMAC session resume ticket (or transcript-bound proof on relay) issued by
        /// the host in `Welcome`, enabling instant zero-prompt seamless network-switch recovery.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reconnect_ticket: Option<String>,
    },
    ListTargets,
    StartTarget {
        target_id: String,
    },
    StopTarget {
        target_id: String,
    },
    CloneTarget {
        target_id: String,
        new_name: Option<String>,
    },
    SubscribeStream {
        target_id: String,
        max_fps: u32,
        /// Optional ordered list of codecs the controller's hardware/software decoder accepts
        /// (e.g. `[H264AnnexB, ZlibRgb565, ZlibRgba, RawRgba]`). Empty maintains backward
        /// compatibility with legacy clients.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        accepted_codecs: Vec<VideoFrameCodec>,
    },
    UnsubscribeStream,
    ListApps {
        target_id: String,
    },
    LaunchApp {
        target_id: String,
        package_name: String,
        auto_start: bool,
        orientation: Option<String>,
    },
    EnsureAppReady {
        target_id: String,
        package_name: String,
        orientation: Option<String>,
    },
    UploadPackageInit {
        upload_id: String,
        target_id: String,
        file_name: String,
        total_bytes: u64,
        sha256: String,
        auto_launch: bool,
        #[serde(default)]
        transfer_kind: Option<String>,
        #[serde(default)]
        dest_dir: Option<String>,
    },
    UploadPackageChunk {
        upload_id: String,
        offset: u64,
        data_base64: String,
    },
    UploadPackageCommit {
        upload_id: String,
    },
    ListFiles {
        target_id: String,
        #[serde(default)]
        path: Option<String>,
    },
    CreateDir {
        target_id: String,
        path: String,
    },
    DeleteFile {
        target_id: String,
        path: String,
    },
    DownloadFileInit {
        transfer_id: String,
        target_id: String,
        remote_path: String,
    },
    DownloadFileChunk {
        transfer_id: String,
        offset: u64,
        length: u32,
    },
    DownloadFileClose {
        transfer_id: String,
    },
    SetBlackoutKeepAwake {
        target_id: String,
        enabled: bool,
    },
    GetClipboard {
        target_id: String,
    },
    SetClipboard {
        target_id: String,
        text: String,
    },
    CaptureThumbnail {
        target_id: String,
        #[serde(default)]
        max_width: u32,
    },
    /// Dynamically tunes video quality, FPS, resolution ceiling, or bitrate mid-session.
    SetStreamQuality {
        target_id: String,
        preset: StreamQualityPreset,
        #[serde(default)]
        max_fps: Option<u32>,
        #[serde(default)]
        max_height_px: Option<u32>,
        #[serde(default)]
        bitrate_kbps: Option<u32>,
    },
    /// Dispatches an OS-level shortcut combo (e.g. `alt_tab`, `win_d`, `task_manager`, `cmd_space`, `lock_screen`).
    SendKeyCombo {
        target_id: String,
        combo: String,
    },
    /// Enables/disables proactive remote clipboard push (`KrpRpcMessage::ClipboardData`) during streaming.
    SetAutoClipboard {
        enabled: bool,
    },
    /// Mobile-only command allowing an authenticated phone/tablet controller on the same account
    /// to remotely sign out a desktop computer's account (`Windows / macOS / Linux`).
    SignOutHostAccount,
    /// Queries supported OS display resolutions (and original native resolution) for `target_id`.
    ListDisplayModes {
        target_id: String,
    },
    /// Switches the controlled host's physical/virtual display resolution (`0, 0` = restore original).
    /// Host automatically restores original resolution when the last remote controller disconnects.
    SetDisplayResolution {
        target_id: String,
        width: u32,
        height: u32,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayResolutionOption {
    pub width: u32,
    pub height: u32,
    #[serde(default)]
    pub is_native: bool,
}

/// `ch-rpc` response / server-pushed event envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", content = "data", rename_all = "snake_case")]
pub enum KrpRpcMessage {
    Welcome {
        host_id: String,
        host_name: String,
        host_platform: String,
        protocol_version: u32,
        policy: EntitlementPolicy,
        targets: Vec<RemoteTargetSummary>,
        /// Optional companion `KRP-UDP` encrypted datagram port for zero-HOL-blocking media & input.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        udp_port: Option<u16>,
        /// Per-session 32-byte ChaCha20-Poly1305 hex key authenticating `KRP-UDP` datagrams.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        udp_key_hex: Option<String>,
        /// Host-minted 15-minute HMAC resume ticket allowing seamless Wi-Fi <-> 5G auto-reconnect
        /// without re-prompting manual host approval or expiring 5-minute dynamic tokens.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reconnect_ticket: Option<String>,
        /// Optional latest cached `DynamicNetworkProfile` propagated peer-to-peer during KRP handshake.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        network_profile: Option<DynamicNetworkProfile>,
    },
    TargetsSnapshot {
        targets: Vec<RemoteTargetSummary>,
    },
    AppsList {
        target_id: String,
        apps: Vec<RemoteAppEntry>,
    },
    AppLaunchProgress {
        target_id: String,
        package_name: String,
        stage: String, // "booting_vm" | "waiting_android" | "launching_app" | "ready"
        progress_pct: u8,
    },
    UploadReady {
        upload_id: String,
        /// `true` when the host already cached an identical `sha256` package (`docs/08` §5.2 instant dedup!).
        instant_dedup_hit: bool,
    },
    UploadAck {
        upload_id: String,
        received_bytes: u64,
    },
    InstallStatus {
        upload_id: String,
        target_id: String,
        package_name: Option<String>,
        status: String, // "installing" | "user_confirm_required" | "succeeded" | "failed"
        detail: String,
    },
    ActionOk {
        action: String,
        detail: String,
    },
    ClipboardData {
        target_id: String,
        text: String,
    },
    ThumbnailFrame {
        target_id: String,
        width: u32,
        height: u32,
        png_base64: String,
    },
    FilesList {
        target_id: String,
        current_path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parent_path: Option<String>,
        entries: Vec<RemoteFileEntry>,
    },
    DownloadReady {
        transfer_id: String,
        file_name: String,
        total_bytes: u64,
        sha256: String,
    },
    DownloadChunk {
        transfer_id: String,
        offset: u64,
        eof: bool,
        data_base64: String,
    },
    DisplayModes {
        target_id: String,
        current: (u32, u32),
        original: (u32, u32),
        modes: Vec<DisplayResolutionOption>,
    },
    SessionKicked {
        reason_code: String,
        message: String,
    },
    Error {
        code: String,
        message: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use kuku_core::TouchSlotCommand;

    #[test]
    fn multitouch_and_desktop_pointer_packets_roundtrip_without_loss() {
        let pkt = KrpInputPacket::Multitouch {
            normalized: false,
            slots: vec![
                TouchSlotCommand {
                    slot: 0,
                    tracking_id: 11,
                    x: 320,
                    y: 780,
                    pressure: 1000,
                },
                TouchSlotCommand {
                    slot: 1,
                    tracking_id: -1,
                    x: 1400,
                    y: 500,
                    pressure: 0,
                },
            ],
        };
        let encoded = pkt.encode();
        assert_eq!(encoded.len(), 1 + 32);
        assert_eq!(KrpInputPacket::decode(&encoded).unwrap(), pkt);

        let mouse = KrpInputPacket::PointerMouse {
            relative: true,
            buttons: 0x01,
            x_or_dx: -18,
            y_or_dy: 42,
        };
        assert_eq!(KrpInputPacket::decode(&mouse.encode()).unwrap(), mouse);

        let wheel = KrpInputPacket::WheelScroll {
            line_units: false,
            dx: -12.5,
            dy: 48.0,
        };
        assert_eq!(KrpInputPacket::decode(&wheel.encode()).unwrap(), wheel);

        let pad = KrpInputPacket::Gamepad {
            buttons: 0x0000_0305,
            lx: -16_000,
            ly: 24_500,
            rx: 8_192,
            ry: -4_096,
            lt: 32_000,
            rt: 65_535,
        };
        assert_eq!(KrpInputPacket::decode(&pad.encode()).unwrap(), pad);

        let cursor = CursorShapeSync {
            shape: CursorShapeKind::Text,
            visible: true,
            hot_x: 4,
            hot_y: 12,
        };
        let cur_raw = cursor.encode();
        assert_eq!(cur_raw.len(), CURSOR_SHAPE_LEN);
        assert_eq!(CursorShapeSync::decode(&cur_raw).unwrap(), cursor);
        assert_eq!(cursor.shape.as_css_cursor(), "text");
    }

    #[test]
    fn video_frame_header_encodes_and_decodes_cleanly() {
        let hdr = VideoFrameHeader {
            codec: VideoFrameCodec::ZlibRgba,
            keyframe: true,
            yuv444: false,
            source_id: 0,
            rotation_deg: 90,
            width: 1920,
            height: 1080,
            seq: 42,
            payload_len: 5,
        };
        let raw = hdr.encode_with_payload(b"hello");
        let (decoded, body) = VideoFrameHeader::decode_packet(&raw).unwrap();
        assert_eq!(decoded, hdr);
        assert_eq!(body, b"hello");

        let ack = VideoFrameAck {
            acked_seq: 42,
            flags: VIDEO_ACK_FLAG_REQUEST_KEYFRAME,
            render_delay_ms: 17,
            ..Default::default()
        };
        let ack_raw = ack.encode();
        assert_eq!(ack_raw.len(), VIDEO_ACK_LEN);
        let ack_dec = VideoFrameAck::decode(&ack_raw).unwrap();
        assert_eq!(ack_dec, ack);
        assert!(ack_dec.requests_keyframe());

        let ack_ext = VideoFrameAck {
            acked_seq: 99,
            flags: 0,
            render_delay_ms: 8,
            rx_kbps_div8: 125, // 1000 kbps
            jitter_ms: 14,
        };
        let ext_raw = ack_ext.encode_auto();
        assert_eq!(ext_raw.len(), VIDEO_ACK_EXT_LEN);
        let ext_dec = VideoFrameAck::decode(&ext_raw).unwrap();
        assert_eq!(ext_dec, ack_ext);
        assert_eq!(ext_dec.reported_rx_bps(), Some(1_000_000));
    }

    #[test]
    fn launch_uri_roundtrips_scheme_and_universal_link() {
        let uri = RemoteAppLaunchUri {
            host: "mac-studio-01".into(),
            target: "vm-star-rail".into(),
            package_name: "com.miHoYo.hkrpg".into(),
            orientation: Some("landscape".into()),
            standalone: true,
            title: Some("崩坏：星穹铁道".into()),
            addr: Some("192.168.1.88:17582".into()),
        };
        let scheme = uri.to_scheme_url();
        assert!(scheme.starts_with("kukuremote://launch?"));
        assert_eq!(RemoteAppLaunchUri::parse(&scheme).unwrap(), uri);

        let universal = uri.to_universal_link();
        assert!(universal.starts_with("https://remote.kukuvm.com/launch?"));
        assert_eq!(RemoteAppLaunchUri::parse(&universal).unwrap(), uri);
    }

    #[test]
    fn entitlement_policy_switches_from_pioneer_free_to_narrowed_free() {
        let pioneer = EntitlementPolicy::pioneer_free();
        assert_eq!(pioneer.effective_fps(144, true), 144);
        assert_eq!(pioneer.effective_fps(120, false), 120);
        assert!(pioneer.allows_package_upload(2 * 1024 * 1024 * 1024));

        let narrowed = EntitlementPolicy::narrowed_standard_free();
        assert_eq!(narrowed.effective_fps(120, false), 30);
        assert_eq!(narrowed.effective_bitrate_kbps(20_000, true), 1_500);
        assert!(!narrowed.allows_package_upload(500 * 1024 * 1024));
    }

    #[test]
    fn android_three_flavors_have_distinct_application_ids() {
        assert_eq!(AndroidApkFlavor::Controller.application_id(), "com.kukuvm.remote");
        assert_eq!(AndroidApkFlavor::Agent.application_id(), "com.kukuvm.remote.agent");
        assert_eq!(AndroidApkFlavor::Full.application_id(), "com.kukuvm.remote.full");
        assert!(!AndroidApkFlavor::Controller.supports_agent_target());
        assert!(!AndroidApkFlavor::Agent.supports_controller_ui());
        assert!(AndroidApkFlavor::Full.supports_controller_ui() && AndroidApkFlavor::Full.supports_agent_target());
    }

    #[test]
    fn cloud_mesh_lease_and_relay_ticket_roundtrip() {
        let lease = DeviceMeshLease {
            lease_id: "lease-1".into(),
            user_id: "user-1".into(),
            email: "player@kukuvm.com".into(),
            device_id: "dev-mac-1".into(),
            node_kind: RemoteNodeKind::KukuVmInstance,
            apk_flavor: None,
            display_name: "Mac Studio".into(),
            os_platform: "macos-arm64".into(),
            public_key_hex: "deadbeef".into(),
            policy: EntitlementPolicy::pioneer_free(),
            issued_at_ms: 1_000,
            expires_at_ms: 1_000 + CLOUD_LEASE_TTL_MS,
            signature_hex: "sig".into(),
        };
        assert!(lease.is_valid_at(2_000));
        assert!(!lease.is_valid_at(1_000 + CLOUD_LEASE_TTL_MS));
        assert!(lease.canonical_signing_payload().contains("pioneer_free"));

        let ticket = RelaySessionTicket {
            session_id: "sess-42".into(),
            target_device_id: "dev-mac-1".into(),
            relay_ws_url: "ws://127.0.0.1:17680/v1/relay/sess-42".into(),
            controller_token: "ctrl".into(),
            host_token: "host".into(),
            policy: EntitlementPolicy::narrowed_standard_free(),
            created_at_ms: 1_000,
            relay_node_id: Some("hk-edge-1".into()),
            official_verified: true,
            standby_candidates: Vec::new(),
        };
        assert_eq!(
            ticket.controller_ws_url(),
            "ws://127.0.0.1:17680/v1/relay/sess-42?role=controller&token=ctrl"
        );
        assert_eq!(
            ticket.host_ws_url(),
            "ws://127.0.0.1:17680/v1/relay/sess-42?role=host&token=host"
        );

        let sig = SignalEnvelope::RelayOpen {
            session_id: "sess-42".into(),
            host_device_id: "dev-mac-1".into(),
            relay_ws_url: ticket.relay_ws_url.clone(),
            host_token: "host".into(),
            policy: EntitlementPolicy::pioneer_free(),
            is_self_hosted: false,
        };
        let encoded = serde_json::to_string(&sig).unwrap();
        let decoded: SignalEnvelope = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, sig);
    }

    #[test]
    fn official_relay_cert_ed25519_verification_and_self_hosted_policy() {
        use ed25519_dalek::SigningKey;

        let free = EntitlementPolicy::narrowed_standard_free();
        assert!(free.allow_self_hosted_relay);
        assert!(EntitlementPolicy::pioneer_free().allow_self_hosted_relay);

        let authority_secret = [7u8; 32];
        let signing = SigningKey::from_bytes(&authority_secret);
        let authority_pubkey_hex = hex_encode(&signing.verifying_key().to_bytes());
        let authority_secret_hex = hex_encode(&authority_secret);

        let mut cert = OfficialRelayNodeCert {
            node_id: "sg-edge-01".into(),
            display_name: "Singapore Edge 01".into(),
            region: "ap-southeast-1".into(),
            ws_url: "wss://sg-01.relay.kukuplay.example".into(),
            node_pubkey_hex: hex_encode(&[9u8; 32]),
            issued_at_ms: 10_000,
            expires_at_ms: 20_000,
            signature_hex: String::new(),
        };
        cert.sign_with_secret_hex(&authority_secret_hex).unwrap();
        assert!(cert
            .verify_with_authority_pubkey(&authority_pubkey_hex, 15_000)
            .is_ok());

        // Tampered ws_url must be rejected
        let mut tampered = cert.clone();
        tampered.ws_url = "wss://evil.example".into();
        assert!(tampered
            .verify_with_authority_pubkey(&authority_pubkey_hex, 15_000)
            .is_err());

        // Expired certificate must be rejected
        assert!(cert
            .verify_with_authority_pubkey(&authority_pubkey_hex, 20_000)
            .is_err());

        // Wrong authority key must be rejected
        let wrong_pubkey_hex = hex_encode(&SigningKey::from_bytes(&[8u8; 32]).verifying_key().to_bytes());
        assert!(cert
            .verify_with_authority_pubkey(&wrong_pubkey_hex, 15_000)
            .is_err());

        // Self-hosted bridge envelope roundtrips
        let bridge = SignalEnvelope::EphemeralSelfHostedBridge {
            target_device_id: "dev-target".into(),
            session_id: "sess-sh-1".into(),
            relay_ws_url: "ws://192.168.1.90:17690/v1/relay/sess-sh-1".into(),
            host_token: "custom-secret".into(),
        };
        let json = serde_json::to_string(&bridge).unwrap();
        assert_eq!(serde_json::from_str::<SignalEnvelope>(&json).unwrap(), bridge);

        let mac = hmac_sha256_hex(b"node-secret", b"payload-v1");
        assert_eq!(mac.len(), 64);
        assert_eq!(mac, hmac_sha256_hex(b"node-secret", b"payload-v1"));

        let punch = SignalEnvelope::PunchHoleRequest {
            target_device_id: "host-1".into(),
            session_id: "p2p-1".into(),
            controller_addrs: vec!["198.51.100.10:55123".into()],
        };
        let pj = serde_json::to_string(&punch).unwrap();
        assert_eq!(serde_json::from_str::<SignalEnvelope>(&pj).unwrap(), punch);
        assert_eq!(account_hint_for_user("user-123").len(), 16);

        let clip_req = KrpRpcRequest::SetClipboard {
            target_id: "primary".into(),
            text: "KuKu-Clipboard-Sync".into(),
        };
        let clip_json = serde_json::to_string(&clip_req).unwrap();
        assert!(clip_json.contains("set_clipboard"));
        let clip_msg = KrpRpcMessage::ClipboardData {
            target_id: "primary".into(),
            text: "KuKu-Clipboard-Sync".into(),
        };
        let msg_json = serde_json::to_string(&clip_msg).unwrap();
        assert!(msg_json.contains("clipboard_data"));

        let list_req = KrpRpcRequest::ListFiles {
            target_id: "vm-1".into(),
            path: Some("/sdcard/Download".into()),
        };
        let list_json = serde_json::to_string(&list_req).unwrap();
        assert!(list_json.contains("list_files"));
        let files_msg = KrpRpcMessage::FilesList {
            target_id: "vm-1".into(),
            current_path: "/sdcard/Download".into(),
            parent_path: Some("/sdcard".into()),
            entries: vec![RemoteFileEntry {
                name: "demo.txt".into(),
                path: "/sdcard/Download/demo.txt".into(),
                is_dir: false,
                size_bytes: 128,
                modified_ms: 1_700_000_000_000,
            }],
        };
        let files_json = serde_json::to_string(&files_msg).unwrap();
        assert!(files_json.contains("files_list"));
    }
}
