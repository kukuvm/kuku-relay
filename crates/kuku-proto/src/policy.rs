//! Dynamic account entitlement & quota gate (`docs/08-KUKU-REMOTE-ARCHITECTURE.md` §8.1).
//!
//! In v1 (Pioneer Early-Access), all authenticated & LAN sessions receive [`EntitlementPolicy::pioneer_free`],
//! unlocking full high-FPS streaming, multi-host binding, and unlimited desktop app shortcuts at zero charge.
//! Future commercialization narrows only the server-issued `free` policy parameters without breaking wire compatibility.

use serde::{Deserialize, Serialize};

pub const KUKU_APP_DISPLAY_VERSION: &str = "0.1.8.0014";

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntitlementPolicy {
    pub plan_id: String,
    pub badge_label: String,
    pub max_bound_nodes: u32,
    pub max_concurrent_streams: u32,
    pub max_lan_fps: u32,
    pub max_wan_height_px: u32,
    pub max_wan_fps: u32,
    pub max_stream_bitrate_kbps: u32,
    pub relay_rate_limit_kbps: u32,
    pub max_desktop_shortcuts: Option<u32>,
    pub max_apk_upload_mb: u32,
    pub allow_cross_device_sync: bool,
    /// Free users are explicitly allowed to route through customer self-hosted relay nodes without official throttling.
    #[serde(default = "default_true")]
    pub allow_self_hosted_relay: bool,
}

impl Default for EntitlementPolicy {
    fn default() -> Self {
        Self::pioneer_free()
    }
}

impl EntitlementPolicy {
    /// Default full-featured policy (`docs/08` §8.1).
    pub fn pioneer_free() -> Self {
        Self {
            plan_id: "pioneer_free".to_owned(),
            badge_label: format!("v{KUKU_APP_DISPLAY_VERSION}"),
            max_bound_nodes: 20,
            max_concurrent_streams: 8,
            max_lan_fps: 144,
            max_wan_height_px: 1440,
            max_wan_fps: 144,
            max_stream_bitrate_kbps: 40_000,
            relay_rate_limit_kbps: 40_000,
            max_desktop_shortcuts: None,
            max_apk_upload_mb: 4_096,
            allow_cross_device_sync: true,
            allow_self_hosted_relay: true,
        }
    }

    /// Reference narrowed tier for future commercialization verification tests (`docs/08` §9 R3 DoD).
    pub fn narrowed_standard_free() -> Self {
        Self {
            plan_id: "free".to_owned(),
            badge_label: "Standard".to_owned(),
            max_bound_nodes: 2,
            max_concurrent_streams: 1,
            max_lan_fps: 60,
            max_wan_height_px: 720,
            max_wan_fps: 30,
            max_stream_bitrate_kbps: 4_000,
            relay_rate_limit_kbps: 1_500,
            max_desktop_shortcuts: Some(2),
            max_apk_upload_mb: 200,
            allow_cross_device_sync: false,
            allow_self_hosted_relay: true,
        }
    }

    /// Clamps requested FPS according to whether the transport is LAN-direct or WAN.
    pub fn effective_fps(&self, requested_fps: u32, is_lan: bool) -> u32 {
        let cap = if is_lan {
            self.max_lan_fps
        } else {
            self.max_wan_fps
        };
        requested_fps.clamp(1, cap.max(1))
    }

    /// Clamps requested bitrate in kbps to the policy ceiling.
    pub fn effective_bitrate_kbps(&self, requested_kbps: u32, via_relay: bool) -> u32 {
        let mut cap = self.max_stream_bitrate_kbps.max(500);
        if via_relay {
            cap = cap.min(self.relay_rate_limit_kbps.max(500));
        }
        requested_kbps.clamp(500, cap)
    }

    /// Verifies whether uploading a package of `size_bytes` is allowed under this policy.
    pub fn allows_package_upload(&self, size_bytes: u64) -> bool {
        let limit_bytes = u64::from(self.max_apk_upload_mb) * 1024 * 1024;
        size_bytes <= limit_bytes
    }
}

fn default_profile_rev() -> u64 {
    1
}
fn default_profile_label() -> String {
    "balanced_default".to_owned()
}
fn default_stun_servers() -> Vec<String> {
    vec![
        "stun.qq.com:3478".to_owned(),
        "stun.miwifi.com:3478".to_owned(),
        "stun.cloudflare.com:3478".to_owned(),
    ]
}
fn default_stun_timeout_ms() -> u32 {
    160
}
fn default_lan_probe_timeout_ms() -> u32 {
    500
}
fn default_wan_probe_timeout_ms() -> u32 {
    900
}
fn default_lan_head_start_ms() -> u32 {
    120
}
fn default_ipv6_head_start_ms() -> u32 {
    140
}
fn default_relay_tiebreak_ms() -> u32 {
    120
}
fn default_wan_inflight_kb() -> u32 {
    512
}
fn default_lan_fps() -> u32 {
    60
}
fn default_wan_fps() -> u32 {
    60
}
fn default_relay_fps() -> u32 {
    60
}
fn default_lan_bitrate_kbps() -> u32 {
    16_000
}
fn default_wan_bitrate_kbps() -> u32 {
    6_000
}
fn default_relay_bitrate_kbps() -> u32 {
    4_500
}
fn default_wan_height_px() -> u32 {
    1080
}
fn default_multi_viewer_fps() -> u32 {
    60
}

/// Hot-reloadable, Cloud-pushed network transport, P2P race, and video QoS profile.
///
/// Allows operators to dynamically tune LAN/WAN/Relay P2P timeouts, STUN endpoints, IPv6/UDP
/// switches, congestion windows, and encoder presets across all connected clients in `<50ms`
/// over `/v1/signal` WebSocket + `/v1/public/network-profile` WITHOUT updating client binaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicNetworkProfile {
    #[serde(default = "default_profile_rev")]
    pub revision: u64,
    #[serde(default = "default_profile_label")]
    pub profile_label: String,
    #[serde(default)]
    pub updated_at_ms: u64,

    // --- 1. Connection & P2P Race Strategy ---
    #[serde(default = "default_true")]
    pub enable_ipv6_direct: bool,
    #[serde(default = "default_true")]
    pub enable_cgnat_direct: bool,
    #[serde(default = "default_true")]
    pub enable_stun_discovery: bool,
    #[serde(default = "default_stun_servers")]
    pub stun_servers: Vec<String>,
    #[serde(default = "default_stun_timeout_ms")]
    pub stun_timeout_ms: u32,
    #[serde(default = "default_true")]
    pub enable_udp_hole_punch: bool,
    #[serde(default = "default_true")]
    pub enable_tcp_simul_open: bool,
    #[serde(default)]
    pub force_relay_only: bool,
    #[serde(default = "default_lan_probe_timeout_ms")]
    pub lan_probe_timeout_ms: u32,
    #[serde(default = "default_wan_probe_timeout_ms")]
    pub wan_probe_timeout_ms: u32,
    #[serde(default = "default_lan_head_start_ms")]
    pub lan_head_start_ms: u32,
    #[serde(default = "default_ipv6_head_start_ms")]
    pub ipv6_head_start_ms: u32,
    #[serde(default)]
    pub wan_ipv4_head_start_ms: u32,
    #[serde(default = "default_relay_tiebreak_ms")]
    pub relay_p2p_tiebreak_ms: u32,

    // --- 2. Media Datagram Fast-Path & Congestion Window ---
    #[serde(default = "default_true")]
    pub enable_krp_udp_lan: bool,
    #[serde(default = "default_true")]
    pub enable_krp_udp_wan: bool,
    #[serde(default = "default_true")]
    pub enable_relay_udp: bool,
    #[serde(default = "default_true")]
    pub fec_enabled: bool,
    #[serde(default = "default_wan_inflight_kb")]
    pub wan_max_inflight_kb: u32,

    // --- 3. Adaptive Stream & Encoder Tuning ---
    #[serde(default = "default_lan_fps")]
    pub lan_default_fps: u32,
    #[serde(default = "default_wan_fps")]
    pub wan_p2p_default_fps: u32,
    #[serde(default = "default_relay_fps")]
    pub relay_default_fps: u32,
    #[serde(default = "default_lan_bitrate_kbps")]
    pub lan_auto_bitrate_kbps: u32,
    #[serde(default = "default_wan_bitrate_kbps")]
    pub wan_p2p_auto_bitrate_kbps: u32,
    #[serde(default = "default_relay_bitrate_kbps")]
    pub relay_auto_bitrate_kbps: u32,
    #[serde(default = "default_wan_height_px")]
    pub wan_max_height_px: u32,
    #[serde(default = "default_wan_height_px")]
    pub relay_max_height_px: u32,
    #[serde(default = "default_multi_viewer_fps")]
    pub multi_viewer_fps_cap: u32,
    #[serde(default)]
    pub win_prefer_hw_mft: bool,
}

impl Default for DynamicNetworkProfile {
    fn default() -> Self {
        Self {
            revision: 1,
            profile_label: default_profile_label(),
            updated_at_ms: 0,
            enable_ipv6_direct: true,
            enable_cgnat_direct: true,
            enable_stun_discovery: true,
            stun_servers: default_stun_servers(),
            stun_timeout_ms: default_stun_timeout_ms(),
            enable_udp_hole_punch: true,
            enable_tcp_simul_open: true,
            force_relay_only: false,
            lan_probe_timeout_ms: default_lan_probe_timeout_ms(),
            wan_probe_timeout_ms: default_wan_probe_timeout_ms(),
            lan_head_start_ms: default_lan_head_start_ms(),
            ipv6_head_start_ms: default_ipv6_head_start_ms(),
            wan_ipv4_head_start_ms: 0,
            relay_p2p_tiebreak_ms: default_relay_tiebreak_ms(),
            enable_krp_udp_lan: true,
            enable_krp_udp_wan: true,
            enable_relay_udp: true,
            fec_enabled: true,
            wan_max_inflight_kb: default_wan_inflight_kb(),
            lan_default_fps: default_lan_fps(),
            wan_p2p_default_fps: default_wan_fps(),
            relay_default_fps: default_relay_fps(),
            lan_auto_bitrate_kbps: default_lan_bitrate_kbps(),
            wan_p2p_auto_bitrate_kbps: default_wan_bitrate_kbps(),
            relay_auto_bitrate_kbps: default_relay_bitrate_kbps(),
            wan_max_height_px: default_wan_height_px(),
            relay_max_height_px: default_wan_height_px(),
            multi_viewer_fps_cap: default_multi_viewer_fps(),
            win_prefer_hw_mft: false,
        }
    }
}

impl DynamicNetworkProfile {
    /// Clamps all numeric knobs and STUN server lists to safe operational boundaries.
    pub fn sanitized(&self) -> Self {
        let mut out = self.clone();
        out.revision = out.revision.max(1);
        if out.profile_label.trim().is_empty() {
            out.profile_label = default_profile_label();
        }
        out.stun_servers = out
            .stun_servers
            .into_iter()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty() && s.contains(':') && s.len() <= 128)
            .take(6)
            .collect();
        if out.stun_servers.is_empty() {
            out.stun_servers = default_stun_servers();
        }
        out.stun_timeout_ms = out.stun_timeout_ms.clamp(60, 1500);
        out.lan_probe_timeout_ms = out.lan_probe_timeout_ms.clamp(150, 3000);
        out.wan_probe_timeout_ms = out.wan_probe_timeout_ms.clamp(250, 5000);
        out.lan_head_start_ms = out.lan_head_start_ms.clamp(0, 1500);
        out.ipv6_head_start_ms = out.ipv6_head_start_ms.clamp(0, 1500);
        out.wan_ipv4_head_start_ms = out.wan_ipv4_head_start_ms.clamp(0, 1500);
        out.relay_p2p_tiebreak_ms = out.relay_p2p_tiebreak_ms.clamp(0, 800);
        out.wan_max_inflight_kb = out.wan_max_inflight_kb.clamp(160, 4096);
        out.lan_default_fps = out.lan_default_fps.clamp(15, 144);
        out.wan_p2p_default_fps = out.wan_p2p_default_fps.clamp(15, 144);
        out.relay_default_fps = out.relay_default_fps.clamp(15, 120);
        out.lan_auto_bitrate_kbps = out.lan_auto_bitrate_kbps.clamp(1_500, 35_000);
        out.wan_p2p_auto_bitrate_kbps = out.wan_p2p_auto_bitrate_kbps.clamp(1_000, 25_000);
        out.relay_auto_bitrate_kbps = out.relay_auto_bitrate_kbps.clamp(800, 20_000);
        out.wan_max_height_px = if out.wan_max_height_px == 0 {
            0
        } else {
            out.wan_max_height_px.clamp(540, 2160)
        };
        out.relay_max_height_px = if out.relay_max_height_px == 0 {
            0
        } else {
            out.relay_max_height_px.clamp(540, 2160)
        };
        out.multi_viewer_fps_cap = out.multi_viewer_fps_cap.clamp(15, 120);
        out
    }
}
