//! Dynamic account entitlement & quota gate (`docs/08-KUKU-REMOTE-ARCHITECTURE.md` §8.1).
//!
//! In v1 (Pioneer Early-Access), all authenticated & LAN sessions receive [`EntitlementPolicy::pioneer_free`],
//! unlocking full high-FPS streaming, multi-host binding, and unlimited desktop app shortcuts at zero charge.
//! Future commercialization narrows only the server-issued `free` policy parameters without breaking wire compatibility.

use serde::{Deserialize, Serialize};

pub const KUKU_APP_DISPLAY_VERSION: &str = "0.1.5.0005";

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
