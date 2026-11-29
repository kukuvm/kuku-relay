//! `RemotePhoneVmControl` — Adapts a remote physical Android phone (or remote `KuKuVM` target)
//! into `kuku_core::VmInstanceControl` (`docs/08-KUKU-REMOTE-ARCHITECTURE.md` §2.2 & §6.1.B).
//!
//! Enables `KuKuVM` to mount any physical Android phone running `kuku-remote` (`agent` or `full` APK)
//! directly inside `VmManager`, reusing 100% of:
//! - L2 Multi-Instance Cross-Resolution Synchronizer (`SyncGroup` / `broadcast_multitouch_batch`),
//! - L3 7-type Keymap Profiles (`Tap`, `RapidTap`, `Joystick`, `CameraLook`, `AimedSkill`),
//! - L4 Macro Recording & Playback (`EventRecorder` / `PlaybackScheduler`),
//! while strictly rejecting VM-only hardware operations (`balloon`, `set_network_link`, Root).

use std::sync::Arc;

use kuku_core::{KukuError, Result, TouchSlotCommand, VmHandle, VmId, VmInstanceControl, VmLauncher, VmConfig};
use kuku_proto::NavActionCode;

use crate::client::KrpRemoteClient;

pub struct RemotePhoneVmControl {
    client: Arc<KrpRemoteClient>,
    target_id: String,
}

impl RemotePhoneVmControl {
    pub fn new(client: Arc<KrpRemoteClient>, target_id: impl Into<String>) -> Self {
        Self {
            client,
            target_id: target_id.into(),
        }
    }

    pub fn target_id(&self) -> &str {
        &self.target_id
    }
}

impl VmInstanceControl for RemotePhoneVmControl {
    fn send_touch(&mut self, x: u32, y: u32, pressure: u16) -> Result<()> {
        let tracking_id = if pressure == 0 { -1 } else { 0 };
        let cmd = TouchSlotCommand {
            slot: 0,
            tracking_id,
            x,
            y,
            pressure,
        };
        self.client
            .send_multitouch(&[cmd], false)
            .map_err(KukuError::Backend)
    }

    fn send_multitouch_batch(&mut self, events: &[TouchSlotCommand]) -> Result<()> {
        self.client
            .send_multitouch(events, false)
            .map_err(KukuError::Backend)
    }

    fn set_balloon(&mut self, _target_bytes: u64) -> Result<()> {
        Err(KukuError::InvalidConfig(
            "virtio-balloon memory reclamation is not supported on physical kuku-remote devices".into(),
        ))
    }

    fn set_network_link(&mut self, _up: bool) -> Result<()> {
        Err(KukuError::InvalidConfig(
            "QMP virtual NIC link toggle is not supported on physical kuku-remote devices".into(),
        ))
    }

    fn send_key(&mut self, key: &str, event_type: u8) -> Result<()> {
        // Trigger navigation actions on key-down (`event_type == 0` or `2` press+release).
        if event_type == 1 {
            return Ok(());
        }
        let nav = match key {
            "GoBack" | "Escape" | "BrowserBack" => Some(NavActionCode::Back),
            "GoHome" | "Home" => Some(NavActionCode::Home),
            "AppSwitch" | "Overview" | "Recent" => Some(NavActionCode::Recents),
            "AudioVolumeUp" => Some(NavActionCode::VolumeUp),
            "AudioVolumeDown" => Some(NavActionCode::VolumeDown),
            _ => None,
        };
        if let Some(code) = nav {
            self.client
                .send_nav_action(code)
                .map_err(KukuError::Backend)?;
        }
        Ok(())
    }

    fn set_rotation(&mut self, _degrees: f32) -> Result<()> {
        self.client
            .send_nav_action(NavActionCode::RotateScreen)
            .map_err(KukuError::Backend)
    }

    fn latest_frame(&self) -> Option<(u32, u32, u32, Vec<u8>)> {
        let f = self.client.frames.latest()?;
        Some((f.width, f.height, f.seq, (*f.rgba).clone()))
    }

    fn latest_frame_shared(&self) -> Option<(u32, u32, u32, Arc<Vec<u8>>)> {
        let f = self.client.frames.latest()?;
        Some((f.width, f.height, f.seq, f.rgba))
    }

    fn latest_frame_packet(&self) -> Option<Vec<u8>> {
        let pkt = self.client.frames.encode_live_packet(u32::MAX);
        if pkt.is_empty() {
            None
        } else {
            Some(pkt)
        }
    }

    fn latest_frame_meta(&self) -> Option<(u32, u32, u32)> {
        let f = self.client.frames.latest()?;
        Some((f.width, f.height, f.seq))
    }

    fn latest_frame_seq(&self) -> Option<u32> {
        self.client.frames.latest_seq()
    }

    fn shutdown(&mut self) -> Result<()> {
        self.client.disconnect();
        Ok(())
    }
}

/// Launcher wrapper used to attach an already-connected remote Android phone into a `VmManager`
/// during cross-resolution synchronizer & keymap integration tests or runtime sessions.
pub struct SingleRemotePhoneLauncher {
    pub client: Arc<KrpRemoteClient>,
    pub target_id: String,
}

impl VmLauncher for SingleRemotePhoneLauncher {
    fn launch(&self, config: &VmConfig) -> Result<VmHandle> {
        let ctrl = RemotePhoneVmControl::new(Arc::clone(&self.client), self.target_id.clone());
        Ok(VmHandle::new(
            config.id.clone(),
            None,
            format!("krp://{}/{}", self.client.addr, self.target_id),
            Box::new(ctrl),
        ))
    }
}

/// Helper to build a synthetic `VmConfig` representing a connected physical Android phone.
pub fn build_phone_shadow_vm_config(vm_id: VmId, name: &str, resolution: (u32, u32), hz: u32) -> VmConfig {
    VmConfig {
        id: vm_id,
        name: name.to_owned(),
        cores: 4,
        memory_mb: 2048,
        resolution: (resolution.0.max(320), resolution.1.max(320)),
        refresh_rate: hz.clamp(1, 144),
        image: kuku_core::ImageSelection::PureAosp { android_api: 35 },
        graphics: kuku_core::GraphicsMode::KosmicKrisp,
        root_enabled: false,
    }
}
