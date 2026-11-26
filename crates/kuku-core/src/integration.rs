//! External integration surface: adb endpoint discovery and root-status reporting.
//!
//! Architectural boundary (`docs/00-ARCHITECTURE.md` §1.1, `docs/03-DELIVERY-ROADMAP.md` G6):
//! this module is **pure domain data**. It never spawns `adb`; all subprocess work lives in
//! `kuku_qemu::adb::AdbClient` (禁令 2: Tauri commands must not touch `std::process::Command`).
//!
//! Red lines honoured here:
//! - Exposing an adb endpoint does **not** make `adb shell input` a sanctioned input path — KuKuVM's
//!   own touch/key path stays 100% QMP (禁令 3). External programs are responsible for their own use.
//! - Root is reported, never escalated with `adb root` (禁令 5): Play images are `user` builds, so
//!   root must come from the `rootAVD` + Magisk `ramdisk.img` pipeline.

use serde::{Deserialize, Serialize};

use crate::error::{KukuError, Result};

/// Default loopback host used by the Android Emulator's adb daemon.
pub const ADB_LOOPBACK_HOST: &str = "127.0.0.1";

/// Console port the Emulator allocates first (its adb daemon listens on `console + 1`).
pub const ADB_CONSOLE_PORT_BASE: u16 = 5554;

/// Where an external program can reach a running instance's adb daemon.
///
/// Produced by [`AdbEndpoint::from_serial`]; mirrors the value `probe_host_environment` and the
/// Tauri `get_adb_endpoint` command report so third-party tooling can `adb connect` without guessing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdbEndpoint {
    /// Emulator device serial, e.g. `emulator-5554`.
    pub serial: String,
    /// Host to connect to. The Emulator binds its adb daemon to loopback only.
    pub host: String,
    /// TCP port of the adb daemon (console port + 1).
    pub port: u16,
}

impl AdbEndpoint {
    /// Derives the endpoint from an Emulator serial (`emulator-<console_port>`).
    ///
    /// Returns `None` for serials that do not follow the Emulator convention (e.g. a USB device
    /// id), because such serials have no TCP endpoint to advertise.
    pub fn from_serial(serial: &str) -> Option<Self> {
        let console_port: u16 = serial.strip_prefix("emulator-")?.parse().ok()?;
        Some(Self {
            serial: serial.to_owned(),
            host: ADB_LOOPBACK_HOST.to_owned(),
            port: console_port.checked_add(1)?,
        })
    }

    /// `host:port` target suitable for `adb connect`.
    pub fn connect_target(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    /// Ready-to-run `adb connect` command for the UI / third-party tooling.
    pub fn connect_command(&self) -> String {
        format!("adb connect {}", self.connect_target())
    }
}

/// Magisk/root availability observed inside the guest.
///
/// `su_available` is the only field that reflects a real probe; the others are context for the UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootStatus {
    /// Whether `VmConfig.root_enabled` asked for the `rootAVD` Magisk pipeline.
    pub root_enabled_in_config: bool,
    /// `su` binary resolved inside the guest (`command -v su`).
    pub su_available: bool,
    /// `magisk` binary resolved inside the guest (`command -v magisk`).
    pub magisk_present: bool,
    /// Human-readable detail when probing failed or root is unavailable.
    pub detail: Option<String>,
}

impl RootStatus {
    /// Builds a status for an instance whose config never enabled root.
    pub fn disabled() -> Self {
        Self {
            root_enabled_in_config: false,
            su_available: false,
            magisk_present: false,
            detail: Some(
                "root_enabled=false: Play image uses a user build; enable Magisk Root in VM Developer settings first."
                    .to_owned(),
            ),
        }
    }

    /// Returns an error unless `su` is actually usable inside the guest.
    ///
    /// Used by the root-shell command so a missing Magisk patch fails fast with a readable message
    /// instead of a bare `adb` failure.
    pub fn require_su(&self) -> Result<()> {
        if self.su_available {
            return Ok(());
        }
        Err(KukuError::RootIncompatible(
            self.detail
                .clone()
                .unwrap_or_else(|| "guest does not expose `su`; root is not available".to_owned()),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derives_endpoint_from_emulator_serial() {
        let ep = AdbEndpoint::from_serial("emulator-5554").expect("endpoint");
        assert_eq!(ep.host, ADB_LOOPBACK_HOST);
        assert_eq!(ep.port, 5555);
        assert_eq!(ep.connect_target(), "127.0.0.1:5555");
        assert_eq!(ep.connect_command(), "adb connect 127.0.0.1:5555");
    }

    #[test]
    fn derives_second_instance_endpoint() {
        let ep = AdbEndpoint::from_serial("emulator-5556").expect("endpoint");
        assert_eq!(ep.port, 5557);
    }

    #[test]
    fn rejects_serials_without_a_tcp_endpoint() {
        assert!(AdbEndpoint::from_serial("R58M12345AB").is_none());
        assert!(AdbEndpoint::from_serial("emulator-abc").is_none());
        // u16 overflow guard: 65535 + 1 must not wrap to 0.
        assert!(AdbEndpoint::from_serial("emulator-65535").is_none());
    }

    #[test]
    fn root_status_disabled_is_not_available_and_fails_require_su() {
        let status = RootStatus::disabled();
        assert!(!status.su_available);
        assert!(!status.magisk_present);
        assert!(status.detail.is_some());
        let err = status.require_su().expect_err("must reject without su");
        assert!(matches!(err, KukuError::RootIncompatible(_)));
    }

    #[test]
    fn root_status_with_su_passes_require_su() {
        let status = RootStatus {
            root_enabled_in_config: true,
            su_available: true,
            magisk_present: true,
            detail: None,
        };
        assert!(status.require_su().is_ok());
    }
}
