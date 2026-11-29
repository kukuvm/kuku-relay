use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{KukuError, Result};

/// Minimum allowed vCPU cores per VM instance.
pub const MIN_CORES: u8 = 4;
/// Maximum allowed vCPU cores per VM instance.
pub const MAX_CORES: u8 = 8;

/// Minimum allowed guest memory in MiB.
pub const MIN_MEMORY_MB: u32 = 2048;
/// Maximum allowed guest memory in MiB.
pub const MAX_MEMORY_MB: u32 = 8192;

/// Default display resolution (width, height).
pub const DEFAULT_RESOLUTION: (u32, u32) = (1920, 1080);
/// Default display refresh rate in Hz.
pub const DEFAULT_REFRESH_RATE: u32 = 60;
/// Maximum display refresh rate written to EDID in Hz.
pub const MAX_REFRESH_RATE: u32 = 144;

/// Minimum Android API level supported by the `rootAVD` Magisk ramdisk patcher (API 29 / Android 10+).
/// API 28 (Android 9 Pie) is explicitly unsupported (`docs/07-ROOT-COMPATIBILITY-MATRIX.md`).
pub const MIN_ROOTAVD_ANDROID_API: u32 = 29;

/// Strongly-typed virtual machine identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct VmId(pub String);

impl VmId {
    /// Generates a new random UUIDv4-based `VmId`.
    pub fn new() -> Self {
        Self(Uuid::new_v4().to_string())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Default for VmId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for VmId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<String> for VmId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for VmId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

/// System image strategy for the Android guest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "strategy", rename_all = "snake_case")]
pub enum ImageSelection {
    /// Google Play Store ARM64 image + Magisk root injected via `rootAVD` ramdisk patching.
    PlayRoot { android_api: u32 },
    /// Pure AOSP ARM64 userdebug image without Google Play (supports standard `adb root`).
    PureAosp { android_api: u32 },
}

impl ImageSelection {
    pub fn android_api(&self) -> u32 {
        match self {
            Self::PlayRoot { android_api } | Self::PureAosp { android_api } => *android_api,
        }
    }

    pub fn is_play_root(&self) -> bool {
        matches!(self, Self::PlayRoot { .. })
    }
}

/// Host graphics translation mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum GraphicsMode {
    /// GLES 3.2 -> virglrenderer -> ANGLE (Vulkan) -> KosmicKrisp -> Metal 4.
    /// **P4+ exploration only** (`docs/00-ARCHITECTURE.md` §1.1): the first release runs on
    /// `android_sdk_metal` (Android Emulator → gfxstream → Metal), and this variant is retained as the
    /// historical selection value so persisted configs keep deserializing.
    #[default]
    KosmicKrisp,
}

/// Complete domain configuration for a KuKuVM virtual machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmConfig {
    pub id: VmId,
    pub name: String,
    /// vCPU core count: 4..=8, must not exceed host performance core count.
    pub cores: u8,
    /// Guest RAM in MiB: 2048..=8192.
    pub memory_mb: u32,
    /// Display resolution `(width, height)`, defaults to `(1920, 1080)`.
    pub resolution: (u32, u32),
    /// Display refresh rate written into virtio-gpu EDID, up to 144 Hz.
    pub refresh_rate: u32,
    /// Guest system image selection strategy.
    pub image: ImageSelection,
    /// Graphics backend mode (`KosmicKrisp`).
    pub graphics: GraphicsMode,
    /// Whether Magisk root via `rootAVD` ramdisk patching is enabled.
    /// Can only be `true` when `image` is `ImageSelection::PlayRoot`.
    pub root_enabled: bool,
}

/// Validates an identifier used as a filename stem or VM ID against path traversal and control bytes.
pub fn validate_safe_identifier(raw: &str, kind: &str) -> Result<()> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(KukuError::InvalidConfig(format!(
            "{kind} must be 1..=128 characters"
        )));
    }
    if trimmed.starts_with('.')
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(KukuError::InvalidConfig(format!(
            "{kind} contains unsafe path characters: {trimmed:?}"
        )));
    }
    Ok(())
}

impl VmConfig {
    /// Validates all domain constraints on this VM configuration (`docs/01-CRATE-CONTRACTS.md` & `docs/07-ROOT-COMPATIBILITY-MATRIX.md`).
    pub fn validate(&self) -> Result<()> {
        validate_safe_identifier(self.id.as_str(), "vm_id")?;

        if self.name.trim().is_empty() {
            return Err(KukuError::InvalidConfig(
                "VM name must not be empty".to_owned(),
            ));
        }

        if !(MIN_CORES..=MAX_CORES).contains(&self.cores) {
            return Err(KukuError::InvalidConfig(format!(
                "cores must be between {MIN_CORES} and {MAX_CORES}, got {}",
                self.cores
            )));
        }

        if !(MIN_MEMORY_MB..=MAX_MEMORY_MB).contains(&self.memory_mb) {
            return Err(KukuError::InvalidConfig(format!(
                "memory_mb must be between {MIN_MEMORY_MB} and {MAX_MEMORY_MB}, got {}",
                self.memory_mb
            )));
        }

        if self.resolution.0 == 0 || self.resolution.1 == 0 {
            return Err(KukuError::InvalidConfig(format!(
                "resolution dimensions must be non-zero, got {:?}",
                self.resolution
            )));
        }

        if self.refresh_rate == 0 || self.refresh_rate > MAX_REFRESH_RATE {
            return Err(KukuError::InvalidConfig(format!(
                "refresh_rate must be between 1 and {MAX_REFRESH_RATE} Hz, got {}",
                self.refresh_rate
            )));
        }

        if self.root_enabled && self.image.android_api() < MIN_ROOTAVD_ANDROID_API {
            return Err(KukuError::RootIncompatible(format!(
                "Android API {} is not supported by rootAVD ramdisk patching (minimum supported is API {MIN_ROOTAVD_ANDROID_API})",
                self.image.android_api()
            )));
        }

        if let ImageSelection::PlayRoot { android_api } = self.image {
            if android_api < MIN_ROOTAVD_ANDROID_API {
                return Err(KukuError::RootIncompatible(format!(
                    "Android API {android_api} is not supported by rootAVD ramdisk patching (minimum supported is API {MIN_ROOTAVD_ANDROID_API})"
                )));
            }
        }

        Ok(())
    }
}

/// Runtime filesystem paths required when launching a QEMU instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimePaths {
    /// Path to the QMP Unix domain socket for low-latency control & multitouch events.
    pub qmp_socket: String,
    /// Optional path to the guest ARM64 kernel (`kernel-ranchu`). Required by QEMU when passing `-initrd`.
    pub kernel_image: Option<PathBuf>,
    /// Optional kernel command-line arguments (`-append`).
    pub kernel_cmdline: Option<String>,
    /// Path to the shared read-only guest `system.img`.
    pub system_image: Option<PathBuf>,
    /// Optional path to the shared read-only guest `vendor.img`.
    pub vendor_image: Option<PathBuf>,
    /// Path to the shared read-only guest `ramdisk.img` (or `ramdisk-magisk.img` under `PlayRoot`).
    pub ramdisk_image: Option<PathBuf>,
    /// Path to the per-instance isolated writable `userdata.img` (`data_dir/instances/<vm-id>/userdata.img`).
    pub userdata_image: Option<PathBuf>,
    /// Optional per-instance writable `metadata` partition image (`encryptionkey.img` copy for Ranchu `a003c00`).
    pub metadata_image: Option<PathBuf>,
    /// Optional host path for guest serial console output (`-serial file:<path>`).
    pub serial_log: Option<PathBuf>,
    /// When true, places `system.img` and `metadata_image` on `virtio-blk-device` (MMIO `a003e00`/`a003c00`)
    /// so Android Ranchu `first_stage_mount` finds `/metadata` while `userdata.img` lands on `/dev/block/vdc`.
    pub use_ranchu_mmio_layout: bool,
    /// Directory containing `libkosmickrisp_icd.json`.
    pub icd_dir: Option<PathBuf>,
    /// Optional host folder mounted via `virtio-9p-pci` (`mount_tag=kuku_share`) for L5 zero-ADB disk sharing.
    pub shared_dir: Option<PathBuf>,
}

impl RuntimePaths {
    pub fn with_qmp_socket(qmp_socket: impl Into<String>) -> Self {
        Self {
            qmp_socket: qmp_socket.into(),
            kernel_image: None,
            kernel_cmdline: None,
            system_image: None,
            vendor_image: None,
            ramdisk_image: None,
            userdata_image: None,
            metadata_image: None,
            serial_log: None,
            use_ranchu_mmio_layout: false,
            icd_dir: None,
            shared_dir: None,
        }
    }
}

/// Output artifact paths produced by `kuku-image::ImageProvisioner`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvisionedImage {
    pub system: PathBuf,
    pub ramdisk: PathBuf,
    pub userdata: PathBuf,
}

/// Event payload emitted during image download and `rootAVD` patching.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvisionProgress {
    pub stage: String,
    pub percent: u8,
    pub message: String,
}

/// Lifecycle state of a managed VM instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VmStatus {
    Stopped,
    Starting,
    Running,
    Stopping,
    Failed { reason: String },
}

impl fmt::Display for VmStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stopped => f.write_str("stopped"),
            Self::Starting => f.write_str("starting"),
            Self::Running => f.write_str("running"),
            Self::Stopping => f.write_str("stopping"),
            Self::Failed { reason } => write!(f, "failed ({reason})"),
        }
    }
}

/// Lightweight summary projection for UI instance listing (`list_vms`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmSummary {
    pub id: VmId,
    pub name: String,
    pub status: VmStatus,
    pub cores: u8,
    pub memory_mb: u32,
    pub resolution: (u32, u32),
    pub refresh_rate: u32,
    pub image: ImageSelection,
    pub root_enabled: bool,
    pub is_primary: bool,
    /// Effective render frame cap (`None` = uncapped); `docs/03` G1.
    pub frame_cap: Option<u32>,
    /// Unix timestamp in milliseconds when the VM entered running state (`None` when stopped).
    #[serde(default)]
    pub started_at_ms: Option<u64>,
}

impl VmSummary {
    pub fn from_config_and_status(cfg: &VmConfig, status: VmStatus, is_primary: bool) -> Self {
        Self {
            id: cfg.id.clone(),
            name: cfg.name.clone(),
            status,
            cores: cfg.cores,
            memory_mb: cfg.memory_mb,
            resolution: cfg.resolution,
            refresh_rate: cfg.refresh_rate,
            image: cfg.image.clone(),
            root_enabled: cfg.root_enabled,
            is_primary,
            // Effective frame cap; filled in by `VmManager::list` (`docs/03` G1).
            frame_cap: None,
            started_at_ms: None,
        }
    }
}

/// Partial configuration update applied to many instances at once
/// (`docs/03-DELIVERY-ROADMAP.md` G2 `batch_update_config`).
///
/// Every field is optional: `None` leaves the instance's current value untouched. `id` and `image`
/// are intentionally absent — switching an image selection requires a fresh provision pipeline and
/// is not a batch operation. The merged config must still pass [`VmConfig::validate`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmConfigPatch {
    /// New display name.
    pub name: Option<String>,
    /// New vCPU core count.
    pub cores: Option<u8>,
    /// New guest RAM in MiB.
    pub memory_mb: Option<u32>,
    /// New display resolution `(width, height)`.
    pub resolution: Option<(u32, u32)>,
    /// New display refresh rate in Hz.
    pub refresh_rate: Option<u32>,
    /// New Magisk root intent.
    pub root_enabled: Option<bool>,
}

impl VmConfigPatch {
    /// Returns `true` when the patch carries no changes at all.
    pub fn is_empty(&self) -> bool {
        self.name.is_none()
            && self.cores.is_none()
            && self.memory_mb.is_none()
            && self.resolution.is_none()
            && self.refresh_rate.is_none()
            && self.root_enabled.is_none()
    }

    /// Returns a patched copy of `cfg`.
    ///
    /// Validation is deliberately left to the caller so a batch operation can report per-instance
    /// errors instead of aborting the whole batch.
    pub fn apply_to(&self, cfg: &VmConfig) -> VmConfig {
        let mut next = cfg.clone();
        if let Some(name) = &self.name {
            next.name = name.clone();
        }
        if let Some(cores) = self.cores {
            next.cores = cores;
        }
        if let Some(memory_mb) = self.memory_mb {
            next.memory_mb = memory_mb;
        }
        if let Some(resolution) = self.resolution {
            next.resolution = resolution;
        }
        if let Some(refresh_rate) = self.refresh_rate {
            next.refresh_rate = refresh_rate;
        }
        if let Some(root_enabled) = self.root_enabled {
            next.root_enabled = root_enabled;
        }
        next
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_valid_config() -> VmConfig {
        VmConfig {
            id: VmId::from("vm-test-01"),
            name: "Arknights-144Hz".to_owned(),
            cores: 6,
            memory_mb: 4096,
            resolution: DEFAULT_RESOLUTION,
            refresh_rate: 120,
            image: ImageSelection::PlayRoot { android_api: 35 },
            graphics: GraphicsMode::KosmicKrisp,
            root_enabled: true,
        }
    }

    #[test]
    fn valid_play_root_config_passes() {
        let cfg = sample_valid_config();
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn rejects_out_of_range_cores() {
        let mut cfg = sample_valid_config();
        cfg.cores = 2;
        assert!(cfg.validate().is_err());
        cfg.cores = 12;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn rejects_out_of_range_memory() {
        let mut cfg = sample_valid_config();
        cfg.memory_mb = 1024;
        assert!(cfg.validate().is_err());
        cfg.memory_mb = 16384;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn rejects_refresh_rate_above_144() {
        let mut cfg = sample_valid_config();
        cfg.refresh_rate = 165;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn allows_root_toggle_on_pure_aosp_lite_api_29_plus_and_rejects_api_28() {
        let mut cfg = sample_valid_config();
        cfg.image = ImageSelection::PureAosp { android_api: 32 };
        cfg.root_enabled = true;
        assert!(cfg.validate().is_ok());

        cfg.root_enabled = false;
        assert!(cfg.validate().is_ok());

        cfg.image = ImageSelection::PureAosp { android_api: 28 };
        cfg.root_enabled = true;
        assert!(matches!(cfg.validate(), Err(KukuError::RootIncompatible(_))));
    }

    #[test]
    fn rejects_api_28_play_root_upfront() {
        let mut cfg = sample_valid_config();
        cfg.image = ImageSelection::PlayRoot { android_api: 28 };
        let err = cfg.validate().unwrap_err();
        assert!(matches!(err, KukuError::RootIncompatible(_)));
    }
}
