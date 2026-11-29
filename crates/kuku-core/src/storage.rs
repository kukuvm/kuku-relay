use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{KukuError, Result};
use crate::playback::AutomationScript;
use crate::vm::{DEFAULT_RESOLUTION, VmConfig, VmId};

fn default_true() -> bool {
    true
}

fn default_bg_fps() -> u32 {
    15
}

fn default_close_action() -> String {
    "ask".to_owned()
}

fn default_viewport_cursor() -> String {
    "default".to_owned()
}

fn default_mcp_port() -> u16 {
    17580
}

fn default_remote_port() -> u16 {
    17582
}

/// Detects the host OS preferred language tag (`AppleLanguages` / `AppleLocale` on macOS,
/// or `LC_ALL` / `LANG`), falling back cleanly to `"en-US"`.
pub fn detect_os_locale_tag() -> String {
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = std::process::Command::new("defaults")
            .args(["read", "-g", "AppleLanguages"])
            .output()
        {
            if out.status.success() {
                let txt = String::from_utf8_lossy(&out.stdout);
                for line in txt.lines() {
                    let clean = line
                        .trim()
                        .trim_matches(|c| matches!(c, '(' | ')' | ',' | '"' | '\'' | ' '));
                    if !clean.is_empty() {
                        return clean.replace('_', "-");
                    }
                }
            }
        }
        if let Ok(out) = std::process::Command::new("defaults")
            .args(["read", "-g", "AppleLocale"])
            .output()
        {
            if out.status.success() {
                let clean = String::from_utf8_lossy(&out.stdout)
                    .trim()
                    .trim_matches('"')
                    .to_owned();
                if !clean.is_empty() {
                    let tag = clean.split('@').next().unwrap_or(&clean).replace('_', "-");
                    if !tag.is_empty() {
                        return tag;
                    }
                }
            }
        }
    }
    for env_key in ["LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(raw) = std::env::var(env_key) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("C") && !trimmed.eq_ignore_ascii_case("POSIX") {
                let bare = trimmed
                    .split('.')
                    .next()
                    .unwrap_or(trimmed)
                    .split('@')
                    .next()
                    .unwrap_or(trimmed)
                    .replace('_', "-");
                if !bare.is_empty() {
                    return bare;
                }
            }
        }
    }
    "en-US".to_owned()
}

fn default_language() -> String {
    let tag = detect_os_locale_tag();
    let lower = tag.to_ascii_lowercase();
    if lower.starts_with("zh") {
        "zh-CN".to_owned()
    } else if lower.starts_with("en") {
        "en-US".to_owned()
    } else {
        tag
    }
}

fn default_theme() -> String {
    "dark".to_owned()
}

fn default_gpu_acceleration_mode() -> String {
    "hardware".to_owned()
}

/// Persistent global emulator preferences stored at `data_dir/settings.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSettings {
    pub schema_version: u32,
    pub display_backend: String,
    pub shared_dir: Option<PathBuf>,
    pub default_cores: u8,
    pub default_memory_mb: u32,
    pub default_resolution: (u32, u32),
    pub default_refresh_rate: u32,
    pub active_keymap_package: String,
    pub tos_acknowledged: bool,
    /// Maps newly posted Android guest notifications to macOS Notification Center (default: false).
    #[serde(default)]
    pub mirror_guest_notifications: bool,
    /// Displays an FPS counter pill over the live guest viewport (default: false).
    #[serde(default)]
    pub show_fps_overlay: bool,
    /// Automatically adjusts guest/window orientation on rotate requests (default: true).
    #[serde(default = "default_true")]
    pub auto_rotate_window: bool,
    /// Enables G1 background frame rate throttling when unfocused (default: true).
    #[serde(default = "default_true")]
    pub background_throttle_enabled: bool,
    /// Target FPS cap for unfocused/background instances (default: 15).
    #[serde(default = "default_bg_fps")]
    pub background_frame_cap: u32,
    /// Mutes guest audio stream when KuKuVM window is blurred or minimized (default: false).
    #[serde(default)]
    pub mute_on_minimize: bool,
    /// Allocates Android Emulator ports starting at 5554/5555 when true (default: true).
    #[serde(default = "default_true")]
    pub prefer_default_adb_port: bool,
    /// Enables the `Cmd+Shift+H` Boss Key to hide/restore all KuKuVM windows (default: true).
    #[serde(default = "default_true")]
    pub boss_key_enabled: bool,
    /// Prevents macOS App Nap while instances run in the background (default: true).
    #[serde(default = "default_true")]
    pub prevent_app_nap: bool,
    /// Shows a confirmation dialog before closing while VMs are still running (default: false).
    #[serde(default)]
    pub confirm_on_exit: bool,
    /// Action on closing main window: `"ask"` | `"minimize_to_tray"` | `"exit"` (default: `"ask"`).
    #[serde(default = "default_close_action")]
    pub close_action: String,
    /// Enables HiDPI Retina WebGL contrast-adaptive sharpening for sharper guest rendering (default: true).
    #[serde(default = "default_true")]
    pub display_sharpening: bool,
    /// Guest viewport mouse cursor style: `"default"` | `"dot"` | `"ring"` | `"pointer"` | `"crosshair"`.
    #[serde(default = "default_viewport_cursor")]
    pub viewport_cursor: String,
    /// Enables the built-in loopback MCP HTTP/SSE debugging server (default: true).
    #[serde(default = "default_true")]
    pub mcp_enabled: bool,
    /// Loopback TCP port for KuKuVM's built-in MCP HTTP/SSE server (default: 17580).
    #[serde(default = "default_mcp_port")]
    pub mcp_port: u16,
    /// Whether newly created VMs enable Magisk Root by default (default: false; Root is optional).
    #[serde(default)]
    pub default_root_enabled: bool,
    /// Automatically installs bundled open-source third-party app stores (F-Droid & Aurora Store) once on first VM boot.
    #[serde(default = "default_true")]
    pub auto_install_open_stores: bool,
    /// Applies deep Android OS responsiveness & render optimizations automatically after VM boot (default: true).
    #[serde(default = "default_true")]
    pub deep_optimize_guest: bool,
    /// UI language code matching `src/i18n/locales/*.json` (e.g. `"zh-CN"` or `"en-US"`).
    /// Also seeds the initial Android OS locale for newly initialized VMs.
    #[serde(default = "default_language")]
    pub language: String,
    /// UI appearance theme: `"dark"` | `"light"` | `"system"` (default: `"dark"`).
    /// Synchronized live with Android internal desktop (`ui_night_mode`).
    #[serde(default = "default_theme")]
    pub theme: String,
    /// GPU rendering acceleration mode: `"hardware"` (Apple GPU hardware acceleration, default)
    /// or `"compatible"` (software ANGLE OpenGL ES 3.1 compatibility fallback).
    #[serde(default = "default_gpu_acceleration_mode")]
    pub gpu_acceleration_mode: String,
    /// Enables Apple VideoToolbox hardware video decoding (`ANDROID_EMU_MEDIA_DECODER_VTB`) on host GPU (default: true).
    #[serde(default = "default_true")]
    pub hardware_video_decode: bool,
    /// Enables the built-in `kuku-remote` Host Agent (`KRP v1`) so authorized devices can control VMs (default: true).
    #[serde(default = "default_true")]
    pub remote_enabled: bool,
    /// TCP port for the built-in `kuku-remote` Host Agent (default: 17582).
    #[serde(default = "default_remote_port")]
    pub remote_port: u16,
    /// Optional 6-digit unattended remote security PIN (empty = LAN open / mesh-token only).
    #[serde(default)]
    pub remote_security_pin: String,
    /// Optional custom host display name advertised to `kuku-remote` peers.
    #[serde(default)]
    pub remote_device_name: String,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            schema_version: 1,
            display_backend: "embedded".to_owned(),
            shared_dir: None,
            default_cores: 4,
            default_memory_mb: 4096,
            default_resolution: DEFAULT_RESOLUTION,
            default_refresh_rate: 144,
            active_keymap_package: "com.kukuvm.default".to_owned(),
            tos_acknowledged: false,
            mirror_guest_notifications: false,
            show_fps_overlay: false,
            auto_rotate_window: true,
            background_throttle_enabled: true,
            background_frame_cap: 15,
            mute_on_minimize: false,
            prefer_default_adb_port: true,
            boss_key_enabled: true,
            prevent_app_nap: true,
            confirm_on_exit: false,
            close_action: default_close_action(),
            display_sharpening: true,
            viewport_cursor: default_viewport_cursor(),
            mcp_enabled: true,
            mcp_port: default_mcp_port(),
            default_root_enabled: false,
            auto_install_open_stores: true,
            deep_optimize_guest: true,
            language: default_language(),
            theme: default_theme(),
            gpu_acceleration_mode: default_gpu_acceleration_mode(),
            hardware_video_decode: true,
            remote_enabled: true,
            remote_port: default_remote_port(),
            remote_security_pin: String::new(),
            remote_device_name: String::new(),
        }
    }
}

/// Generates a 15-digit Luhn-valid IMEI string from an arbitrary numeric seed.
pub fn generate_luhn_imei(seed: u64) -> String {
    let mut digits = [0u8; 14];
    // Prefix with realistic TAC `867139`
    let prefix = [8u8, 6, 7, 1, 3, 9];
    digits[..6].copy_from_slice(&prefix);
    let mut v = seed ^ 0x5A5A_1234_9E37_79B9;
    for d in &mut digits[6..] {
        v = v.wrapping_mul(6364136223846793005).wrapping_add(1);
        *d = ((v >> 32) % 10) as u8;
    }
    let mut sum = 0u32;
    for (idx, &d) in digits.iter().enumerate() {
        let val = if idx % 2 == 1 {
            let doubled = d * 2;
            (doubled / 10) + (doubled % 10)
        } else {
            d
        };
        sum += u32::from(val);
    }
    let check = ((10 - (sum % 10)) % 10) as u8;
    let mut out = String::with_capacity(15);
    for d in digits {
        out.push(char::from(b'0' + d));
    }
    out.push(char::from(b'0' + check));
    out
}

/// Per-instance device identity, display density, and developer flags persisted under
/// `data_dir/profiles_vm/<vm-id>.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VmDeviceProfile {
    pub use_preset_model: bool,
    pub brand: String,
    pub model: String,
    pub device_code: String,
    pub imei: String,
    pub phone_number: String,
    /// `"auto" | "low" | "medium" | "high"`
    pub gpu_tier: String,
    /// `"tablet" | "phone" | "custom"`
    pub screen_preset_category: String,
    pub dpi: Option<u32>,
    /// Boots emulator with `-writable-system` when true (default: false for faster multi-instance).
    pub writable_system: bool,
    /// Display cutout simulation: `"none" | "tall" | "corner" | "double"`.
    pub notch_mode: String,
    /// Optional shortcut name suffix & corner badge label for macOS `.app` shortcuts (e.g. `"大号"`, `"2号"`).
    pub shortcut_badge_text: String,
    /// Corner badge pill background color for macOS `.app` shortcuts (`#rrggbb`, default `"#10b981"`).
    pub shortcut_badge_color: String,
    /// Optional per-VM Android guest OS locale override (e.g. `"en-US"`, `"zh-Hans-CN"`).
    /// When `None`, the guest OS keeps whatever locale it was initialized with (seeded from `AppSettings.language` on first boot).
    pub guest_locale: Option<String>,
}

impl Default for VmDeviceProfile {
    fn default() -> Self {
        Self {
            use_preset_model: true,
            brand: "Xiaomi".to_owned(),
            model: "MIX Fold 3".to_owned(),
            device_code: "2308CPXD0C".to_owned(),
            imei: generate_luhn_imei(20261123),
            phone_number: String::new(),
            gpu_tier: "high".to_owned(),
            screen_preset_category: "tablet".to_owned(),
            dpi: None,
            writable_system: false,
            notch_mode: "none".to_owned(),
            shortcut_badge_text: String::new(),
            shortcut_badge_color: "#10b981".to_owned(),
            guest_locale: None,
        }
    }
}

/// UI-only instance grouping (`docs/03-DELIVERY-ROADMAP.md` G2).
///
/// Groups organise the multi-instance panel and **never** affect lifecycle, admission or runtime
/// semantics. Membership is stored here rather than on `VmConfig` so a group edit cannot invalidate
/// an instance configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmGroup {
    /// Stable group identifier (slug, unique within the workspace).
    pub id: String,
    /// Display name.
    pub name: String,
    /// Optional UI accent colour (`#rrggbb`).
    pub color: Option<String>,
    /// Whether the group is collapsed in the panel.
    pub collapsed: bool,
    /// Instances belonging to this group, in display order.
    pub member_ids: Vec<VmId>,
}

impl VmGroup {
    /// Creates an empty, expanded group.
    pub fn new(id: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            color: None,
            collapsed: false,
            member_ids: Vec::new(),
        }
    }

    /// Replaces the membership list.
    pub fn with_members(mut self, member_ids: Vec<VmId>) -> Self {
        self.member_ids = member_ids;
        self
    }

    /// Returns `true` when `id` belongs to this group.
    pub fn contains(&self, id: &VmId) -> bool {
        self.member_ids.iter().any(|member| member == id)
    }
}

/// Synchronizer group coordinating a primary instance and followers (`docs/06-MULTI-INSTANCE-MODEL.md`).
///
/// Multiple groups can be enabled simultaneously, allowing different VM groups with distinct
/// primaries to run synchronized manual inputs or automation scripts in parallel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncGroup {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub primary_id: Option<VmId>,
    pub member_ids: Vec<VmId>,
}

impl SyncGroup {
    pub fn new(id: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            enabled: false,
            primary_id: None,
            member_ids: Vec::new(),
        }
    }

    pub fn contains_member(&self, id: &VmId) -> bool {
        self.primary_id.as_ref() == Some(id) || self.member_ids.iter().any(|m| m == id)
    }

    pub fn all_member_ids(&self) -> Vec<VmId> {
        let mut out = Vec::with_capacity(self.member_ids.len() + 1);
        if let Some(ref p) = self.primary_id {
            out.push(p.clone());
        }
        for id in &self.member_ids {
            if !out.contains(id) {
                out.push(id.clone());
            }
        }
        out
    }
}

/// Default trash retention period in days before deleted instances are auto-purged.
pub const TRASH_RETENTION_DAYS: u64 = 30;
pub const TRASH_RETENTION_MS: u64 = TRASH_RETENTION_DAYS * 24 * 60 * 60 * 1000;

/// Metadata record for a soft-deleted VM held in `data_dir/trash/vms/<id>.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrashedVmRecord {
    pub config: VmConfig,
    #[serde(default)]
    pub profile: VmDeviceProfile,
    pub deleted_at_ms: u64,
    pub expires_at_ms: u64,
    #[serde(default)]
    pub disk_bytes: u64,
}

/// Returns current Unix epoch milliseconds.
pub fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Pure-Rust file-backed persistence helper for VM configurations, global settings, and L4 automation scripts.
pub struct WorkspaceStore;

impl WorkspaceStore {
    pub fn settings_path(data_dir: &Path) -> PathBuf {
        data_dir.join("settings.json")
    }

    pub fn load_settings(data_dir: &Path) -> AppSettings {
        let path = Self::settings_path(data_dir);
        std::fs::read_to_string(&path)
            .ok()
            .and_then(|raw| serde_json::from_str::<AppSettings>(&raw).ok())
            .unwrap_or_default()
    }

    pub fn save_settings(data_dir: &Path, settings: &AppSettings) -> Result<()> {
        std::fs::create_dir_all(data_dir)?;
        let json = serde_json::to_string_pretty(settings).map_err(|err| {
            KukuError::InvalidConfig(format!("Failed to serialize AppSettings: {err}"))
        })?;
        std::fs::write(Self::settings_path(data_dir), json)?;
        Ok(())
    }

    pub fn vms_dir(data_dir: &Path) -> PathBuf {
        data_dir.join("vms")
    }

    pub fn save_vm_config(data_dir: &Path, config: &VmConfig) -> Result<()> {
        crate::vm::validate_safe_identifier(config.id.as_str(), "vm_id")?;
        let dir = Self::vms_dir(data_dir);
        std::fs::create_dir_all(&dir)?;
        let path = dir.join(format!("{}.json", config.id.as_str()));
        let json = serde_json::to_string_pretty(config).map_err(|err| {
            KukuError::InvalidConfig(format!("Failed to serialize VmConfig: {err}"))
        })?;
        std::fs::write(path, json)?;
        Ok(())
    }

    pub fn remove_vm_config(data_dir: &Path, id: &VmId) -> Result<()> {
        crate::vm::validate_safe_identifier(id.as_str(), "vm_id")?;
        let path = Self::vms_dir(data_dir).join(format!("{}.json", id.as_str()));
        if path.exists() {
            std::fs::remove_file(path)?;
        }
        let prof = Self::vm_profiles_dir(data_dir).join(format!("{}.json", id.as_str()));
        if prof.exists() {
            let _ = std::fs::remove_file(prof);
        }
        Ok(())
    }

    pub fn vm_profiles_dir(data_dir: &Path) -> PathBuf {
        data_dir.join("profiles_vm")
    }

    pub fn load_vm_profile(data_dir: &Path, id: &VmId) -> VmDeviceProfile {
        let path = Self::vm_profiles_dir(data_dir).join(format!("{}.json", id.as_str()));
        std::fs::read_to_string(path)
            .ok()
            .and_then(|raw| serde_json::from_str::<VmDeviceProfile>(&raw).ok())
            .unwrap_or_default()
    }

    pub fn save_vm_profile(
        data_dir: &Path,
        id: &VmId,
        profile: &VmDeviceProfile,
    ) -> Result<()> {
        crate::vm::validate_safe_identifier(id.as_str(), "vm_id")?;
        let dir = Self::vm_profiles_dir(data_dir);
        std::fs::create_dir_all(&dir)?;
        let path = dir.join(format!("{}.json", id.as_str()));
        let json = serde_json::to_string_pretty(profile).map_err(|err| {
            KukuError::InvalidConfig(format!("Failed to serialize VmDeviceProfile: {err}"))
        })?;
        std::fs::write(path, json)?;
        Ok(())
    }

    /// Path of the UI group definitions (`groups.json`).
    pub fn groups_path(data_dir: &Path) -> PathBuf {
        data_dir.join("groups.json")
    }

    /// Persists the UI group definitions, replacing any previous file.
    pub fn save_groups(data_dir: &Path, groups: &[VmGroup]) -> Result<()> {
        std::fs::create_dir_all(data_dir)?;
        let json = serde_json::to_string_pretty(groups).map_err(|err| {
            KukuError::InvalidConfig(format!("Failed to serialize VmGroup list: {err}"))
        })?;
        std::fs::write(Self::groups_path(data_dir), json)?;
        Ok(())
    }

    /// Path of the synchronizer group definitions (`sync-groups.json`).
    pub fn sync_groups_path(data_dir: &Path) -> PathBuf {
        data_dir.join("sync-groups.json")
    }

    pub fn save_sync_groups(data_dir: &Path, groups: &[SyncGroup]) -> Result<()> {
        std::fs::create_dir_all(data_dir)?;
        let json = serde_json::to_string_pretty(groups).map_err(|err| {
            KukuError::InvalidConfig(format!("Failed to serialize SyncGroup list: {err}"))
        })?;
        std::fs::write(Self::sync_groups_path(data_dir), json)?;
        Ok(())
    }

    pub fn load_sync_groups(data_dir: &Path) -> Vec<SyncGroup> {
        std::fs::read_to_string(Self::sync_groups_path(data_dir))
            .ok()
            .and_then(|raw| serde_json::from_str::<Vec<SyncGroup>>(&raw).ok())
            .unwrap_or_default()
    }

    pub fn trash_dir(data_dir: &Path) -> PathBuf {
        data_dir.join("trash")
    }

    pub fn trash_vms_dir(data_dir: &Path) -> PathBuf {
        Self::trash_dir(data_dir).join("vms")
    }

    pub fn save_trashed_vm(data_dir: &Path, record: &TrashedVmRecord) -> Result<()> {
        crate::vm::validate_safe_identifier(record.config.id.as_str(), "vm_id")?;
        let dir = Self::trash_vms_dir(data_dir);
        std::fs::create_dir_all(&dir)?;
        let path = dir.join(format!("{}.json", record.config.id.as_str()));
        let json = serde_json::to_string_pretty(record).map_err(|err| {
            KukuError::InvalidConfig(format!("Failed to serialize TrashedVmRecord: {err}"))
        })?;
        std::fs::write(path, json)?;
        Ok(())
    }

    pub fn load_trashed_vm(data_dir: &Path, id: &VmId) -> Option<TrashedVmRecord> {
        crate::vm::validate_safe_identifier(id.as_str(), "vm_id").ok()?;
        let path = Self::trash_vms_dir(data_dir).join(format!("{}.json", id.as_str()));
        std::fs::read_to_string(path)
            .ok()
            .and_then(|raw| serde_json::from_str::<TrashedVmRecord>(&raw).ok())
    }

    pub fn list_trashed_vms(data_dir: &Path) -> Vec<TrashedVmRecord> {
        let dir = Self::trash_vms_dir(data_dir);
        let Ok(entries) = std::fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut items = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("json") {
                if let Ok(raw) = std::fs::read_to_string(&path) {
                    if let Ok(rec) = serde_json::from_str::<TrashedVmRecord>(&raw) {
                        items.push(rec);
                    }
                }
            }
        }
        items.sort_by(|a, b| b.deleted_at_ms.cmp(&a.deleted_at_ms));
        items
    }

    pub fn remove_trashed_vm_record(data_dir: &Path, id: &VmId) -> Result<()> {
        crate::vm::validate_safe_identifier(id.as_str(), "vm_id")?;
        let path = Self::trash_vms_dir(data_dir).join(format!("{}.json", id.as_str()));
        if path.exists() {
            std::fs::remove_file(path)?;
        }
        Ok(())
    }

    /// Loads the UI group definitions; a missing or corrupt file yields an empty list.
    pub fn load_groups(data_dir: &Path) -> Vec<VmGroup> {
        std::fs::read_to_string(Self::groups_path(data_dir))
            .ok()
            .and_then(|raw| serde_json::from_str::<Vec<VmGroup>>(&raw).ok())
            .unwrap_or_default()
    }

    /// Path of the persisted multi-instance display order (`instance-order.json`).
    pub fn instance_order_path(data_dir: &Path) -> PathBuf {
        data_dir.join("instance-order.json")
    }

    /// Persists the display order produced by `VmManager::reorder_instances`.
    pub fn save_instance_order(data_dir: &Path, order: &[VmId]) -> Result<()> {
        std::fs::create_dir_all(data_dir)?;
        let json = serde_json::to_string_pretty(order).map_err(|err| {
            KukuError::InvalidConfig(format!("Failed to serialize instance order: {err}"))
        })?;
        std::fs::write(Self::instance_order_path(data_dir), json)?;
        Ok(())
    }

    /// Loads the persisted display order; a missing or corrupt file yields an empty list.
    pub fn load_instance_order(data_dir: &Path) -> Vec<VmId> {
        std::fs::read_to_string(Self::instance_order_path(data_dir))
            .ok()
            .and_then(|raw| serde_json::from_str::<Vec<VmId>>(&raw).ok())
            .unwrap_or_default()
    }

    /// Path of the persisted per-instance virtual location map (`locations.json`, `docs/03` G5-1).
    pub fn locations_path(data_dir: &Path) -> PathBuf {
        data_dir.join("locations.json")
    }

    /// Persists the per-instance virtual location so it survives a restart.
    pub fn save_locations(
        data_dir: &Path,
        locations: &std::collections::HashMap<VmId, crate::location::LocationSource>,
    ) -> Result<()> {
        std::fs::create_dir_all(data_dir)?;
        let json = serde_json::to_string_pretty(locations).map_err(|err| {
            KukuError::InvalidConfig(format!("Failed to serialize virtual locations: {err}"))
        })?;
        std::fs::write(Self::locations_path(data_dir), json)?;
        Ok(())
    }

    /// Loads the persisted virtual location map; a missing or corrupt file yields an empty map.
    ///
    /// Entries whose stored point no longer validates are dropped rather than surfaced, so a hand-
    /// edited `NaN` cannot break the next launch.
    pub fn load_locations(
        data_dir: &Path,
    ) -> std::collections::HashMap<VmId, crate::location::LocationSource> {
        std::fs::read_to_string(Self::locations_path(data_dir))
            .ok()
            .and_then(|raw| {
                serde_json::from_str::<std::collections::HashMap<VmId, crate::location::LocationSource>>(
                    &raw,
                )
                .ok()
            })
            .map(|map| {
                map.into_iter()
                    .filter(|(_, source)| source.validate().is_ok())
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn load_all_vm_configs(data_dir: &Path) -> Vec<VmConfig> {
        let dir = Self::vms_dir(data_dir);
        let Ok(entries) = std::fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut configs = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("json") {
                if let Ok(raw) = std::fs::read_to_string(&path) {
                    if let Ok(cfg) = serde_json::from_str::<VmConfig>(&raw) {
                        configs.push(cfg);
                    }
                }
            }
        }
        configs.sort_by(|a, b| a.name.cmp(&b.name));
        configs
    }

    pub fn scripts_dir(data_dir: &Path) -> PathBuf {
        data_dir.join("scripts")
    }

    fn sanitize_script_filename(name: &str) -> String {
        let cleaned: String = name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
            .collect();
        if cleaned.is_empty() {
            "unnamed_script".to_owned()
        } else {
            cleaned
        }
    }

    pub fn save_script(data_dir: &Path, script: &AutomationScript) -> Result<PathBuf> {
        let dir = Self::scripts_dir(data_dir);
        std::fs::create_dir_all(&dir)?;
        let path = dir.join(format!("{}.json", Self::sanitize_script_filename(&script.name)));
        std::fs::write(&path, script.to_json()?)?;
        Ok(path)
    }

    pub fn load_script(data_dir: &Path, name: &str) -> Result<AutomationScript> {
        let path = Self::scripts_dir(data_dir)
            .join(format!("{}.json", Self::sanitize_script_filename(name)));
        let raw = std::fs::read_to_string(&path).map_err(|err| {
            KukuError::Automation(format!("Script '{name}' not found at {}: {err}", path.display()))
        })?;
        AutomationScript::from_json(&raw)
    }

    pub fn list_scripts(data_dir: &Path) -> Vec<AutomationScript> {
        let dir = Self::scripts_dir(data_dir);
        let Ok(entries) = std::fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut scripts = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("json") {
                if let Ok(raw) = std::fs::read_to_string(&path) {
                    if let Ok(script) = AutomationScript::from_json(&raw) {
                        scripts.push(script);
                    }
                }
            }
        }
        scripts.sort_by(|a, b| a.name.cmp(&b.name));
        scripts
    }

    pub fn delete_script(data_dir: &Path, name: &str) -> Result<()> {
        let path = Self::scripts_dir(data_dir)
            .join(format!("{}.json", Self::sanitize_script_filename(name)));
        if path.exists() {
            std::fs::remove_file(path)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persists_groups_and_instance_order_across_reload() {
        let dir = std::env::temp_dir().join(format!("kuku-groups-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Missing files degrade to empty defaults instead of erroring.
        assert!(WorkspaceStore::load_groups(&dir).is_empty());
        assert!(WorkspaceStore::load_instance_order(&dir).is_empty());

        let groups = vec![
            VmGroup::new("daily", "日常挂机").with_members(vec![VmId::from("vm-a")]),
            VmGroup::new("farming", "刷本"),
        ];
        WorkspaceStore::save_groups(&dir, &groups).unwrap();

        let order = vec![VmId::from("vm-c"), VmId::from("vm-a")];
        WorkspaceStore::save_instance_order(&dir, &order).unwrap();

        // Reload from disk (the "restart" case).
        assert_eq!(WorkspaceStore::load_groups(&dir), groups);
        assert_eq!(WorkspaceStore::load_instance_order(&dir), order);
        assert!(WorkspaceStore::groups_path(&dir).exists());
        assert!(WorkspaceStore::instance_order_path(&dir).exists());

        let _ = std::fs::remove_dir_all(&dir);
    }
    use crate::input::InputDomainEvent;
    use crate::playback::RecordedEvent;
    use crate::vm::{GraphicsMode, ImageSelection};

    #[test]
    fn persists_and_reloads_settings_vm_configs_and_scripts() {
        let dir = std::env::temp_dir().join(format!("kukuvm-store-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        let settings = AppSettings {
            display_backend: "embedded".to_owned(),
            default_cores: 6,
            default_memory_mb: 6144,
            tos_acknowledged: true,
            ..AppSettings::default()
        };
        assert!(!settings.mirror_guest_notifications);
        WorkspaceStore::save_settings(&dir, &settings).unwrap();
        assert_eq!(WorkspaceStore::load_settings(&dir), settings);

        // Legacy settings JSON omitting newer fields must deserialize safely with defaults.
        let legacy = r#"{"schema_version":1,"display_backend":"embedded","shared_dir":null,"default_cores":4,"default_memory_mb":4096,"default_resolution":[1280,720],"default_refresh_rate":144,"active_keymap_package":"com.kukuvm.default","tos_acknowledged":false}"#;
        let parsed: AppSettings = serde_json::from_str(legacy).unwrap();
        assert!(!parsed.mirror_guest_notifications);
        assert_eq!(parsed.close_action, "ask");
        assert!(parsed.display_sharpening);
        assert_eq!(parsed.viewport_cursor, "default");
        assert!(parsed.mcp_enabled);
        assert_eq!(parsed.mcp_port, 17580);
        assert_eq!(parsed.gpu_acceleration_mode, "hardware");
        assert!(parsed.hardware_video_decode);
        assert_eq!(parsed.theme, "dark");

        let cfg = VmConfig {
            id: VmId::from("vm-persist-1"),
            name: "Persist-VM".to_owned(),
            cores: 4,
            memory_mb: 4096,
            resolution: (1920, 1080),
            refresh_rate: 144,
            image: ImageSelection::PlayRoot { android_api: 31 },
            graphics: GraphicsMode::KosmicKrisp,
            root_enabled: true,
        };
        WorkspaceStore::save_vm_config(&dir, &cfg).unwrap();
        let loaded_vms = WorkspaceStore::load_all_vm_configs(&dir);
        assert_eq!(loaded_vms, vec![cfg.clone()]);

        let script = AutomationScript {
            schema_version: 1,
            name: "FarmScript".to_owned(),
            source_resolution: (1920, 1080),
            loop_playback: true,
            tos_acknowledged: true,
            step_mode: crate::playback::RecordingStepMode::Precision,
            sync_enabled: false,
            segments: Vec::new(),
            events: vec![RecordedEvent {
                offset_ms: 100,
                event: InputDomainEvent::Tap {
                    slot: 0,
                    x_norm: 0.5,
                    y_norm: 0.5,
                    pressed: true,
                },
            }],
        };
        WorkspaceStore::save_script(&dir, &script).unwrap();
        assert_eq!(WorkspaceStore::list_scripts(&dir), vec![script.clone()]);
        assert_eq!(WorkspaceStore::load_script(&dir, "FarmScript").unwrap(), script);

        WorkspaceStore::remove_vm_config(&dir, &cfg.id).unwrap();
        assert!(WorkspaceStore::load_all_vm_configs(&dir).is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn persists_virtual_locations_and_drops_corrupt_entries() {
        let dir = std::env::temp_dir().join(format!("kukuvm-loc-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        let mut map = std::collections::HashMap::new();
        map.insert(
            VmId::from("vm-a"),
            crate::location::LocationSource::Fixed {
                point: crate::location::GeoPoint::with_altitude(39.9042, 116.4074, 43.0),
            },
        );
        map.insert(VmId::from("vm-b"), crate::location::LocationSource::Off);
        WorkspaceStore::save_locations(&dir, &map).unwrap();

        let loaded = WorkspaceStore::load_locations(&dir);
        assert_eq!(loaded.len(), 2);
        assert_eq!(
            loaded[&VmId::from("vm-a")].point().unwrap().longitude,
            116.4074
        );
        assert_eq!(loaded[&VmId::from("vm-b")], crate::location::LocationSource::Off);

        // A hand-edited out-of-range latitude is dropped on load instead of reaching the guest.
        let corrupt = dir.join("locations.json");
        std::fs::write(
            &corrupt,
            r#"{
  "vm-a": { "mode": "fixed", "point": { "latitude": 999.0, "longitude": 0.0, "altitude_m": null } },
  "vm-c": { "mode": "fixed", "point": { "latitude": 1.0, "longitude": 2.0, "altitude_m": null } }
}"#,
        )
        .unwrap();
        let loaded = WorkspaceStore::load_locations(&dir);
        assert!(!loaded.contains_key(&VmId::from("vm-a")), "invalid entry must be dropped");
        assert!(loaded.contains_key(&VmId::from("vm-c")));

        // A missing file is an empty map, not an error.
        let _ = std::fs::remove_dir_all(&dir);
        assert!(WorkspaceStore::load_locations(&dir).is_empty());
    }
}
