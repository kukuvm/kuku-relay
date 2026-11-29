use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{KukuError, Result};

/// Concrete touch slot instruction ready for `QmpClient` (`virtio-multitouch-pci`).
///
/// Architectural separation (`docs/01-CRATE-CONTRACTS.md`):
/// `kuku-core` owns input semantics and resolution projection; `kuku-qemu` only serializes
/// `TouchSlotCommand` into QMP `input-send-event` JSON messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TouchSlotCommand {
    /// Multitouch slot index (e.g., 0 = left joystick, 1 = right camera look, 2..N = skills).
    pub slot: u32,
    /// Tracking ID (`>= 0` for active touch down/move, `-1` for touch release).
    pub tracking_id: i32,
    /// Target X pixel coordinate in the guest's display resolution.
    pub x: u32,
    /// Target Y pixel coordinate in the guest's display resolution.
    pub y: u32,
    /// Touch pressure (`0` for release, `1..=1000` for active press).
    pub pressure: u16,
}

/// Scales a pixel coordinate `(x, y)` from `from_res` to `to_res` using normalized floating-point projection.
///
/// Used by L2 Multi-Instance Synchronizer (`VmManager::broadcast_touch`) and L4 cross-resolution playback.
pub fn scale_touch_coordinate(
    x: u32,
    y: u32,
    from_res: (u32, u32),
    to_res: (u32, u32),
) -> (u32, u32) {
    if from_res == to_res || from_res.0 == 0 || from_res.1 == 0 {
        return (x, y);
    }
    let norm_x = (x as f64) / (from_res.0 as f64);
    let norm_y = (y as f64) / (from_res.1 as f64);
    let scaled_x = (norm_x * (to_res.0 as f64)).round().clamp(0.0, to_res.0 as f64) as u32;
    let scaled_y = (norm_y * (to_res.1 as f64)).round().clamp(0.0, to_res.1 as f64) as u32;
    (scaled_x, scaled_y)
}

/// Seven canonical L3 input mapping domain events (`[0.0, 1.0]` normalized coordinates).
///
/// Because these events are stored in resolution-independent normalized space,
/// L4 automation scripts recorded on a 1920x1080 instance can be replayed accurately on a 1280x720 instance.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum InputDomainEvent {
    /// 1. Single tap at normalized screen coordinates `(x_norm, y_norm)`.
    Tap {
        slot: u32,
        x_norm: f32,
        y_norm: f32,
        pressed: bool,
    },
    /// 2. Rapid tap (burst fire while key held) at `(x_norm, y_norm)` at `rate_hz`.
    RapidTap {
        slot: u32,
        x_norm: f32,
        y_norm: f32,
        rate_hz: u8,
    },
    /// 3. Periodic auto-click at `(x_norm, y_norm)` every `interval_ms`.
    AutoClick {
        slot: u32,
        x_norm: f32,
        y_norm: f32,
        interval_ms: u32,
    },
    /// 4. Virtual joystick (typically Slot 0, WASD / left stick) with normalized center, radius, and direction vector `(-1.0..=1.0)`.
    Joystick {
        slot: u32,
        center_x_norm: f32,
        center_y_norm: f32,
        radius_norm: f32,
        dx: f32,
        dy: f32,
    },
    /// 5. Directional swipe gesture from `(start_x_norm, start_y_norm)` to `(end_x_norm, end_y_norm)`.
    Swipe {
        slot: u32,
        start_x_norm: f32,
        start_y_norm: f32,
        end_x_norm: f32,
        end_y_norm: f32,
        duration_ms: u32,
    },
    /// 6. Right-side camera look / free-look drag (typically Slot 1, mouse delta).
    CameraLook {
        slot: u32,
        anchor_x_norm: f32,
        anchor_y_norm: f32,
        sensitivity: f32,
        delta_x_norm: f32,
        delta_y_norm: f32,
    },
    /// 7. MOBA / shooter aimed skill cast (typically Slot 2..N, skill origin + aim direction vector).
    AimedSkill {
        slot: u32,
        origin_x_norm: f32,
        origin_y_norm: f32,
        range_norm: f32,
        aim_dx: f32,
        aim_dy: f32,
        active: bool,
    },
}

impl InputDomainEvent {
    /// Projects a resolution-independent `InputDomainEvent` onto a target guest display resolution `(width, height)`.
    pub fn project_to_resolution(&self, resolution: (u32, u32)) -> TouchSlotCommand {
        let (w, h) = (resolution.0 as f32, resolution.1 as f32);
        let to_px = |nx: f32, ny: f32| -> (u32, u32) {
            let px = (nx.clamp(0.0, 1.0) * w).round() as u32;
            let py = (ny.clamp(0.0, 1.0) * h).round() as u32;
            (px, py)
        };

        match *self {
            Self::Tap {
                slot,
                x_norm,
                y_norm,
                pressed,
            } => {
                let (x, y) = to_px(x_norm, y_norm);
                TouchSlotCommand {
                    slot,
                    tracking_id: if pressed { slot as i32 } else { -1 },
                    x,
                    y,
                    pressure: if pressed { 1000 } else { 0 },
                }
            }
            Self::RapidTap {
                slot,
                x_norm,
                y_norm,
                ..
            }
            | Self::AutoClick {
                slot,
                x_norm,
                y_norm,
                ..
            } => {
                let (x, y) = to_px(x_norm, y_norm);
                TouchSlotCommand {
                    slot,
                    tracking_id: slot as i32,
                    x,
                    y,
                    pressure: 1000,
                }
            }
            Self::Joystick {
                slot,
                center_x_norm,
                center_y_norm,
                radius_norm,
                dx,
                dy,
            } => {
                let active = dx.abs() > f32::EPSILON || dy.abs() > f32::EPSILON;
                let target_x = center_x_norm + dx.clamp(-1.0, 1.0) * radius_norm;
                let target_y = center_y_norm + dy.clamp(-1.0, 1.0) * radius_norm;
                let (x, y) = to_px(target_x, target_y);
                TouchSlotCommand {
                    slot,
                    tracking_id: if active { slot as i32 } else { -1 },
                    x,
                    y,
                    pressure: if active { 1000 } else { 0 },
                }
            }
            Self::Swipe {
                slot,
                end_x_norm,
                end_y_norm,
                ..
            } => {
                let (x, y) = to_px(end_x_norm, end_y_norm);
                TouchSlotCommand {
                    slot,
                    tracking_id: slot as i32,
                    x,
                    y,
                    pressure: 1000,
                }
            }
            Self::CameraLook {
                slot,
                anchor_x_norm,
                anchor_y_norm,
                sensitivity,
                delta_x_norm,
                delta_y_norm,
            } => {
                let (x, y) = to_px(
                    anchor_x_norm + delta_x_norm * sensitivity,
                    anchor_y_norm + delta_y_norm * sensitivity,
                );
                TouchSlotCommand {
                    slot,
                    tracking_id: slot as i32,
                    x,
                    y,
                    pressure: 1000,
                }
            }
            Self::AimedSkill {
                slot,
                origin_x_norm,
                origin_y_norm,
                range_norm,
                aim_dx,
                aim_dy,
                active,
            } => {
                let (x, y) = to_px(
                    origin_x_norm + aim_dx.clamp(-1.0, 1.0) * range_norm,
                    origin_y_norm + aim_dy.clamp(-1.0, 1.0) * range_norm,
                );
                TouchSlotCommand {
                    slot,
                    tracking_id: if active { slot as i32 } else { -1 },
                    x,
                    y,
                    pressure: if active { 1000 } else { 0 },
                }
            }
        }
    }
}

/// Single key/button binding entry in a package keymap profile.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KeyBindingEntry {
    /// Physical trigger identifier (e.g., `"KeyW"`, `"MouseRight"`, `"GamepadLeftStick"`).
    pub trigger: String,
    /// Bound domain action.
    pub action: InputDomainEvent,
}

/// Versioned per-package keymap configuration stored at `data_dir/profiles/<package>.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KeymapProfile {
    pub schema_version: u32,
    pub package_name: String,
    pub display_name: String,
    pub bindings: Vec<KeyBindingEntry>,
}

impl KeymapProfile {
    pub const CURRENT_SCHEMA_VERSION: u32 = 1;

    /// Returns the index of built-in starter keymap presets covering Open World, MOBA, FPS, Card RPG, and Idle (`docs/03` G3).
    pub fn builtin_presets() -> Vec<Self> {
        let defaults = [
            ("open_world", "com.miHoYo.Yuanshen"),
            ("moba", "com.tencent.tmgp.sgame"),
            ("fps", "com.tencent.tmgp.pubgmhd"),
            ("card", "com.miHoYo.hkrpg"),
            ("idle", "com.kukuvm.idle"),
        ];
        defaults
            .into_iter()
            .filter_map(|(id, pkg)| crate::keymap::builtin_profile(id, pkg).ok())
            .collect()
    }

    /// Builds the default 3-primitive starter profile (Slot 0 Left Joystick + Slot 1 Right Camera + Slot 2 Skill Tap).
    pub fn default_starter_profile(package_name: impl Into<String>) -> Self {
        let pkg = package_name.into();
        Self {
            schema_version: Self::CURRENT_SCHEMA_VERSION,
            display_name: format!("Default 3-Finger Profile ({pkg})"),
            package_name: pkg,
            bindings: vec![
                KeyBindingEntry {
                    trigger: "WASD".to_owned(),
                    action: InputDomainEvent::Joystick {
                        slot: 0,
                        center_x_norm: 0.18,
                        center_y_norm: 0.75,
                        radius_norm: 0.10,
                        dx: 0.0,
                        dy: -1.0,
                    },
                },
                KeyBindingEntry {
                    trigger: "MouseMove".to_owned(),
                    action: InputDomainEvent::CameraLook {
                        slot: 1,
                        anchor_x_norm: 0.70,
                        anchor_y_norm: 0.50,
                        sensitivity: 1.0,
                        delta_x_norm: 0.05,
                        delta_y_norm: 0.0,
                    },
                },
                KeyBindingEntry {
                    trigger: "KeyQ".to_owned(),
                    action: InputDomainEvent::AimedSkill {
                        slot: 2,
                        origin_x_norm: 0.82,
                        origin_y_norm: 0.78,
                        range_norm: 0.08,
                        aim_dx: 0.5,
                        aim_dy: -0.5,
                        active: true,
                    },
                },
            ],
        }
    }

    pub fn profile_path(data_dir: &Path, package_name: &str) -> PathBuf {
        data_dir
            .join("profiles")
            .join(format!("{package_name}.json"))
    }

    pub fn save_to_dir(&self, data_dir: &Path) -> Result<PathBuf> {
        let path = Self::profile_path(data_dir, &self.package_name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self).map_err(|err| {
            KukuError::InvalidConfig(format!("Failed to serialize KeymapProfile: {err}"))
        })?;
        std::fs::write(&path, json)?;
        Ok(path)
    }

    pub fn load_from_dir(data_dir: &Path, package_name: &str) -> Result<Self> {
        let path = Self::profile_path(data_dir, package_name);
        let raw = std::fs::read_to_string(&path)?;
        serde_json::from_str(&raw).map_err(|err| {
            KukuError::InvalidConfig(format!(
                "Invalid KeymapProfile JSON at {}: {err}",
                path.display()
            ))
        })
    }

    pub fn list_in_dir(data_dir: &Path) -> Vec<Self> {
        let dir = data_dir.join("profiles");
        let Ok(entries) = std::fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) == Some("json") {
                if let Ok(raw) = std::fs::read_to_string(&p) {
                    if let Ok(profile) = serde_json::from_str::<Self>(&raw) {
                        out.push(profile);
                    }
                }
            }
        }
        out.sort_by(|a, b| a.package_name.cmp(&b.package_name));
        out
    }

    /// Removes a user-saved profile JSON (`data_dir/profiles/<package>.json`).
    pub fn delete_from_dir(data_dir: &Path, package_name: &str) -> Result<bool> {
        let pkg = crate::keymap::sanitize_package_name(package_name)?;
        let path = Self::profile_path(data_dir, &pkg);
        if path.is_file() {
            std::fs::remove_file(path)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

/// Optional random offset applied to tap coordinates before dispatch (`docs/03` G4-6).
///
/// Default is **disabled** (`None`). This is an opt-in "advanced option" with a neutral compliance
/// stance: it exists so a recording made on one screen size can land within a small area on another,
/// and KuKuVM neither encourages nor obstructs its use (`docs/02` records that stance).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct JitterConfig {
    /// Maximum offset magnitude in target pixels; `0` means "no jitter".
    pub radius_px: u32,
}

impl JitterConfig {
    /// Hard ceiling so a misconfigured radius cannot scatter taps across the whole screen.
    pub const MAX_RADIUS_PX: u32 = 200;

    /// Builds a config, clamping the radius to [`JitterConfig::MAX_RADIUS_PX`].
    pub fn new(radius_px: u32) -> Self {
        Self {
            radius_px: radius_px.min(Self::MAX_RADIUS_PX),
        }
    }

    /// Returns `true` when the config actually perturbs coordinates.
    pub fn is_effective(&self) -> bool {
        self.radius_px > 0
    }
}

/// Deterministic xorshift64* PRNG used for jitter.
///
/// Deterministic on purpose: a seeded RNG makes playback reproducible in tests and lets the same
/// script produce the same perturbation on replay.
#[derive(Debug, Clone)]
pub struct JitterRng {
    state: u64,
}

impl JitterRng {
    /// Creates a generator; a zero seed is remapped to the golden-ratio constant.
    pub fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 { 0x9E37_79B9_7F4A_7C15 } else { seed },
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Uniform integer offset in `[-radius, radius]`.
    pub fn offset(&mut self, radius: u32) -> i32 {
        if radius == 0 {
            return 0;
        }
        let span = (radius as u64) * 2 + 1;
        (self.next_u64() % span) as i32 - radius as i32
    }
}

impl InputDomainEvent {
    /// Projects the event onto `resolution`, optionally perturbing **tap-press** coordinates.
    ///
    /// Only `Tap { pressed: true }` is jittered: moving a release away from its press would create a
    /// drag instead of a tap. The perturbed point is clamped into the display bounds.
    pub fn project_to_resolution_with_jitter(
        &self,
        resolution: (u32, u32),
        jitter: Option<&JitterConfig>,
        rng: &mut JitterRng,
    ) -> TouchSlotCommand {
        let mut command = self.project_to_resolution(resolution);

        if let Some(config) = jitter {
            if config.is_effective() {
                if let Self::Tap { pressed: true, .. } = self {
                    let dx = rng.offset(config.radius_px);
                    let dy = rng.offset(config.radius_px);
                    let max_x = resolution.0.saturating_sub(1) as i64;
                    let max_y = resolution.1.saturating_sub(1) as i64;
                    command.x = (command.x as i64 + dx as i64).clamp(0, max_x) as u32;
                    command.y = (command.y as i64 + dy as i64).clamp(0, max_y) as u32;
                }
            }
        }

        command
    }

    /// Validates that every normalized field is finite and inside `[0, 1]`.
    ///
    /// Used by script import so a hand-edited or corrupted JSON cannot push coordinates off-screen.
    pub fn validate_normalized(&self) -> Result<()> {
        let in_range = |value: f32, name: &str| -> Result<()> {
            if !value.is_finite() || !(0.0..=1.0).contains(&value) {
                return Err(KukuError::Automation(format!(
                    "{name} must be a finite value within 0.0..=1.0, got {value}"
                )));
            }
            Ok(())
        };

        match *self {
            Self::Tap { x_norm, y_norm, .. }
            | Self::RapidTap { x_norm, y_norm, .. }
            | Self::AutoClick { x_norm, y_norm, .. } => {
                in_range(x_norm, "x_norm")?;
                in_range(y_norm, "y_norm")?;
            }
            Self::Joystick {
                center_x_norm,
                center_y_norm,
                radius_norm,
                dx,
                dy,
                ..
            } => {
                in_range(center_x_norm, "center_x_norm")?;
                in_range(center_y_norm, "center_y_norm")?;
                in_range(radius_norm, "radius_norm")?;
                if !dx.is_finite() || !(-1.0..=1.0).contains(&dx) {
                    return Err(KukuError::Automation(format!(
                        "dx must be a finite value within -1.0..=1.0, got {dx}"
                    )));
                }
                if !dy.is_finite() || !(-1.0..=1.0).contains(&dy) {
                    return Err(KukuError::Automation(format!(
                        "dy must be a finite value within -1.0..=1.0, got {dy}"
                    )));
                }
            }
            Self::Swipe {
                start_x_norm,
                start_y_norm,
                end_x_norm,
                end_y_norm,
                ..
            } => {
                in_range(start_x_norm, "start_x_norm")?;
                in_range(start_y_norm, "start_y_norm")?;
                in_range(end_x_norm, "end_x_norm")?;
                in_range(end_y_norm, "end_y_norm")?;
            }
            _ => {}
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn projects_three_simultaneous_slots_across_resolutions() {
        let profile = KeymapProfile::default_starter_profile("com.hypergryph.endfield");
        let cmds_1080p: Vec<TouchSlotCommand> = profile
            .bindings
            .iter()
            .map(|b| b.action.project_to_resolution((1920, 1080)))
            .collect();

        // Slot 0 (Joystick), Slot 1 (CameraLook), Slot 2 (AimedSkill) remain distinct concurrent slots
        assert_eq!(cmds_1080p[0].slot, 0);
        assert_eq!(cmds_1080p[1].slot, 1);
        assert_eq!(cmds_1080p[2].slot, 2);

        let scaled = scale_touch_coordinate(960, 540, (1920, 1080), (1280, 720));
        assert_eq!(scaled, (640, 360));
    }

    #[test]
    fn saves_and_loads_versioned_package_profile_json() {
        let temp_dir =
            std::env::temp_dir().join(format!("kukuvm-profile-test-{}", std::process::id()));
        let profile = KeymapProfile::default_starter_profile("com.miHoYo.Yuanshen");
        let path = profile.save_to_dir(&temp_dir).unwrap();
        assert!(path.ends_with("profiles/com.miHoYo.Yuanshen.json"));

        let loaded = KeymapProfile::load_from_dir(&temp_dir, "com.miHoYo.Yuanshen").unwrap();
        assert_eq!(loaded, profile);

        assert!(KeymapProfile::delete_from_dir(&temp_dir, "com.miHoYo.Yuanshen").unwrap());
        assert!(!KeymapProfile::delete_from_dir(&temp_dir, "com.miHoYo.Yuanshen").unwrap());
        assert!(KeymapProfile::list_in_dir(&temp_dir).is_empty());

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
