//! L3 映射生态：内置预设、导入导出与老板键语义（`docs/03-DELIVERY-ROADMAP.md` G3）。
//!
//! Architectural boundary: this module is **pure data + validation**. It never touches QMP, never
//! spawns a process and never reads a game's memory — a preset is just a table of
//! `(trigger → InputDomainEvent)` pairs that the existing dispatcher already understands. Loading a
//! preset therefore cannot widen the input surface: every action still goes through
//! `InputDomainEvent` → QMP (禁令 3).
//!
//! ## Why presets are code, not JSON resources
//!
//! A shipped preset must not be editable by accident and must not drift from `InputDomainEvent`'s
//! shape. Keeping them as Rust constants means a schema change breaks the build instead of
//! surfacing as a runtime parse error on a user's machine.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{KukuError, Result};
use crate::input::{InputDomainEvent, KeyBindingEntry, KeymapProfile};

/// One shipped preset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuiltinProfileInfo {
    /// Stable id used by the UI and by [`builtin_profile`].
    pub id: &'static str,
    /// Label shown in the preset list.
    pub display_name: &'static str,
    /// One-line description of the gesture layout.
    pub description: &'static str,
}

/// The presets shipped for G3 (covering Open World, MOBA, FPS, Card/Turn-Based RPG, and Idle).
pub const BUILTIN_PROFILES: &[BuiltinProfileInfo] = &[
    BuiltinProfileInfo {
        id: "open_world",
        display_name: "Open World (Action RPG)",
        description: "WASD left stick, mouse look, left-click basic attack, E skill, Q burst, Shift dash",
    },
    BuiltinProfileInfo {
        id: "moba",
        display_name: "MOBA (WASD + Abilities)",
        description: "WASD left stick, right-click camera, Q/E/R aimed skills, Space basic attack",
    },
    BuiltinProfileInfo {
        id: "fps",
        display_name: "FPS (WASD + Shooter)",
        description: "WASD left stick, mouse aim, left-click fire, Shift sprint, R reload",
    },
    BuiltinProfileInfo {
        id: "card",
        display_name: "Card / Turn-Based RPG",
        description: "Q skill, E basic attack, Space ultimate, F auto-battle",
    },
    BuiltinProfileInfo {
        id: "idle",
        display_name: "Idle / Loop Clicker",
        description: "Single-point tap loop and rapid clicker for idle games and repeat dialogs",
    },
];

/// Looks up a shipped preset descriptor.
pub fn builtin_profile_info(id: &str) -> Option<&'static BuiltinProfileInfo> {
    BUILTIN_PROFILES.iter().find(|entry| entry.id == id)
}

fn tap(slot: u32, x: f32, y: f32) -> InputDomainEvent {
    InputDomainEvent::Tap {
        slot,
        x_norm: x,
        y_norm: y,
        pressed: true,
    }
}

/// Builds the [`KeymapProfile`] for `id`, bound to `package_name`.
///
/// Returns `KukuError::InvalidConfig` for an unknown id and for an unusable package name, so the UI
/// surfaces a readable message instead of silently loading nothing.
pub fn builtin_profile(id: &str, package_name: &str) -> Result<KeymapProfile> {
    let info = builtin_profile_info(id).ok_or_else(|| {
        let known: Vec<&str> = BUILTIN_PROFILES.iter().map(|entry| entry.id).collect();
        KukuError::InvalidConfig(format!(
            "unknown builtin profile {id:?}; known ids: {}",
            known.join(", ")
        ))
    })?;
    let package = sanitize_package_name(package_name)?;

    let bindings = match info.id {
        "open_world" => vec![
            KeyBindingEntry {
                trigger: "KeyW/KeyA/KeyS/KeyD".to_owned(),
                action: InputDomainEvent::Joystick {
                    slot: 0,
                    center_x_norm: 0.16,
                    center_y_norm: 0.76,
                    radius_norm: 0.10,
                    dx: 0.0,
                    dy: -1.0,
                },
            },
            KeyBindingEntry {
                trigger: "MouseMove".to_owned(),
                action: InputDomainEvent::CameraLook {
                    slot: 1,
                    anchor_x_norm: 0.68,
                    anchor_y_norm: 0.45,
                    sensitivity: 1.1,
                    delta_x_norm: 0.05,
                    delta_y_norm: 0.0,
                },
            },
            KeyBindingEntry {
                trigger: "MouseLeft".to_owned(),
                action: tap(2, 0.88, 0.78),
            },
            KeyBindingEntry {
                trigger: "KeyE".to_owned(),
                action: tap(3, 0.79, 0.78),
            },
            KeyBindingEntry {
                trigger: "KeyQ".to_owned(),
                action: tap(4, 0.87, 0.62),
            },
            KeyBindingEntry {
                trigger: "ShiftLeft".to_owned(),
                action: tap(5, 0.90, 0.88),
            },
        ],
        "moba" => vec![
            KeyBindingEntry {
                trigger: "KeyW/KeyA/KeyS/KeyD".to_owned(),
                action: InputDomainEvent::Joystick {
                    slot: 0,
                    center_x_norm: 0.16,
                    center_y_norm: 0.76,
                    radius_norm: 0.10,
                    dx: 0.0,
                    dy: -1.0,
                },
            },
            KeyBindingEntry {
                trigger: "MouseRight".to_owned(),
                action: InputDomainEvent::CameraLook {
                    slot: 1,
                    anchor_x_norm: 0.72,
                    anchor_y_norm: 0.50,
                    sensitivity: 1.0,
                    delta_x_norm: 0.04,
                    delta_y_norm: 0.0,
                },
            },
            KeyBindingEntry {
                trigger: "KeyQ/KeyW/KeyE/KeyR".to_owned(),
                action: InputDomainEvent::AimedSkill {
                    slot: 2,
                    origin_x_norm: 0.84,
                    origin_y_norm: 0.78,
                    range_norm: 0.10,
                    aim_dx: 0.5,
                    aim_dy: -0.5,
                    active: true,
                },
            },
            KeyBindingEntry {
                trigger: "Space".to_owned(),
                action: tap(3, 0.88, 0.86),
            },
        ],
        "fps" => vec![
            KeyBindingEntry {
                trigger: "KeyW/KeyA/KeyS/KeyD".to_owned(),
                action: InputDomainEvent::Joystick {
                    slot: 0,
                    center_x_norm: 0.16,
                    center_y_norm: 0.76,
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
                    anchor_y_norm: 0.45,
                    sensitivity: 1.2,
                    delta_x_norm: 0.05,
                    delta_y_norm: 0.0,
                },
            },
            KeyBindingEntry {
                trigger: "MouseLeft".to_owned(),
                action: InputDomainEvent::RapidTap {
                    slot: 2,
                    x_norm: 0.62,
                    y_norm: 0.28,
                    rate_hz: 10,
                },
            },
            KeyBindingEntry {
                trigger: "ShiftLeft".to_owned(),
                action: InputDomainEvent::Swipe {
                    slot: 3,
                    start_x_norm: 0.12,
                    start_y_norm: 0.86,
                    end_x_norm: 0.12,
                    end_y_norm: 0.62,
                    duration_ms: 180,
                },
            },
            KeyBindingEntry {
                trigger: "KeyR".to_owned(),
                action: tap(4, 0.90, 0.72),
            },
        ],
        "card" => vec![
            KeyBindingEntry {
                trigger: "KeyQ".to_owned(),
                action: tap(0, 0.80, 0.84),
            },
            KeyBindingEntry {
                trigger: "KeyE".to_owned(),
                action: tap(1, 0.89, 0.84),
            },
            KeyBindingEntry {
                trigger: "Space".to_owned(),
                action: tap(2, 0.86, 0.65),
            },
            KeyBindingEntry {
                trigger: "KeyF".to_owned(),
                action: tap(3, 0.92, 0.10),
            },
        ],
        "idle" => vec![
            KeyBindingEntry {
                trigger: "KeyF".to_owned(),
                action: InputDomainEvent::AutoClick {
                    slot: 0,
                    x_norm: 0.50,
                    y_norm: 0.62,
                    interval_ms: 1500,
                },
            },
            KeyBindingEntry {
                trigger: "KeyG".to_owned(),
                action: InputDomainEvent::RapidTap {
                    slot: 1,
                    x_norm: 0.50,
                    y_norm: 0.86,
                    rate_hz: 4,
                },
            },
            KeyBindingEntry {
                trigger: "KeyH".to_owned(),
                action: tap(2, 0.50, 0.50),
            },
        ],
        other => {
            // `BUILTIN_PROFILES` and this match must stay in sync; a new entry without a binding
            // table fails loudly here instead of silently producing an empty profile.
            return Err(KukuError::InvalidConfig(format!(
                "builtin profile {other:?} is declared but has no binding table"
            )));
        }
    };

    let profile = KeymapProfile {
        schema_version: KeymapProfile::CURRENT_SCHEMA_VERSION,
        package_name: package,
        display_name: info.display_name.to_owned(),
        bindings,
    };
    profile.validate()?;
    Ok(profile)
}

/// Rejects a package name that cannot be used as a file stem, and trims an `activity` suffix.
///
/// Accepts `com.tencent.tmgp.sgame` and `com.tencent.tmgp.sgame/.MainActivity` (the form `dumpsys`
/// prints) but rejects anything with path separators.
pub fn sanitize_package_name(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    let without_activity = trimmed.split('/').next().unwrap_or(trimmed).trim();
    if without_activity.is_empty() {
        return Err(KukuError::InvalidConfig(
            "package name must not be empty".to_owned(),
        ));
    }
    let ok = without_activity
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'));
    if !ok {
        return Err(KukuError::InvalidConfig(format!(
            "package name {raw:?} may only contain ASCII letters, digits, '.', '_' and '-'"
        )));
    }
    if without_activity.starts_with('.') || without_activity.ends_with('.') {
        return Err(KukuError::InvalidConfig(format!(
            "package name {raw:?} must not start or end with '.'"
        )));
    }
    Ok(without_activity.to_owned())
}

impl KeymapProfile {
    /// Validates schema version, package name, and every binding before the profile is persisted.
    ///
    /// Reuses `InputDomainEvent::validate_normalized` so an imported profile cannot carry
    /// out-of-range coordinates that would later be clipped silently.
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != Self::CURRENT_SCHEMA_VERSION {
            return Err(KukuError::InvalidConfig(format!(
                "unsupported keymap schema version {} (expected {})",
                self.schema_version,
                Self::CURRENT_SCHEMA_VERSION
            )));
        }
        sanitize_package_name(&self.package_name)?;
        if self.bindings.is_empty() {
            return Err(KukuError::InvalidConfig(
                "keymap profile must contain at least one binding".to_owned(),
            ));
        }
        for (index, binding) in self.bindings.iter().enumerate() {
            if binding.trigger.trim().is_empty() {
                return Err(KukuError::InvalidConfig(format!(
                    "binding #{index} has an empty trigger"
                )));
            }
            binding
                .action
                .validate_normalized()
                .map_err(|err| KukuError::InvalidConfig(format!("binding #{index}: {err}")))?;
        }
        Ok(())
    }

    /// Writes the profile to an arbitrary path (`.json`), used by the export button.
    pub fn export_to_file(&self, path: &Path) -> Result<()> {
        self.validate()?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self).map_err(|err| {
            KukuError::InvalidConfig(format!("Failed to serialize keymap profile: {err}"))
        })?;
        std::fs::write(path, json)?;
        Ok(())
    }

    /// Reads and validates a profile from an arbitrary path (`.json`), used by the import button.
    pub fn import_from_file(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path).map_err(|err| {
            KukuError::InvalidConfig(format!("Cannot read {}: {err}", path.display()))
        })?;
        let profile: Self = serde_json::from_str(&raw).map_err(|err| {
            KukuError::InvalidConfig(format!(
                "Invalid keymap profile JSON at {}: {err}",
                path.display()
            ))
        })?;
        profile.validate()?;
        Ok(profile)
    }
}

/// Result of applying a preset, returned to the UI so it can show where the file landed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AppliedProfile {
    /// The profile that is now active.
    pub profile: KeymapProfile,
    /// Absolute path it was persisted to (`data_dir/profiles/<package>.json`).
    pub path: String,
}

/// Loads a builtin preset and saves it into `data_dir/profiles/` so it is usable immediately.
pub fn apply_builtin_profile(
    data_dir: &Path,
    id: &str,
    package_name: &str,
) -> Result<AppliedProfile> {
    let profile = builtin_profile(id, package_name)?;
    let path = profile.save_to_dir(data_dir)?;
    Ok(AppliedProfile {
        profile,
        path: path.display().to_string(),
    })
}

/// Imports a profile from `path`, validates it, then saves it into `data_dir/profiles/`.
pub fn import_profile_file(data_dir: &Path, path: &Path) -> Result<AppliedProfile> {
    let profile = KeymapProfile::import_from_file(path)?;
    let saved = profile.save_to_dir(data_dir)?;
    Ok(AppliedProfile {
        profile,
        path: saved.display().to_string(),
    })
}

/// Per-file outcome of [`import_profiles_from_dir`], allowing partial batch import (`docs/03` G3).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProfileImportOutcome {
    pub path: String,
    pub package_name: Option<String>,
    pub ok: bool,
    pub error: Option<String>,
}

/// Batch-imports every `*.json` keymap profile from `dir` into `data_dir/profiles/`,
/// reporting validation errors per file rather than aborting the whole directory.
pub fn import_profiles_from_dir(data_dir: &Path, dir: &Path) -> Result<Vec<ProfileImportOutcome>> {
    if !dir.is_dir() {
        return Err(KukuError::InvalidConfig(format!(
            "keymap import directory does not exist: {}",
            dir.display()
        )));
    }
    let mut entries: Vec<std::path::PathBuf> = std::fs::read_dir(dir)?
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("json"))
        .collect();
    entries.sort();

    let mut outcomes = Vec::with_capacity(entries.len());
    for path in entries {
        let path_str = path.display().to_string();
        match import_profile_file(data_dir, &path) {
            Ok(applied) => outcomes.push(ProfileImportOutcome {
                path: path_str,
                package_name: Some(applied.profile.package_name),
                ok: true,
                error: None,
            }),
            Err(err) => outcomes.push(ProfileImportOutcome {
                path: path_str,
                package_name: None,
                ok: false,
                error: Some(err.to_string()),
            }),
        }
    }
    Ok(outcomes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("kukuvm-keymap-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn builtin_ids_are_unique_and_every_preset_builds() {
        let mut ids: Vec<&str> = BUILTIN_PROFILES.iter().map(|entry| entry.id).collect();
        ids.sort_unstable();
        let before = ids.len();
        ids.dedup();
        assert_eq!(ids.len(), before, "preset ids must be unique");

        // A declared preset with no binding table fails loudly in `builtin_profile`.
        for info in BUILTIN_PROFILES {
            let profile = builtin_profile(info.id, "com.example.game").unwrap_or_else(|err| {
                panic!("preset {} must build: {err}", info.id)
            });
            assert_eq!(profile.package_name, "com.example.game");
            assert_eq!(profile.display_name, info.display_name);
            assert!(!profile.bindings.is_empty());
            profile.validate().unwrap();
        }
    }

    #[test]
    fn one_click_apply_persists_a_loadable_profile() {
        let dir = temp_dir("apply");
        let applied = apply_builtin_profile(&dir, "moba", "com.tencent.tmgp.sgame").unwrap();
        assert_eq!(applied.profile.bindings.len(), 4);
        assert!(applied.path.ends_with("profiles/com.tencent.tmgp.sgame.json"));
        assert!(std::path::Path::new(&applied.path).exists());

        // It is immediately loadable back through the existing per-package store.
        let loaded = KeymapProfile::load_from_dir(&dir, "com.tencent.tmgp.sgame").unwrap();
        assert_eq!(loaded, applied.profile);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn every_preset_action_targets_a_real_domain_event() {
        // Each preset must exercise the gesture primitives the dispatcher already handles, so a
        // preset can never introduce an input path that bypasses QMP.
        for info in BUILTIN_PROFILES {
            let profile = builtin_profile(info.id, "com.example.game").unwrap();
            for binding in &profile.bindings {
                binding.action.validate_normalized().unwrap();
                // Normalised projection must be finite for the default resolution too.
                let touch = binding.action.project_to_resolution((1920, 1080));
                assert!(touch.x <= 1920 && touch.y <= 1080, "{}", info.id);
            }
        }
    }

    #[test]
    fn unknown_preset_lists_the_known_ids() {
        let err = builtin_profile("nope", "com.example.game").unwrap_err();
        let text = err.to_string();
        assert!(text.contains("moba"), "got: {text}");
        assert!(text.contains("fps"), "got: {text}");
    }

    #[test]
    fn package_names_are_sanitised_and_activity_suffixes_trimmed() {
        assert_eq!(
            sanitize_package_name(" com.tencent.tmgp.sgame ").unwrap(),
            "com.tencent.tmgp.sgame"
        );
        assert_eq!(
            sanitize_package_name("com.tencent.tmgp.sgame/.MainActivity").unwrap(),
            "com.tencent.tmgp.sgame"
        );
        assert!(sanitize_package_name("../etc/passwd").is_err());
        assert!(sanitize_package_name("").is_err());
        assert!(sanitize_package_name(".hidden").is_err());
        assert!(sanitize_package_name("a.b.").is_err());
        assert!(sanitize_package_name("游戏").is_err(), "non-ASCII package is rejected");
    }

    #[test]
    fn export_then_import_roundtrips() {
        let dir = temp_dir("roundtrip");
        let profile = builtin_profile("fps", "com.tencent.tmgp.pubgmhd").unwrap();
        let target = dir.join("exports/fps.json");
        profile.export_to_file(&target).unwrap();

        let imported = KeymapProfile::import_from_file(&target).unwrap();
        assert_eq!(imported, profile);

        // Importing into the workspace directory makes it immediately usable.
        let applied = import_profile_file(&dir, &target).unwrap();
        assert!(applied.path.ends_with("profiles/com.tencent.tmgp.pubgmhd.json"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn import_rejects_wrong_version_empty_bindings_and_bad_coordinates() {
        let dir = temp_dir("reject");

        let mut wrong_version = builtin_profile("moba", "com.example.game").unwrap();
        wrong_version.schema_version = 99;
        let path = dir.join("wrong-version.json");
        wrong_version.export_to_file(&path).unwrap_err();
        std::fs::write(&path, serde_json::to_string(&wrong_version).unwrap()).unwrap();
        let err = KeymapProfile::import_from_file(&path).unwrap_err();
        assert!(err.to_string().contains("schema version"), "got: {err}");

        let mut empty = builtin_profile("moba", "com.example.game").unwrap();
        empty.bindings.clear();
        let path = dir.join("empty.json");
        std::fs::write(&path, serde_json::to_string(&empty).unwrap()).unwrap();
        assert!(KeymapProfile::import_from_file(&path).is_err());

        let mut off_screen = builtin_profile("idle", "com.example.game").unwrap();
        off_screen.bindings[0].action = InputDomainEvent::Tap {
            slot: 0,
            x_norm: 1.5,
            y_norm: 0.5,
            pressed: true,
        };
        let path = dir.join("off-screen.json");
        std::fs::write(&path, serde_json::to_string(&off_screen).unwrap()).unwrap();
        let err = KeymapProfile::import_from_file(&path).unwrap_err();
        assert!(err.to_string().contains("binding #0"), "got: {err}");

        // A file that is not a profile at all is rejected with a readable message.
        let path = dir.join("garbage.json");
        std::fs::write(&path, b"not json").unwrap();
        assert!(KeymapProfile::import_from_file(&path).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn batch_import_from_dir_reports_per_file_outcomes_and_validates_shipped_presets() {
        let out_dir = temp_dir("batch-import-out");
        let presets_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../kukuvm-app/resources/keymap-presets");

        if presets_dir.is_dir() {
            let outcomes = import_profiles_from_dir(&out_dir, &presets_dir).unwrap();
            assert!(outcomes.len() >= 5, "expected at least 5 presets, got {}", outcomes.len());
            assert!(outcomes.iter().all(|o| o.ok), "all shipped preset JSONs must validate: {outcomes:?}");
        }

        assert_eq!(KeymapProfile::builtin_presets().len(), 5);

        // Also ensure mixed valid/invalid directory reports failures per-file without aborting batch.
        let mixed = temp_dir("batch-mixed");
        builtin_profile("card", "com.miHoYo.hkrpg")
            .unwrap()
            .export_to_file(&mixed.join("card.json"))
            .unwrap();
        std::fs::write(mixed.join("broken.json"), b"{bad json").unwrap();
        let mixed_outcomes = import_profiles_from_dir(&out_dir, &mixed).unwrap();
        assert_eq!(mixed_outcomes.len(), 2);
        assert_eq!(mixed_outcomes.iter().filter(|o| o.ok).count(), 1);
        assert_eq!(mixed_outcomes.iter().filter(|o| !o.ok).count(), 1);

        let _ = std::fs::remove_dir_all(&out_dir);
        let _ = std::fs::remove_dir_all(&mixed);
    }
}
