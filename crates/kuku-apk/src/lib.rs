//! `kuku-apk`: 100% Pure-Rust, zero-external-binary `.apk` & `.apks` inspector and Android
//! 3-flavor static permission compliance verifier (`docs/08-KUKU-REMOTE-ARCHITECTURE.md` §2.3.4 & §6.2).
//!
//! Architectural invariants:
//! - **Zero external processes**: never invokes `aapt2`, `aapt`, or `/usr/bin/unzip`; runs
//!   identically on Windows, Linux, macOS, iOS, Android, and `KuKu Cloud` Linux servers.
//! - **Zero async/network I/O**: pure CPU/filesystem inspection for fast deterministic testing.

pub mod arsc;
pub mod axml;
pub mod sha256;
pub mod zip_reader;

use std::collections::{BTreeSet, HashMap};
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::arsc::ArscIndex;
use crate::axml::{AttrVal, parse_android_manifest, parse_xml_drawable_refs};
pub use crate::sha256::{Sha256, sha256_file_hex, sha256_hex};
use crate::zip_reader::{ZipFileIndex, ZipSliceIndex, ZipSource};

/// Errors returned while parsing `.apk` or `.apks` archives.
#[derive(Debug, Error)]
pub enum ApkInspectError {
    #[error("unable to read package file: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid ZIP/APK archive: {0}")]
    InvalidArchive(String),

    #[error("required archive entry missing: {0}")]
    MissingEntry(String),

    #[error("invalid binary AndroidManifest.xml: {0}")]
    InvalidManifest(String),

    #[error("APK store compliance violation: {0}")]
    StoreComplianceViolation(String),
}

/// Complete cross-platform metadata extracted from a `.apk` or `.apks` package.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InspectedPackage {
    pub file_name: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub is_split_bundle: bool,
    pub split_count: usize,
    pub package_name: String,
    pub app_label: String,
    pub localized_labels: HashMap<String, String>,
    pub version_name: String,
    pub version_code: u32,
    pub min_sdk: Option<u32>,
    pub target_sdk: Option<u32>,
    pub native_abis: Vec<String>,
    pub arm64_compatible: bool,
    pub is_game: bool,
    pub recommended_orientation: String,
    pub permissions: Vec<String>,
    pub binds_accessibility_service: bool,
    pub declares_media_projection_fgs: bool,
    /// Extracted PNG/WebP icon bytes (if an icon raster was resolved inside the package).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icon_bytes: Option<Vec<u8>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icon_mime: Option<String>,
}

/// Permissions strictly forbidden inside the App-Store `controller` flavor (`com.kukuvm.remote`)
/// per `docs/08-KUKU-REMOTE-ARCHITECTURE.md` §6.2 & `docs/09` §5.
pub const FORBIDDEN_STORE_CONTROLLER_PERMISSIONS: &[&str] = &[
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION",
    "android.permission.FOREGROUND_SERVICE_CONNECTED_DEVICE",
    "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS",
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.QUERY_ALL_PACKAGES",
];

/// Inspects an `.apk` or `.apks` file on disk in pure Rust using streaming SHA-256 and
/// random-access ZIP/ZIP64 parsing so multi-gigabyte bundles do not load wholly into RAM.
pub fn inspect_package_file(path: &Path) -> Result<InspectedPackage, ApkInspectError> {
    let digest = sha256_file_hex(path)?;
    let file_name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "package.apk".to_owned());
    let (zip, file_len) = ZipFileIndex::open(path)?;
    inspect_zip_source(&zip, &file_name, file_len, digest)
}

/// Inspects raw `.apk` or `.apks` bytes in memory (usable on iOS/Android file-picker streams and `KuKu Cloud` uploads).
pub fn inspect_package_bytes(bytes: &[u8], file_name: &str) -> Result<InspectedPackage, ApkInspectError> {
    let digest = sha256_hex(bytes);
    let zip = ZipSliceIndex::parse(bytes)?;
    inspect_zip_source(&zip, file_name, bytes.len() as u64, digest)
}

fn inspect_zip_source<Z: ZipSource>(
    zip: &Z,
    file_name: &str,
    total_size: u64,
    digest: String,
) -> Result<InspectedPackage, ApkInspectError> {
    // Detect whether this is a single `.apk` (contains `AndroidManifest.xml`) or `.apks` split archive.
    if zip.contains("AndroidManifest.xml") {
        let mut pkg = inspect_single_apk_zip(zip, file_name, total_size, digest)?;
        pkg.is_split_bundle = false;
        pkg.split_count = 1;
        return Ok(pkg);
    }

    // `.apks` bundle: locate inner `.apk` entries (`base.apk` / `base-master.apk` first, plus ABI splits).
    let mut apk_indices: Vec<(usize, String)> = zip
        .entries()
        .iter()
        .enumerate()
        .filter(|(_, e)| {
            !e.name.starts_with("__MACOSX")
                && e.name.to_ascii_lowercase().ends_with(".apk")
        })
        .map(|(idx, e)| (idx, e.name.clone()))
        .collect();

    if apk_indices.is_empty() {
        return Err(ApkInspectError::MissingEntry(
            "AndroidManifest.xml (or inner .apk splits)".into(),
        ));
    }

    apk_indices.sort_by_key(|(_, name)| {
        let base = name
            .rsplit('/')
            .next()
            .unwrap_or(name)
            .to_ascii_lowercase();
        let rank = if base == "base.apk" || base == "base-master.apk" {
            0
        } else if base.starts_with("base") {
            1
        } else {
            2
        };
        (rank, base)
    });

    let split_count = apk_indices.len();
    let base_bytes = zip.read_by_index_capped(apk_indices[0].0, 128 * 1024 * 1024)?;
    let base_zip = ZipSliceIndex::parse(&base_bytes)?;
    let mut merged = inspect_single_apk_zip(&base_zip, file_name, total_size, digest)?;
    merged.is_split_bundle = true;
    merged.split_count = split_count;

    // Aggregate native ABIs & game engine `.so` markers from split APKs.
    let mut abis: BTreeSet<String> = merged.native_abis.iter().cloned().collect();
    for (idx, split_name) in apk_indices.iter().skip(1) {
        let lower_split = split_name.to_ascii_lowercase();
        if lower_split.contains("arm64_v8a") || lower_split.contains("arm64-v8a") {
            abis.insert("arm64-v8a".to_owned());
        } else if lower_split.contains("armeabi_v7a") || lower_split.contains("armeabi-v7a") {
            abis.insert("armeabi-v7a".to_owned());
        } else if lower_split.contains("x86_64") {
            abis.insert("x86_64".to_owned());
        }
        if let Ok(split_bytes) = zip.read_by_index_capped(*idx, 96 * 1024 * 1024) {
            if let Ok(split_zip) = ZipSliceIndex::parse(&split_bytes) {
                let (split_abis, split_game_lib) = scan_zip_abis_and_game_libs(&split_zip);
                abis.extend(split_abis);
                if split_game_lib && !merged.is_game {
                    merged.is_game = true;
                    merged.recommended_orientation = "landscape".to_owned();
                }
            }
        }
    }

    merged.native_abis = abis.into_iter().collect();
    // Pure Java/Kotlin APKs with zero native `.so` splits run natively on `arm64-v8a`.
    merged.arm64_compatible =
        merged.native_abis.is_empty() || merged.native_abis.iter().any(|a| a == "arm64-v8a");
    Ok(merged)
}

/// Enforces `docs/08` §6.2 & `docs/09` §5 static store guardrail for the `controller` APK flavor (`com.kukuvm.remote`).
pub fn verify_store_controller_compliance(pkg: &InspectedPackage) -> Result<(), ApkInspectError> {
    if pkg.package_name != "com.kukuvm.remote" {
        return Err(ApkInspectError::StoreComplianceViolation(format!(
            "expected store controller package 'com.kukuvm.remote', got '{}'",
            pkg.package_name
        )));
    }
    if pkg.binds_accessibility_service {
        return Err(ApkInspectError::StoreComplianceViolation(
            "store controller flavor must not declare an AccessibilityService".into(),
        ));
    }
    if pkg.declares_media_projection_fgs {
        return Err(ApkInspectError::StoreComplianceViolation(
            "store controller flavor must not declare a mediaProjection foreground service".into(),
        ));
    }
    for perm in &pkg.permissions {
        if FORBIDDEN_STORE_CONTROLLER_PERMISSIONS.contains(&perm.as_str()) {
            return Err(ApkInspectError::StoreComplianceViolation(format!(
                "forbidden sensitive permission '{perm}' present in store controller APK"
            )));
        }
    }
    Ok(())
}

fn inspect_single_apk_zip<Z: ZipSource>(
    zip: &Z,
    file_name: &str,
    total_size: u64,
    sha256: String,
) -> Result<InspectedPackage, ApkInspectError> {
    let manifest_bytes = zip.read_entry("AndroidManifest.xml")?;
    let parsed = parse_android_manifest(&manifest_bytes)?;
    let arsc = zip
        .read_entry("resources.arsc")
        .map(|b| ArscIndex::parse(&b))
        .unwrap_or_default();

    let package_name = parsed
        .package_name
        .clone()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApkInspectError::InvalidManifest("manifest missing package name".into()))?;

    let version_name = match &parsed.version_name {
        Some(AttrVal::String(s)) if !s.is_empty() => s.clone(),
        Some(AttrVal::ResourceRef(id)) => arsc.resolve_string(*id, None).unwrap_or_else(|| "1.0".into()),
        _ => "1.0".to_owned(),
    };

    let mut localized_labels = HashMap::new();
    let app_label = match &parsed.app_label {
        Some(AttrVal::String(s)) if !s.trim().is_empty() => s.clone(),
        Some(AttrVal::ResourceRef(id)) => {
            localized_labels = arsc.resolve_localized_labels(*id);
            arsc.resolve_string(*id, Some("zh"))
                .or_else(|| arsc.resolve_string(*id, Some("en")))
                .or_else(|| arsc.resolve_string(*id, None))
                .unwrap_or_else(|| fallback_stem_label(file_name, &package_name))
        }
        _ => fallback_stem_label(file_name, &package_name),
    };

    let (native_abis_set, has_game_engine_so) = scan_zip_abis_and_game_libs(zip);
    let native_abis: Vec<String> = native_abis_set.into_iter().collect();
    let arm64_compatible =
        native_abis.is_empty() || native_abis.iter().any(|abi| abi == "arm64-v8a");

    let is_game = parsed.is_game_flag || has_game_engine_so || is_known_game_package(&package_name);
    // Android ActivityInfo.SCREEN_ORIENTATION: 0=landscape, 6=sensorLandscape, 8=reverseLandscape, 11=userLandscape
    let landscape_locked = matches!(parsed.launcher_orientation, Some(0 | 6 | 8 | 11));
    let portrait_locked = matches!(parsed.launcher_orientation, Some(1 | 7 | 9 | 12));
    let recommended_orientation = if portrait_locked {
        "portrait".to_owned()
    } else if is_game || landscape_locked {
        "landscape".to_owned()
    } else {
        "portrait".to_owned()
    };

    let (icon_bytes, icon_mime) = extract_best_icon_bytes(zip, &arsc, parsed.app_icon.as_ref(), parsed.round_icon.as_ref());

    Ok(InspectedPackage {
        file_name: file_name.to_owned(),
        size_bytes: total_size,
        sha256,
        is_split_bundle: false,
        split_count: 1,
        package_name,
        app_label,
        localized_labels,
        version_name,
        version_code: parsed.version_code.unwrap_or(1),
        min_sdk: parsed.min_sdk,
        target_sdk: parsed.target_sdk,
        native_abis,
        arm64_compatible,
        is_game,
        recommended_orientation,
        permissions: parsed.uses_permissions,
        binds_accessibility_service: parsed.binds_accessibility_service,
        declares_media_projection_fgs: parsed.declares_media_projection_fgs,
        icon_bytes,
        icon_mime,
    })
}

fn extract_best_icon_bytes<Z: ZipSource>(
    zip: &Z,
    arsc: &ArscIndex,
    icon_attr: Option<&AttrVal>,
    round_attr: Option<&AttrVal>,
) -> (Option<Vec<u8>>, Option<String>) {
    for candidate_attr in [icon_attr, round_attr].into_iter().flatten() {
        if let Some((bytes, mime)) = resolve_icon_attr_in_zip(zip, arsc, candidate_attr, 0) {
            return (Some(bytes), Some(mime));
        }
    }

    // Heuristic fallback: highest-DPI launcher icon raster in `res/mipmap*` or `res/drawable*`.
    let mut best_entry: Option<(i32, &str)> = None;
    for entry in zip.entries() {
        let lower = entry.name.to_ascii_lowercase();
        let is_raster = lower.ends_with(".png") || lower.ends_with(".webp");
        if !is_raster || lower.ends_with(".9.png") || !lower.starts_with("res/") {
            continue;
        }
        let mut score = 0i32;
        if lower.contains("ic_launcher") || lower.contains("app_icon") {
            score += 5_000;
        } else {
            continue;
        }
        if lower.contains("xxxhdpi") {
            score += 640;
        } else if lower.contains("xxhdpi") {
            score += 480;
        } else if lower.contains("xhdpi") {
            score += 320;
        } else if lower.contains("hdpi") {
            score += 240;
        }
        if lower.contains("foreground") {
            score += 100;
        }
        if best_entry.as_ref().is_none_or(|(b, _)| score > *b) {
            best_entry = Some((score, entry.name.as_str()));
        }
    }

    if let Some((_, name)) = best_entry {
        if let Ok(bytes) = zip.read_entry_capped(name, 8 * 1024 * 1024) {
            return (Some(bytes), Some(mime_for_path(name)));
        }
    }
    (None, None)
}

fn resolve_icon_attr_in_zip<Z: ZipSource>(
    zip: &Z,
    arsc: &ArscIndex,
    attr: &AttrVal,
    depth: usize,
) -> Option<(Vec<u8>, String)> {
    if depth > 3 {
        return None;
    }
    let path = match attr {
        AttrVal::String(s) => s.clone(),
        AttrVal::ResourceRef(id) => arsc.resolve_best_icon_path(*id)?,
        _ => return None,
    };
    let lower = path.to_ascii_lowercase();
    if (lower.ends_with(".png") || lower.ends_with(".webp")) && !lower.ends_with(".9.png") {
        let bytes = zip.read_entry_capped(&path, 8 * 1024 * 1024).ok()?;
        return Some((bytes, mime_for_path(&path)));
    }
    if lower.ends_with(".xml") {
        let xml_bytes = zip.read_entry_capped(&path, 1024 * 1024).ok()?;
        for sub_attr in parse_xml_drawable_refs(&xml_bytes) {
            if let Some(found) = resolve_icon_attr_in_zip(zip, arsc, &sub_attr, depth + 1) {
                return Some(found);
            }
        }
    }
    None
}

fn mime_for_path(path: &str) -> String {
    if path.to_ascii_lowercase().ends_with(".webp") {
        "image/webp".to_owned()
    } else {
        "image/png".to_owned()
    }
}

fn scan_zip_abis_and_game_libs<Z: ZipSource>(zip: &Z) -> (BTreeSet<String>, bool) {
    let mut abis = BTreeSet::new();
    let mut has_game_lib = false;
    for entry in zip.entries() {
        if let Some(rest) = entry.name.strip_prefix("lib/") {
            if let Some((abi, file)) = rest.split_once('/') {
                if file.ends_with(".so") {
                    abis.insert(abi.to_owned());
                    let lower = file.to_ascii_lowercase();
                    if lower.contains("libunity.so")
                        || lower.contains("libil2cpp.so")
                        || lower.contains("libue4.so")
                        || lower.contains("libunreal.so")
                        || lower.contains("libcocos2d")
                        || lower.contains("libgodot")
                    {
                        has_game_lib = true;
                    }
                }
            }
        }
    }
    (abis, has_game_lib)
}

fn is_known_game_package(pkg: &str) -> bool {
    let lower = pkg.to_ascii_lowercase();
    lower.contains(".game")
        || [
            "com.mihoyo.",
            "com.hoyoverse.",
            "com.tencent.tmgp.",
            "com.tencent.ig",
            "com.supercell.",
            "com.netease.",
            "com.riotgames.",
            "com.mojang.",
            "com.roblox.",
            "com.kurogame.",
            "com.hypergryph.",
            "com.papegames.",
            "com.lilithgame.",
        ]
        .iter()
        .any(|prefix| lower.starts_with(prefix))
}

fn fallback_stem_label(file_name: &str, package_name: &str) -> String {
    Path::new(file_name)
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(package_name)
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../kukuvm-app")
    }

    /// Builds a minimal stored ZIP archive in memory so `.apks` split-bundle tests run with zero external tools.
    fn build_stored_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for &(name, data) in files {
            let local_off = out.len() as u32;
            let name_bytes = name.as_bytes();
            // Local file header
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&0u16.to_le_bytes()); // method = STORED
            out.extend_from_slice(&0u16.to_le_bytes()); // mtime
            out.extend_from_slice(&0u16.to_le_bytes()); // mdate
            out.extend_from_slice(&0u32.to_le_bytes()); // crc32 (unchecked in metadata reader)
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra len
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(data);

            // Central directory entry
            cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes()); // version made by
            cd.extend_from_slice(&20u16.to_le_bytes()); // version needed
            cd.extend_from_slice(&0u16.to_le_bytes()); // flags
            cd.extend_from_slice(&0u16.to_le_bytes()); // method = STORED
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&local_off.to_le_bytes());
            cd.extend_from_slice(name_bytes);
        }
        let cd_offset = out.len() as u32;
        let cd_size = cd.len() as u32;
        out.extend_from_slice(&cd);
        // EOCD
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn sha256_matches_nist_test_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn pure_rust_inspector_parses_bundled_launcher_and_open_store_apks() {
        let launcher_path = repo_root().join("resources/bin/kuku-launcher.apk");
        if !launcher_path.is_file() {
            return;
        }
        let meta = inspect_package_file(&launcher_path).expect("kuku-launcher.apk must parse");
        assert_eq!(meta.package_name, "com.kukuvm.launcher");
        assert!(!meta.app_label.is_empty());
        assert_eq!(meta.sha256.len(), 64);
        assert!(meta.arm64_compatible);
        assert!(!meta.is_split_bundle);

        let aurora_path = repo_root().join("resources/stores/aurorastore.apk");
        if aurora_path.is_file() {
            let aurora = inspect_package_file(&aurora_path).expect("aurorastore.apk must parse");
            assert_eq!(aurora.package_name, "com.aurora.store");
            assert!(!aurora.version_name.is_empty());
            assert!(aurora.icon_bytes.as_ref().is_some_and(|b| b.len() > 64));
        }

        let fdroid_path = repo_root().join("resources/stores/fdroid.apk");
        if fdroid_path.is_file() {
            let fdroid = inspect_package_file(&fdroid_path).expect("fdroid.apk must parse");
            assert_eq!(fdroid.package_name, "org.fdroid.fdroid");
            assert!(!fdroid.app_label.is_empty());
        }
    }

    #[test]
    fn pure_rust_inspector_handles_split_apks_bundle_and_abi_detection() {
        let launcher_path = repo_root().join("resources/bin/kuku-launcher.apk");
        if !launcher_path.is_file() {
            return;
        }
        let base_apk = fs::read(launcher_path).expect("read kuku-launcher.apk");
        let arm64_split = build_stored_zip(&[("lib/arm64-v8a/libunity.so", b"\x7fELFstub")]);
        let apks_bundle = build_stored_zip(&[
            ("base.apk", &base_apk),
            ("split_config.arm64_v8a.apk", &arm64_split),
        ]);

        let inspected = inspect_package_bytes(&apks_bundle, "demo-game.apks")
            .expect(".apks split archive must parse");
        assert!(inspected.is_split_bundle);
        assert_eq!(inspected.split_count, 2);
        assert_eq!(inspected.package_name, "com.kukuvm.launcher");
        assert!(inspected.arm64_compatible);
        assert_eq!(inspected.native_abis, vec!["arm64-v8a".to_owned()]);
        // `libunity.so` inside split promotes package to landscape game!
        assert!(inspected.is_game);
        assert_eq!(inspected.recommended_orientation, "landscape");
    }

    #[test]
    fn store_controller_compliance_rejects_accessibility_and_install_permissions() {
        let mut clean = InspectedPackage {
            file_name: "kuku-remote-controller.apk".into(),
            size_bytes: 1024,
            sha256: "0".repeat(64),
            is_split_bundle: false,
            split_count: 1,
            package_name: "com.kukuvm.remote".into(),
            app_label: "KuKu Remote".into(),
            localized_labels: HashMap::new(),
            version_name: "0.1.0".into(),
            version_code: 1,
            min_sdk: Some(29),
            target_sdk: Some(35),
            native_abis: vec!["arm64-v8a".into()],
            arm64_compatible: true,
            is_game: false,
            recommended_orientation: "portrait".into(),
            permissions: vec![
                "android.permission.INTERNET".into(),
                "com.android.launcher.permission.INSTALL_SHORTCUT".into(),
            ],
            binds_accessibility_service: false,
            declares_media_projection_fgs: false,
            icon_bytes: None,
            icon_mime: None,
        };
        assert!(verify_store_controller_compliance(&clean).is_ok());

        clean.permissions.push("android.permission.REQUEST_INSTALL_PACKAGES".into());
        assert!(verify_store_controller_compliance(&clean).is_err());

        clean.permissions.pop();
        clean.binds_accessibility_service = true;
        assert!(verify_store_controller_compliance(&clean).is_err());
    }
}
