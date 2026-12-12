#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

fn clean_version(raw: &str) -> Option<String> {
    let first_line = raw.lines().next().unwrap_or("").trim();
    if first_line.is_empty() || first_line.chars().any(|c| c.is_control()) {
        return None;
    }
    let stripped = first_line
        .strip_prefix('v')
        .or_else(|| first_line.strip_prefix('V'))
        .filter(|rest| rest.as_bytes().first().is_some_and(|b| b.is_ascii_digit()))
        .unwrap_or(first_line);
    (!stripped.is_empty()).then(|| stripped.to_owned())
}

fn read_version_file(path: &Path) -> Option<String> {
    let content = std::fs::read_to_string(path).ok()?;
    clean_version(&content)
}

fn main() {
    println!("cargo:rerun-if-env-changed=KUKU_RELAY_BUILD_VERSION");
    println!("cargo:rerun-if-changed=VERSION");
    println!("cargo:rerun-if-changed=../VERSION");

    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."));

    let local_version_path = manifest_dir.join("VERSION");
    let parent_version_path = manifest_dir.join("..").join("VERSION");

    let resolved = std::env::var("KUKU_RELAY_BUILD_VERSION")
        .ok()
        .and_then(|v| clean_version(&v))
        .or_else(|| read_version_file(&local_version_path))
        .or_else(|| read_version_file(&parent_version_path))
        .or_else(|| {
            std::env::var("CARGO_PKG_VERSION")
                .ok()
                .and_then(|v| clean_version(&v))
        })
        .unwrap_or_else(|| "0.1.8".to_owned());

    println!("cargo:rustc-env=KUKU_NATIVE_BUILD_VERSION={resolved}");
}
