//! L5 消费级工具：主机 ↔ 客户机文件互传（`docs/03-DELIVERY-ROADMAP.md` G5-3）。
//!
//! Architectural boundary: this module plans the push and validates the inputs; the `adb push`
//! spawn lives in `kuku-qemu::adb::AdbClient` (禁令 2). Drag-and-drop files land in one predictable
//! guest folder that shows up in the guest's Files app / Downloads view.
//!
//! ## Why a single shared folder
//!
//! MuMu-style tools drop shared files next to the user's other downloads so any guest file picker
//! can reach them without scoped-storage gymnastics. `/sdcard/Download/KukuShare` is scoped-storage
//! friendly on API 33+ (`Download/KukuShare` needs no `MANAGE_EXTERNAL_STORAGE`), unlike
//! `/sdcard/Android/data/...` which is unreadable to third-party apps on API 30+.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{KukuError, Result};

/// Guest folder that receives shared files.
pub const SHARE_DIR: &str = "/sdcard/Download/KukuShare";

/// Maximum number of files accepted in one drop.
pub const MAX_SHARE_FILES: usize = 32;

/// Maximum total bytes accepted in one drop (2 GiB — `adb push` of more is not interactive).
pub const MAX_SHARE_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Maximum length of a single remote file name.
pub const MAX_SHARE_NAME_LEN: usize = 96;

/// One planned push.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareFile {
    /// Host-side absolute path.
    pub local_path: String,
    /// Name inside [`SHARE_DIR`] (unique within the batch).
    pub remote_name: String,
    /// Size in bytes.
    pub size_bytes: u64,
}

impl ShareFile {
    /// Absolute guest path this file is pushed to.
    pub fn remote_path(&self) -> String {
        format!("{SHARE_DIR}/{}", self.remote_name)
    }
}

/// Sanitises a host file name into something safe to place inside [`SHARE_DIR`].
///
/// Keeps the extension (so the guest can pick the right handler) but strips every path separator,
/// control character and shell metacharacter. `..` collapses to `_` rather than escaping the share
/// directory.
pub fn sanitize_share_name(name: &str) -> Result<String> {
    let file_name = Path::new(name)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .trim();
    if file_name.is_empty() || file_name == "." || file_name == ".." {
        return Err(KukuError::FileShare(format!(
            "file name {name:?} is not usable"
        )));
    }

    let mut out = String::with_capacity(file_name.len());
    for ch in file_name.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | ' ') {
            out.push(ch);
        } else {
            // Non-ASCII (e.g. CJK) file names are legitimate; keep them.
            if ch.is_alphanumeric() {
                out.push(ch);
            } else {
                out.push('_');
            }
        }
    }
    let out = out.trim().trim_matches('.').to_owned();
    if out.is_empty() || out == "." || out == ".." {
        return Err(KukuError::FileShare(format!(
            "file name {name:?} contains no usable characters"
        )));
    }
    if out.chars().count() > MAX_SHARE_NAME_LEN {
        return Err(KukuError::FileShare(format!(
            "file name must be at most {MAX_SHARE_NAME_LEN} characters, got {}",
            out.chars().count()
        )));
    }
    Ok(out)
}

/// Splits `name` into stem + extension at the **last** dot (so `a.tar.gz` keeps `.gz`).
fn split_name(name: &str) -> (String, String) {
    match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => (stem.to_owned(), format!(".{ext}")),
        _ => (name.to_owned(), String::new()),
    }
}

/// Plans a push batch from already-resolved `(name, size)` pairs.
///
/// Split out from [`plan_share`] so the dedupe/size rules can be tested without touching the
/// filesystem.
pub fn plan_from_entries<S: AsRef<str>>(entries: &[(S, u64)]) -> Result<Vec<ShareFile>> {
    if entries.is_empty() {
        return Err(KukuError::FileShare(
            "no files were provided to share".to_owned(),
        ));
    }
    if entries.len() > MAX_SHARE_FILES {
        return Err(KukuError::FileShare(format!(
            "cannot share more than {MAX_SHARE_FILES} files at once, got {}",
            entries.len()
        )));
    }

    let mut total: u64 = 0;
    for (_, size) in entries {
        total = total.saturating_add(*size);
    }
    if total > MAX_SHARE_BYTES {
        return Err(KukuError::FileShare(format!(
            "share batch is {total} bytes, which exceeds the {MAX_SHARE_BYTES} byte limit"
        )));
    }

    let mut used: Vec<String> = Vec::with_capacity(entries.len());
    let mut planned = Vec::with_capacity(entries.len());
    for (name, size) in entries {
        let base = sanitize_share_name(name.as_ref())?;
        let (stem, ext) = split_name(&base);
        let mut candidate = base.clone();
        let mut suffix = 1u32;
        while used.iter().any(|taken| taken == &candidate) {
            candidate = format!("{stem}-{suffix}{ext}");
            suffix += 1;
        }
        used.push(candidate.clone());
        planned.push(ShareFile {
            // The host path is attached by `plan_share`; the pure planner only cares about names.
            local_path: String::new(),
            remote_name: candidate,
            size_bytes: *size,
        });
    }
    Ok(planned)
}

/// Plans a push batch for real host paths, rejecting missing files, directories and empty drops.
pub fn plan_share(paths: &[PathBuf]) -> Result<Vec<ShareFile>> {
    if paths.is_empty() {
        return Err(KukuError::FileShare(
            "no files were provided to share".to_owned(),
        ));
    }
    if paths.len() > MAX_SHARE_FILES {
        return Err(KukuError::FileShare(format!(
            "cannot share more than {MAX_SHARE_FILES} files at once, got {}",
            paths.len()
        )));
    }

    let mut entries: Vec<(String, u64)> = Vec::with_capacity(paths.len());
    for path in paths {
        let metadata = std::fs::metadata(path).map_err(|err| {
            KukuError::FileShare(format!("cannot read {}: {err}", path.display()))
        })?;
        if !metadata.is_file() {
            return Err(KukuError::FileShare(format!(
                "{} is not a regular file (directories are shared as archives, not pushes)",
                path.display()
            )));
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| {
                KukuError::FileShare(format!("{} has no usable file name", path.display()))
            })?
            .to_owned();
        entries.push((name, metadata.len()));
    }

    let mut planned = plan_from_entries(&entries)?;
    for (file, path) in planned.iter_mut().zip(paths.iter()) {
        file.local_path = path.display().to_string();
    }
    Ok(planned)
}

/// Builds the `adb push` argument list for one planned file.
pub fn push_args(file: &ShareFile) -> Vec<String> {
    vec![file.local_path.clone(), file.remote_path()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_dropped_files_land_in_the_share_folder() {
        // The G5 DoD asks specifically for three files.
        let planned = plan_from_entries(&[
            ("screenshot.png", 1024u64),
            ("save.dat", 2048),
            ("notes.txt", 16),
        ])
        .unwrap();

        assert_eq!(planned.len(), 3);
        let remotes: Vec<String> = planned.iter().map(ShareFile::remote_path).collect();
        assert_eq!(
            remotes,
            vec![
                "/sdcard/Download/KukuShare/screenshot.png",
                "/sdcard/Download/KukuShare/save.dat",
                "/sdcard/Download/KukuShare/notes.txt",
            ]
        );
    }

    #[test]
    fn duplicate_names_are_suffixed_not_overwritten() {
        let planned = plan_from_entries(&[
            ("a.png", 1u64),
            ("a.png", 2),
            ("a.png", 3),
            ("a.tar.gz", 4),
            ("a.tar.gz", 5),
        ])
        .unwrap();
        let names: Vec<&str> = planned.iter().map(|f| f.remote_name.as_str()).collect();
        assert_eq!(names, vec!["a.png", "a-1.png", "a-2.png", "a.tar.gz", "a.tar-1.gz"]);
    }

    #[test]
    fn names_are_stripped_of_paths_and_metacharacters() {
        assert_eq!(sanitize_share_name("../../etc/passwd").unwrap(), "passwd");
        assert_eq!(sanitize_share_name("/tmp/a b.png").unwrap(), "a b.png");
        assert_eq!(sanitize_share_name("a;rm -rf.png").unwrap(), "a_rm -rf.png");
        // `..` alone is rejected rather than turned into a traversal.
        assert!(sanitize_share_name("..").is_err());
        assert!(sanitize_share_name("").is_err());
        assert!(sanitize_share_name("   ").is_err());
        // CJK names survive.
        assert_eq!(sanitize_share_name("存档 副本.zip").unwrap(), "存档 副本.zip");
    }

    #[test]
    fn batch_limits_are_enforced() {
        assert!(plan_from_entries::<&str>(&[]).is_err());

        let too_many: Vec<(String, u64)> = (0..=MAX_SHARE_FILES)
            .map(|i| (format!("f{i}.bin"), 1))
            .collect();
        assert!(plan_from_entries(&too_many).is_err());

        assert!(plan_from_entries(&[("big.bin", MAX_SHARE_BYTES + 1)]).is_err());
        assert!(plan_from_entries(&[("ok.bin", MAX_SHARE_BYTES)]).is_ok());
    }

    #[test]
    fn push_args_pair_local_path_with_remote_path() {
        let planned = plan_from_entries(&[("a.bin", 1u64)]).unwrap();
        let mut file = planned[0].clone();
        file.local_path = "/Users/me/a.bin".to_owned();
        assert_eq!(
            push_args(&file),
            vec![
                "/Users/me/a.bin".to_owned(),
                "/sdcard/Download/KukuShare/a.bin".to_owned()
            ]
        );
    }

    #[test]
    fn plan_share_reads_real_files_and_rejects_directories() {
        let dir = std::env::temp_dir().join(format!("kukuvm-share-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let one = dir.join("alpha.png");
        let two = dir.join("beta.txt");
        std::fs::write(&one, b"alpha").unwrap();
        std::fs::write(&two, b"beta!").unwrap();

        let planned = plan_share(&[one.clone(), two.clone()]).unwrap();
        assert_eq!(planned.len(), 2);
        assert_eq!(planned[0].remote_name, "alpha.png");
        assert_eq!(planned[0].size_bytes, 5);
        assert_eq!(planned[1].size_bytes, 5);
        assert_eq!(planned[0].local_path, one.display().to_string());

        // A directory is rejected instead of being silently skipped.
        let sub = dir.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        assert!(plan_share(&[sub]).is_err());
        // A missing path is rejected with a readable message.
        assert!(plan_share(&[dir.join("ghost.bin")]).is_err());
        assert!(plan_share(&[]).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
