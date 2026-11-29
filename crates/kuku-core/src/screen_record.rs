//! L5 消费级工具：屏录（`docs/03-DELIVERY-ROADMAP.md` G5-2）。
//!
//! Architectural boundary: this module is **pure planning + artifact validation**. It builds the
//! guest-side `screenrecord` command line and decides whether a pulled file is a playable MP4; the
//! process spawn lives in `kuku-qemu::adb::AdbClient` (禁令 2) and nothing here touches
//! `adb shell input` (禁令 3), so recording cannot disturb the QMP touch path.
//!
//! ## Why guest-side recording rather than MJPEG from `poll_live_frame`
//!
//! Pulling frames from the webview and muxing them on the host would compete with the live render
//! loop the user is watching. `screenrecord` runs entirely inside the guest, so the UI keeps its
//! full frame budget while the guest writes an H.264 MP4 that we pull once at the end.

use serde::{Deserialize, Serialize};

use crate::error::{KukuError, Result};

/// Shortest accepted recording length.
pub const MIN_RECORDING_SECS: u32 = 1;
/// Longest accepted recording length: `screenrecord`'s own `--time-limit` ceiling is 180 s.
pub const MAX_RECORDING_SECS: u32 = 180;
/// Default length used by the UI (the G5 DoD asks for 30 s).
pub const DEFAULT_RECORDING_SECS: u32 = 30;

/// Lowest accepted bit rate.
pub const MIN_BIT_RATE_BPS: u32 = 1_000_000;
/// Highest accepted bit rate.
pub const MAX_BIT_RATE_BPS: u32 = 50_000_000;
/// Default bit rate: 1080p games at 120 Hz look acceptable here.
pub const DEFAULT_BIT_RATE_BPS: u32 = 8_000_000;

/// Guest directory recordings are written to before being pulled.
pub const GUEST_MOVIE_DIR: &str = "/sdcard/Movies/KuKuVM";

/// Longest file stem we accept, to stay clear of filesystem limits after the `.mp4` suffix.
pub const MAX_STEM_LEN: usize = 64;

/// Options for one screen recording.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordingOptions {
    /// Recording length in seconds, `1..=180`.
    pub duration_secs: u32,
    /// Encoder bit rate in bits per second, `1_000_000..=50_000_000`.
    pub bit_rate_bps: u32,
    /// Optional explicit frame size; `None` lets the guest pick the current display size.
    pub size: Option<(u32, u32)>,
}

impl Default for RecordingOptions {
    fn default() -> Self {
        Self {
            duration_secs: DEFAULT_RECORDING_SECS,
            bit_rate_bps: DEFAULT_BIT_RATE_BPS,
            size: None,
        }
    }
}

impl RecordingOptions {
    /// Builds validated options for `duration_secs` at the default bit rate.
    pub fn new(duration_secs: u32) -> Result<Self> {
        let options = Self {
            duration_secs,
            ..Self::default()
        };
        options.validate()?;
        Ok(options)
    }

    /// Overrides the bit rate (validated with the rest of the options).
    pub fn with_bit_rate(mut self, bit_rate_bps: u32) -> Result<Self> {
        self.bit_rate_bps = bit_rate_bps;
        self.validate()?;
        Ok(self)
    }

    /// Overrides the frame size (validated with the rest of the options).
    pub fn with_size(mut self, width: u32, height: u32) -> Result<Self> {
        self.size = Some((width, height));
        self.validate()?;
        Ok(self)
    }

    /// Validates every field; failures are `KukuError::Recording` with a readable message.
    pub fn validate(&self) -> Result<()> {
        if !(MIN_RECORDING_SECS..=MAX_RECORDING_SECS).contains(&self.duration_secs) {
            return Err(KukuError::Recording(format!(
                "recording length must be within {MIN_RECORDING_SECS}..={MAX_RECORDING_SECS} seconds, got {}",
                self.duration_secs
            )));
        }
        if !(MIN_BIT_RATE_BPS..=MAX_BIT_RATE_BPS).contains(&self.bit_rate_bps) {
            return Err(KukuError::Recording(format!(
                "bit rate must be within {MIN_BIT_RATE_BPS}..={MAX_BIT_RATE_BPS} bit/s, got {}",
                self.bit_rate_bps
            )));
        }
        if let Some((width, height)) = self.size {
            if width == 0 || height == 0 {
                return Err(KukuError::Recording(
                    "recording frame size must be non-zero".to_owned(),
                ));
            }
        }
        Ok(())
    }
}

/// A resolved recording job: where the guest writes it and what it is called on the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordingPlan {
    /// Absolute path inside the guest.
    pub remote_path: String,
    /// Host-side file name (always ends with `.mp4`).
    pub file_name: String,
}

impl RecordingPlan {
    /// Resolves a plan for `options`, sanitising `stem` into a safe guest file name.
    pub fn for_stem(options: &RecordingOptions, stem: &str) -> Result<Self> {
        options.validate()?;
        let safe = sanitize_stem(stem)?;
        let file_name = format!("{safe}.mp4");
        Ok(Self {
            remote_path: format!("{GUEST_MOVIE_DIR}/{file_name}"),
            file_name,
        })
    }

    /// The guest-side shell command (arguments after `shell`), ready for
    /// `AdbClient::shell_argv`-style dispatch.
    ///
    /// Every component is either a validated integer or a sanitised stem, so no quoting is needed.
    pub fn shell_command(&self, options: &RecordingOptions) -> Result<String> {
        options.validate()?;
        let mut parts = vec![
            "screenrecord".to_owned(),
            "--time-limit".to_owned(),
            options.duration_secs.to_string(),
            "--bit-rate".to_owned(),
            options.bit_rate_bps.to_string(),
        ];
        if let Some((width, height)) = options.size {
            parts.push("--size".to_owned());
            parts.push(format!("{width}x{height}"));
        }
        parts.push(shell_single_quote(&self.remote_path));
        Ok(parts.join(" "))
    }
}

/// Keeps `[A-Za-z0-9._-]`, collapses every other byte into `_`, and rejects empty/oversized stems.
///
/// A stem that becomes empty after sanitising is rejected rather than silently replaced: the caller
/// passed something meaningless and should hear about it.
pub fn sanitize_stem(stem: &str) -> Result<String> {
    let trimmed = stem.trim();
    if trimmed.is_empty() {
        return Err(KukuError::Recording(
            "recording name must not be empty".to_owned(),
        ));
    }
    let mut out = String::with_capacity(trimmed.len());
    for ch in trimmed.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    // A leading dot would make the host-side `.mp4` a hidden file, and `..` is path traversal.
    let out = out.trim_matches('.').trim_matches('-').to_owned();
    // A name made only of punctuation (`!!!` → `___`) is not a name; reject it rather than shipping
    // files the user cannot tell apart.
    if out.is_empty() || !out.chars().any(|ch| ch.is_alphanumeric()) {
        return Err(KukuError::Recording(format!(
            "recording name {stem:?} contains no usable characters"
        )));
    }
    if out.len() > MAX_STEM_LEN {
        return Err(KukuError::Recording(format!(
            "recording name must be at most {MAX_STEM_LEN} characters, got {}",
            out.len()
        )));
    }
    Ok(out)
}

/// POSIX single-quote escaping for the one path we put on a guest shell command line.
fn shell_single_quote(input: &str) -> String {
    if !input.contains('\'') {
        return format!("'{input}'");
    }
    let mut out = String::with_capacity(input.len() + 2);
    out.push('\'');
    for ch in input.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Reports whether `bytes` looks like a playable MP4.
///
/// Two conditions, both cheap and both necessary:
/// 1. an ISO-BMFF `ftyp` box at offset 4 (this rejects empty pulls and TRS-80-style errors written
///    into the file by a failed `adb pull`);
/// 2. a `moov` box somewhere in the payload — a file truncated before the index cannot be played by
///    `AVFoundation`, which is exactly the failure mode a killed `screenrecord` produces.
pub fn is_playable_mp4(bytes: &[u8]) -> bool {
    if bytes.len() < 16 {
        return false;
    }
    if &bytes[4..8] != b"ftyp" {
        return false;
    }
    // The `moov` box name appears verbatim; scanning raw bytes is sufficient and avoids a full
    // box parser for a sanity check.
    bytes
        .windows(4)
        .any(|window| window == b"moov")
}

/// A finished recording pulled back to the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordingArtifact {
    /// Host-side absolute path of the pulled file.
    pub local_path: String,
    /// Size in bytes as measured on the host.
    pub size_bytes: u64,
    /// Length requested for this recording.
    pub duration_secs: u32,
    /// Whether [`is_playable_mp4`] accepted the pulled bytes.
    pub playable: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal MP4 skeleton: `[len][ftyp]....[len][moov]....`.
    fn mp4_bytes(with_moov: bool) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&20u32.to_be_bytes());
        bytes.extend_from_slice(b"ftyp");
        bytes.extend_from_slice(b"isom");
        bytes.extend_from_slice(&[0, 0, 0, 0]);
        bytes.extend_from_slice(&8u32.to_be_bytes());
        if with_moov {
            bytes.extend_from_slice(b"moov");
        } else {
            bytes.extend_from_slice(b"mdat");
        }
        bytes
    }

    #[test]
    fn dod_thirty_second_recording_is_accepted_at_defaults() {
        let options = RecordingOptions::new(30).unwrap();
        assert_eq!(options.duration_secs, 30);
        assert_eq!(options.bit_rate_bps, DEFAULT_BIT_RATE_BPS);
        assert_eq!(options.size, None);

        let plan = RecordingPlan::for_stem(&options, "kuku-2026").unwrap();
        assert_eq!(plan.file_name, "kuku-2026.mp4");
        assert_eq!(plan.remote_path, "/sdcard/Movies/KuKuVM/kuku-2026.mp4");
        assert_eq!(
            plan.shell_command(&options).unwrap(),
            "screenrecord --time-limit 30 --bit-rate 8000000 '/sdcard/Movies/KuKuVM/kuku-2026.mp4'"
        );
    }

    #[test]
    fn duration_and_bit_rate_bounds_are_enforced() {
        assert!(RecordingOptions::new(0).is_err());
        assert!(RecordingOptions::new(MAX_RECORDING_SECS + 1).is_err());
        assert!(RecordingOptions::new(MAX_RECORDING_SECS).is_ok());

        let base = RecordingOptions::default();
        assert!(base.with_bit_rate(MIN_BIT_RATE_BPS - 1).is_err());
        assert!(base.with_bit_rate(MAX_BIT_RATE_BPS + 1).is_err());
        assert_eq!(
            base.with_bit_rate(MIN_BIT_RATE_BPS).unwrap().bit_rate_bps,
            MIN_BIT_RATE_BPS
        );
    }

    #[test]
    fn explicit_size_is_rendered_into_the_command() {
        let options = RecordingOptions::new(10).unwrap().with_size(1280, 720).unwrap();
        let plan = RecordingPlan::for_stem(&options, "small").unwrap();
        assert_eq!(
            plan.shell_command(&options).unwrap(),
            "screenrecord --time-limit 10 --bit-rate 8000000 --size 1280x720 '/sdcard/Movies/KuKuVM/small.mp4'"
        );

        let zero = RecordingOptions {
            size: Some((0, 720)),
            ..RecordingOptions::default()
        };
        assert!(zero.validate().is_err());
    }

    #[test]
    fn stems_are_sanitised_against_shell_and_path_tricks() {
        // Shell metacharacters and path separators collapse into `_`.
        assert_eq!(sanitize_stem("a;rm -rf /").unwrap(), "a_rm_-rf__");
        // Path separators are gone, so the result cannot escape `GUEST_MOVIE_DIR` even though the
        // (harmless) `..` text survives.
        let traversal = sanitize_stem("../../etc/passwd").unwrap();
        assert!(!traversal.contains('/'), "got {traversal}");
        assert!(!traversal.starts_with('.'), "got {traversal}");
        assert!(traversal.ends_with("etc_passwd"), "got {traversal}");
        // A leading dot would create a hidden host file.
        assert_eq!(sanitize_stem(".hidden").unwrap(), "hidden");
        // Whitespace-only and pure-punctuation stems are rejected, not silently renamed.
        assert!(sanitize_stem("   ").is_err());
        assert!(sanitize_stem("...").is_err());
        assert!(sanitize_stem("!!!").is_err());
        assert!(sanitize_stem(&"a".repeat(MAX_STEM_LEN + 1)).is_err());

        let options = RecordingOptions::new(30).unwrap();
        let plan = RecordingPlan::for_stem(&options, "游 戏;1").unwrap();
        assert_eq!(plan.file_name, "____1.mp4");
        assert!(!plan.shell_command(&options).unwrap().contains(';'));
    }

    #[test]
    fn single_quotes_in_the_path_are_escaped() {
        // `sanitize_stem` already removes quotes, so exercise the helper directly.
        assert_eq!(shell_single_quote("/a/b.mp4"), "'/a/b.mp4'");
        assert_eq!(shell_single_quote("/a/it's.mp4"), "'/a/it'\\''s.mp4'");
    }

    #[test]
    fn playable_mp4_needs_ftyp_and_moov() {
        assert!(is_playable_mp4(&mp4_bytes(true)));
        assert!(!is_playable_mp4(&mp4_bytes(false)), "missing moov = unplayable");
        assert!(!is_playable_mp4(b""), "empty pull");
        assert!(!is_playable_mp4(b"error: device offline"));
        assert!(!is_playable_mp4(b"not-an-mp4-at-all-really"), "no ftyp box");
    }
}
