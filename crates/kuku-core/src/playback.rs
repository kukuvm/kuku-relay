use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::{KukuError, Result};
use crate::input::{InputDomainEvent, JitterConfig, JitterRng, TouchSlotCommand};

/// Default ring buffer capacity for recorded domain input events.
pub const DEFAULT_RECORDER_RING_CAPACITY: usize = 8192;

/// Lowest accepted playback speed multiplier (`docs/03-DELIVERY-ROADMAP.md` G4-2).
pub const MIN_PLAYBACK_SPEED: f32 = 0.25;
/// Highest accepted playback speed multiplier.
pub const MAX_PLAYBACK_SPEED: f32 = 8.0;
/// Safety ceiling on generated passes so a `Duration` loop cannot explode the schedule.
pub const MAX_SCHEDULED_PASSES: usize = 10_000;

/// A single timestamped domain input event captured after L3 keymap translation.
///
/// Architectural boundary (`docs/01-CRATE-CONTRACTS.md`):
/// L4 never records raw QMP pixel commands; it records resolution-normalized `InputDomainEvent`s
/// so scripts recorded on 1920x1080 can be replayed on 1280x720 or 2560x1440 instances.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecordedEvent {
    /// Milliseconds elapsed since the start of the recording session.
    pub offset_ms: u64,
    /// Normalized domain event (`Tap`, `Joystick`, `CameraLook`, `AimedSkill`, etc.).
    pub event: InputDomainEvent,
}

/// How many passes a playback run should perform (`docs/03` G4-1).
///
/// Wire format is `{"kind":"count","value":3}` / `{"kind":"duration","value":{"secs":5,"nanos":0}}`
/// / `{"kind":"manual"}`. Legacy `loop_playback: bool` maps as `true -> Manual`, `false -> Count(1)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum PlaybackLoopMode {
    /// Play exactly N passes (N is clamped to at least 1).
    Count(u32),
    /// Keep looping until the accumulated planned time reaches this duration.
    Duration(Duration),
    /// Loop until the runtime stops it (unbounded).
    Manual,
}

impl PlaybackLoopMode {
    /// Converts the legacy `loop_playback` flag into a loop mode.
    pub fn from_legacy(loop_playback: bool) -> Self {
        if loop_playback {
            Self::Manual
        } else {
            Self::Count(1)
        }
    }

    /// Backward-compatible projection onto the legacy boolean.
    pub fn to_legacy(&self) -> bool {
        !matches!(self, Self::Count(1))
    }
}

/// Speed and inter-iteration timing for a playback run (`docs/03` G4-2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlaybackOptions {
    /// Time multiplier in `0.25..=8.0`; `2.0` plays twice as fast.
    pub speed: f32,
    /// Idle gap inserted **between** passes (not before the first one).
    pub inter_iteration_interval: Duration,
    /// Optional tap jitter; `None` (the default) keeps coordinates untouched.
    #[serde(default)]
    pub jitter: Option<JitterConfig>,
}

impl Default for PlaybackOptions {
    fn default() -> Self {
        Self {
            speed: 1.0,
            inter_iteration_interval: Duration::ZERO,
            jitter: None,
        }
    }
}

impl PlaybackOptions {
    /// Validates the speed range (`0.25..=8.0`, finite).
    pub fn validate(&self) -> Result<()> {
        if !self.speed.is_finite()
            || !(MIN_PLAYBACK_SPEED..=MAX_PLAYBACK_SPEED).contains(&self.speed)
        {
            return Err(KukuError::Automation(format!(
                "playback speed must be within {MIN_PLAYBACK_SPEED}..={MAX_PLAYBACK_SPEED}, got {}",
                self.speed
            )));
        }
        Ok(())
    }

    /// Scales a recorded offset by the speed multiplier.
    pub fn scale_offset_ms(&self, offset_ms: u64) -> u64 {
        ((offset_ms as f64) / (self.speed.max(MIN_PLAYBACK_SPEED) as f64)).round() as u64
    }

    /// Interval between passes in milliseconds.
    pub fn interval_ms(&self) -> u64 {
        self.inter_iteration_interval.as_millis().min(u64::MAX as u128) as u64
    }
}

/// Action recording mode for L4 automation scripts.
///
/// - `Precision` (default): drops intermediate pointer hover/move trajectories between discrete
///   A -> B actions while preserving clicks and endpoints, drastically reducing step count.
/// - `Realtime`: records every raw pointer movement and micro-timing sample as-is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordingStepMode {
    #[default]
    Precision,
    Realtime,
}

/// Versioned JSON automation script produced by `EventRecorder`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AutomationScript {
    pub schema_version: u32,
    pub name: String,
    pub source_resolution: (u32, u32),
    /// Legacy loop flag; kept for schema compatibility (`PlaybackLoopMode::from_legacy`).
    pub loop_playback: bool,
    /// Whether the recording was made after acknowledging the ToS compliance notice.
    ///
    /// Defaults to `false` for scripts written before this field existed, which import validation
    /// treats as "not acknowledged" rather than silently trusting them.
    #[serde(default)]
    pub tos_acknowledged: bool,
    /// Recording step density mode (`"precision"` by default or `"realtime"`).
    #[serde(default)]
    pub step_mode: RecordingStepMode,
    /// Whether script playback should automatically sync via the instance's Synchronizer group.
    #[serde(default)]
    pub sync_enabled: bool,
    /// Provenance of each composed segment (script names), for UI display.
    #[serde(default)]
    pub segments: Vec<String>,
    pub events: Vec<RecordedEvent>,
}

impl AutomationScript {
    pub const CURRENT_SCHEMA_VERSION: u32 = 1;

    /// Total duration of a single playback pass in milliseconds.
    pub fn duration_ms(&self) -> u64 {
        self.events.last().map_or(0, |e| e.offset_ms)
    }

    /// Loop mode implied by the legacy `loop_playback` flag.
    pub fn loop_mode(&self) -> PlaybackLoopMode {
        PlaybackLoopMode::from_legacy(self.loop_playback)
    }

    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string_pretty(self).map_err(|err| {
            KukuError::Automation(format!("Failed to serialize AutomationScript: {err}"))
        })
    }

    pub fn from_json(raw: &str) -> Result<Self> {
        serde_json::from_str(raw).map_err(|err| {
            KukuError::Automation(format!("Failed to deserialize AutomationScript: {err}"))
        })
    }

    /// Validates a script for import: schema version, ToS acknowledgement, and event integrity.
    ///
    /// Rejects rather than repairs — a script that fails here is not silently played back.
    pub fn validate_for_import(&self) -> Result<()> {
        if self.schema_version != Self::CURRENT_SCHEMA_VERSION {
            return Err(KukuError::Automation(format!(
                "script '{}' has unsupported schema_version {} (expected {})",
                self.name,
                self.schema_version,
                Self::CURRENT_SCHEMA_VERSION
            )));
        }
        if !self.tos_acknowledged {
            return Err(KukuError::Automation(format!(
                "script '{}' is not marked as ToS-acknowledged; re-record it after acknowledging the compliance notice",
                self.name
            )));
        }
        if self.events.is_empty() {
            return Err(KukuError::Automation(format!(
                "script '{}' contains no events",
                self.name
            )));
        }
        let mut previous = 0u64;
        for (index, item) in self.events.iter().enumerate() {
            if item.offset_ms < previous {
                return Err(KukuError::Automation(format!(
                    "script '{}' event #{index} goes backwards in time ({} < {previous})",
                    self.name, item.offset_ms
                )));
            }
            previous = item.offset_ms;
            item.event.validate_normalized().map_err(|err| {
                KukuError::Automation(format!("script '{}' event #{index}: {err}", self.name))
            })?;
        }
        Ok(())
    }

    /// Writes the script as pretty JSON to `path`.
    pub fn export_to_file(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, self.to_json()?)?;
        Ok(())
    }

    /// Reads and validates a single script file.
    pub fn import_from_file(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)?;
        let script = Self::from_json(&raw)?;
        script.validate_for_import()?;
        Ok(script)
    }

    /// Imports every `*.json` in `dir`, returning one result per file (failures are reported, not fatal).
    pub fn import_from_dir(dir: &Path) -> Vec<(PathBuf, Result<Self>)> {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut paths: Vec<PathBuf> = entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| {
                path.extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
            })
            .collect();
        paths.sort();

        paths
            .into_iter()
            .map(|path| {
                let result = Self::import_from_file(&path);
                (path, result)
            })
            .collect()
    }

    /// Compacts a stream of recorded events into **Precision** steps by dropping redundant
    /// intermediate pointer-move samples between A and B while keeping every discrete press,
    /// release, deliberate swipe endpoint, key/gamepad action, and non-trivial direction change.
    pub fn compact_to_precision(events: &[RecordedEvent]) -> Vec<RecordedEvent> {
        let mut out: Vec<RecordedEvent> = Vec::with_capacity(events.len());
        let mut pressed_anchor: std::collections::HashMap<u32, (f32, f32)> =
            std::collections::HashMap::new();
        let mut slot_down: std::collections::HashMap<u32, bool> = std::collections::HashMap::new();

        for (idx, item) in events.iter().enumerate() {
            match &item.event {
                InputDomainEvent::Tap {
                    slot,
                    x_norm,
                    y_norm,
                    pressed,
                } => {
                    let was_down = *slot_down.get(slot).unwrap_or(&false);
                    if !was_down && *pressed {
                        slot_down.insert(*slot, true);
                        pressed_anchor.insert(*slot, (*x_norm, *y_norm));
                        out.push(item.clone());
                    } else if was_down && !*pressed {
                        // Before lifting after a drag/swipe from A -> B, keep one endpoint press at B
                        // if distance from A was significant (> 3% screen), dropping all A..B trajectory noise.
                        if let Some((ax, ay)) = pressed_anchor.get(slot).copied() {
                            if (x_norm - ax).hypot(y_norm - ay) > 0.03 {
                                out.push(RecordedEvent {
                                    offset_ms: item.offset_ms.saturating_sub(12),
                                    event: InputDomainEvent::Tap {
                                        slot: *slot,
                                        x_norm: *x_norm,
                                        y_norm: *y_norm,
                                        pressed: true,
                                    },
                                });
                            }
                        }
                        slot_down.insert(*slot, false);
                        pressed_anchor.remove(slot);
                        out.push(item.clone());
                    } else if was_down && *pressed {
                        // Intermediate move sample while pointer is down: omit unless it's a long drag
                        // and the very next same-slot event isn't already another pressed sample (or up).
                        // Look ahead to check if pointer lifts at B later — we preserve A->B endpoint on Up.
                        let _ = idx;
                    } else {
                        // Stray unpressed move event (pressed == false while already up): drop in precision mode!
                    }
                }
                other => {
                    // For continuous joystick/camera/aim events, collapse back-to-back near-duplicates.
                    if let Some(prev) = out.last() {
                        if let (
                            InputDomainEvent::Joystick { slot: s1, dx: dx1, dy: dy1, .. },
                            InputDomainEvent::Joystick { slot: s2, dx: dx2, dy: dy2, .. },
                        ) = (&prev.event, other)
                        {
                            let release = *dx2 == 0.0 && *dy2 == 0.0;
                            if s1 == s2 && !release && (dx2 - dx1).hypot(dy2 - dy1) < 0.12 {
                                continue;
                            }
                        }
                    }
                    out.push(item.clone());
                }
            }
        }
        out.sort_by_key(|e| e.offset_ms);
        out
    }

    /// Concatenates scripts end-to-end into one script, preserving per-segment provenance.
    ///
    /// Each segment keeps its own relative timing; the next segment starts where the previous one
    /// ended. Normalized coordinates mean segments recorded at different resolutions compose safely.
    pub fn compose(scripts: &[Self]) -> Result<Self> {
        if scripts.is_empty() {
            return Err(KukuError::Automation(
                "compose requires at least one script".to_owned(),
            ));
        }
        for script in scripts {
            script.validate_for_import()?;
        }

        let mut events: Vec<RecordedEvent> = Vec::new();
        let mut segments: Vec<String> = Vec::new();
        let mut base_ms = 0u64;

        for script in scripts {
            for item in &script.events {
                events.push(RecordedEvent {
                    offset_ms: base_ms.saturating_add(item.offset_ms),
                    event: item.event.clone(),
                });
            }
            base_ms = base_ms.saturating_add(script.duration_ms());
            segments.push(script.name.clone());
        }

        events.sort_by_key(|event| event.offset_ms);

        Ok(Self {
            schema_version: Self::CURRENT_SCHEMA_VERSION,
            name: segments.join(" + "),
            source_resolution: scripts[0].source_resolution,
            loop_playback: false,
            tos_acknowledged: true,
            step_mode: if scripts
                .iter()
                .all(|s| s.step_mode == RecordingStepMode::Precision)
            {
                RecordingStepMode::Precision
            } else {
                RecordingStepMode::Realtime
            },
            sync_enabled: scripts.iter().any(|s| s.sync_enabled),
            segments,
            events,
        })
    }
}

/// Ring-buffer recorder for L3 domain input events.
pub struct EventRecorder {
    capacity: usize,
    ring: VecDeque<RecordedEvent>,
    source_resolution: (u32, u32),
    recording: bool,
    /// Step recording density (`Precision` by default, or `Realtime`).
    recording_mode: RecordingStepMode,
    /// One-time compliance notice acknowledgement required before enabling macro recording.
    tos_acknowledged: bool,
}

impl EventRecorder {
    pub fn new(source_resolution: (u32, u32)) -> Self {
        Self::with_capacity(source_resolution, DEFAULT_RECORDER_RING_CAPACITY)
    }

    pub fn with_capacity(source_resolution: (u32, u32), capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            ring: VecDeque::with_capacity(capacity.min(1024)),
            source_resolution,
            recording: false,
            recording_mode: RecordingStepMode::Precision,
            tos_acknowledged: false,
        }
    }

    pub fn set_recording_mode(&mut self, mode: RecordingStepMode) {
        self.recording_mode = mode;
    }

    pub fn recording_mode(&self) -> RecordingStepMode {
        self.recording_mode
    }

    /// Marks the one-time game Terms-of-Service compliance notice as acknowledged by the user.
    pub fn acknowledge_tos_compliance(&mut self) {
        self.tos_acknowledged = true;
    }

    pub fn is_tos_acknowledged(&self) -> bool {
        self.tos_acknowledged
    }

    /// Starts a new recording session. Requires prior `acknowledge_tos_compliance()`.
    pub fn start_recording(&mut self) -> Result<()> {
        if !self.tos_acknowledged {
            return Err(KukuError::Automation(
                "User must acknowledge the one-time game Terms-of-Service compliance notice before recording macros".to_owned(),
            ));
        }
        self.ring.clear();
        self.recording = true;
        Ok(())
    }

    /// Appends a domain event into the bounded ring buffer, evicting the oldest event if full.
    pub fn record(&mut self, offset_ms: u64, event: InputDomainEvent) -> Result<()> {
        if !self.recording {
            return Err(KukuError::Automation(
                "EventRecorder is not currently recording".to_owned(),
            ));
        }
        if self.ring.len() >= self.capacity {
            self.ring.pop_front();
        }
        self.ring.push_back(RecordedEvent { offset_ms, event });
        Ok(())
    }

    /// Stops recording and exports a versioned `AutomationScript`.
    pub fn stop_and_export(
        &mut self,
        name: impl Into<String>,
        loop_playback: bool,
    ) -> Result<AutomationScript> {
        if !self.recording {
            return Err(KukuError::Automation(
                "EventRecorder cannot export because recording was not active".to_owned(),
            ));
        }
        self.recording = false;
        let mut events: Vec<RecordedEvent> = self.ring.drain(..).collect();
        events.sort_by_key(|e| e.offset_ms);
        if self.recording_mode == RecordingStepMode::Precision {
            events = AutomationScript::compact_to_precision(&events);
        }

        Ok(AutomationScript {
            schema_version: AutomationScript::CURRENT_SCHEMA_VERSION,
            name: name.into(),
            source_resolution: self.source_resolution,
            loop_playback,
            tos_acknowledged: self.tos_acknowledged,
            step_mode: self.recording_mode,
            sync_enabled: false,
            segments: Vec::new(),
            events,
        })
    }
}

/// Concrete scheduled touch command projected onto a target instance's resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduledTouchFrame {
    pub scheduled_ms: u64,
    pub command: TouchSlotCommand,
}

/// Pure-Rust playback planner that projects an `AutomationScript` onto any target VM resolution
/// across one or more loop iterations without depending on Tauri or QMP.
pub struct PlaybackScheduler;

impl PlaybackScheduler {
    /// Legacy planner: `iterations` passes when `script.loop_playback` is set, otherwise one pass.
    pub fn build_schedule(
        script: &AutomationScript,
        target_resolution: (u32, u32),
        iterations: usize,
    ) -> Vec<ScheduledTouchFrame> {
        let passes = if script.loop_playback {
            iterations.max(1)
        } else {
            1
        };
        Self::schedule_passes(script, target_resolution, passes, &PlaybackOptions::default(), None)
    }

    /// Speed/interval/jitter-aware planner (`docs/03` G4-1/G4-2/G4-6).
    ///
    /// `PlaybackLoopMode::Manual` produces exactly one pass here — an unbounded loop is driven by the
    /// runtime, which re-schedules pass by pass.
    pub fn build_schedule_with_options(
        script: &AutomationScript,
        target_resolution: (u32, u32),
        mode: PlaybackLoopMode,
        options: &PlaybackOptions,
    ) -> Result<Vec<ScheduledTouchFrame>> {
        options.validate()?;

        let passes = match mode {
            PlaybackLoopMode::Count(count) => count.max(1) as usize,
            PlaybackLoopMode::Manual => 1,
            PlaybackLoopMode::Duration(duration) => {
                let cycle = Self::cycle_span_ms(script, options);
                if cycle == 0 {
                    1
                } else {
                    let wanted = duration.as_millis().min(u64::MAX as u128) as u64;
                    ((wanted.div_ceil(cycle)).max(1) as usize).min(MAX_SCHEDULED_PASSES)
                }
            }
        };

        Ok(Self::schedule_passes(
            script,
            target_resolution,
            passes,
            options,
            options.jitter,
        ))
    }

    /// Time occupied by one pass including its trailing inter-iteration interval.
    fn cycle_span_ms(script: &AutomationScript, options: &PlaybackOptions) -> u64 {
        options
            .scale_offset_ms(script.duration_ms())
            .saturating_add(options.interval_ms())
    }

    fn schedule_passes(
        script: &AutomationScript,
        target_resolution: (u32, u32),
        passes: usize,
        options: &PlaybackOptions,
        jitter: Option<JitterConfig>,
    ) -> Vec<ScheduledTouchFrame> {
        let cycle_span = Self::cycle_span_ms(script, options);
        let mut schedule = Vec::with_capacity(script.events.len() * passes);
        let mut rng = JitterRng::new(0x4B55_4B55_504C_4159);

        for pass in 0..passes {
            let base_ms = (pass as u64).saturating_mul(cycle_span);
            for item in &script.events {
                schedule.push(ScheduledTouchFrame {
                    scheduled_ms: base_ms.saturating_add(options.scale_offset_ms(item.offset_ms)),
                    command: item
                        .event
                        .project_to_resolution_with_jitter(target_resolution, jitter.as_ref(), &mut rng),
                });
            }
        }

        schedule
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tap(x: f32, y: f32, pressed: bool) -> InputDomainEvent {
        InputDomainEvent::Tap {
            slot: 0,
            x_norm: x,
            y_norm: y,
            pressed,
        }
    }

    fn script_with(name: &str, events: Vec<(u64, InputDomainEvent)>, loop_playback: bool) -> AutomationScript {
        AutomationScript {
            schema_version: AutomationScript::CURRENT_SCHEMA_VERSION,
            name: name.to_owned(),
            source_resolution: (1920, 1080),
            loop_playback,
            tos_acknowledged: true,
            step_mode: RecordingStepMode::Precision,
            sync_enabled: false,
            segments: Vec::new(),
            events: events
                .into_iter()
                .map(|(offset_ms, event)| RecordedEvent { offset_ms, event })
                .collect(),
        }
    }

    #[test]
    fn enforces_tos_compliance_gate_before_recording() {
        let mut recorder = EventRecorder::new((1920, 1080));
        assert!(recorder.start_recording().is_err());

        recorder.acknowledge_tos_compliance();
        assert!(recorder.start_recording().is_ok());
    }

    #[test]
    fn records_in_1080p_and_replays_accurately_on_720p_with_looping() {
        let mut recorder = EventRecorder::with_capacity((1920, 1080), 4);
        recorder.acknowledge_tos_compliance();
        recorder.start_recording().unwrap();

        recorder.record(100, tap(0.5, 0.5, true)).unwrap();
        recorder.record(300, tap(0.5, 0.5, false)).unwrap();

        let script = recorder.stop_and_export("DailyFarmLoop", true).unwrap();
        assert!(script.tos_acknowledged);
        let json = script.to_json().unwrap();
        let roundtrip = AutomationScript::from_json(&json).unwrap();
        assert_eq!(roundtrip, script);

        // Replay 2 loop iterations on a 1280x720 instance
        let frames = PlaybackScheduler::build_schedule(&roundtrip, (1280, 720), 2);
        assert_eq!(frames.len(), 4);
        assert_eq!(frames[0].command.x, 640);
        assert_eq!(frames[0].command.y, 360);
        assert_eq!(frames[0].command.pressure, 1000);
        assert_eq!(frames[1].command.pressure, 0);
        assert!(frames[2].scheduled_ms > frames[1].scheduled_ms);
    }

    #[test]
    fn legacy_loop_flag_maps_to_manual_mode() {
        assert_eq!(
            PlaybackLoopMode::from_legacy(true),
            PlaybackLoopMode::Manual
        );
        assert_eq!(PlaybackLoopMode::from_legacy(false), PlaybackLoopMode::Count(1));
        assert!(PlaybackLoopMode::Manual.to_legacy());
        assert!(!PlaybackLoopMode::Count(1).to_legacy());
        assert!(PlaybackLoopMode::Count(3).to_legacy());
    }

    #[test]
    fn dod_two_x_speed_500ms_interval_three_passes_on_720p() {
        // Recorded at 1920x1080: press at 0ms, release at 1000ms.
        let script = script_with("Dod", vec![(0, tap(0.5, 0.5, true)), (1000, tap(0.5, 0.5, false))], false);
        let options = PlaybackOptions {
            speed: 2.0,
            inter_iteration_interval: Duration::from_millis(500),
            jitter: None,
        };

        let frames = PlaybackScheduler::build_schedule_with_options(
            &script,
            (1280, 720),
            PlaybackLoopMode::Count(3),
            &options,
        )
        .expect("schedule");

        // 3 passes x 2 events
        assert_eq!(frames.len(), 6);

        // Speed 2x: 1000ms offset becomes 500ms.
        assert_eq!(frames[0].scheduled_ms, 0);
        assert_eq!(frames[1].scheduled_ms, 500);

        // Cycle span = 500ms (scaled duration) + 500ms interval = 1000ms.
        assert_eq!(frames[2].scheduled_ms, 1000);
        assert_eq!(frames[3].scheduled_ms, 1500);
        assert_eq!(frames[4].scheduled_ms, 2000);
        assert_eq!(frames[5].scheduled_ms, 2500);

        // Projected onto 1280x720 from normalized 0.5.
        assert_eq!(frames[0].command.x, 640);
        assert_eq!(frames[0].command.y, 360);
    }

    #[test]
    fn duration_mode_derives_pass_count_from_scaled_cycle() {
        // 200ms span, speed 1, no interval -> 200ms cycle; 1s should need 5 passes.
        let script = script_with("Dur", vec![(0, tap(0.2, 0.2, true)), (200, tap(0.2, 0.2, false))], false);
        let options = PlaybackOptions::default();

        let frames = PlaybackScheduler::build_schedule_with_options(
            &script,
            (1280, 720),
            PlaybackLoopMode::Duration(Duration::from_secs(1)),
            &options,
        )
        .unwrap();

        assert_eq!(frames.len(), 10, "5 passes x 2 events");
    }

    #[test]
    fn manual_mode_yields_a_single_pass_for_the_runtime_to_repeat() {
        let script = script_with("Manual", vec![(0, tap(0.5, 0.5, true))], true);
        let frames = PlaybackScheduler::build_schedule_with_options(
            &script,
            (1280, 720),
            PlaybackLoopMode::Manual,
            &PlaybackOptions::default(),
        )
        .unwrap();
        assert_eq!(frames.len(), 1);
    }

    #[test]
    fn speed_outside_range_is_rejected() {
        let script = script_with("Speed", vec![(0, tap(0.5, 0.5, true))], false);
        for speed in [0.1f32, 0.0, -1.0, 8.5, f32::NAN] {
            let options = PlaybackOptions {
                speed,
                ..PlaybackOptions::default()
            };
            assert!(
                PlaybackScheduler::build_schedule_with_options(
                    &script,
                    (1280, 720),
                    PlaybackLoopMode::Count(1),
                    &options,
                )
                .is_err(),
                "speed {speed} must be rejected"
            );
        }
    }

    #[test]
    fn compose_concatenates_in_order_and_records_segment_provenance() {
        let first = script_with("FarmA", vec![(0, tap(0.1, 0.1, true)), (100, tap(0.1, 0.1, false))], false);
        let second = script_with("FarmB", vec![(0, tap(0.9, 0.9, true)), (50, tap(0.9, 0.9, false))], false);

        let composed = AutomationScript::compose(&[first, second]).unwrap();

        assert_eq!(composed.segments, vec!["FarmA", "FarmB"]);
        assert_eq!(composed.name, "FarmA + FarmB");
        assert_eq!(composed.events.len(), 4);
        // Second segment is shifted by the first segment's span (100ms).
        assert_eq!(composed.events[2].offset_ms, 100);
        assert_eq!(composed.events[3].offset_ms, 150);
        assert_eq!(composed.duration_ms(), 150);

        // Order is preserved when scheduled.
        let frames = PlaybackScheduler::build_schedule_with_options(
            &composed,
            (1280, 720),
            PlaybackLoopMode::Count(1),
            &PlaybackOptions::default(),
        )
        .unwrap();
        assert_eq!(frames.len(), 4);
        assert_eq!(frames[0].scheduled_ms, 0);
        assert_eq!(frames[2].scheduled_ms, 100);
    }

    #[test]
    fn compose_rejects_empty_input() {
        assert!(AutomationScript::compose(&[]).is_err());
    }

    #[test]
    fn import_rejects_wrong_version_missing_tos_and_off_screen_events() {
        let mut wrong_version = script_with("V", vec![(0, tap(0.5, 0.5, true))], false);
        wrong_version.schema_version = 99;
        assert!(wrong_version.validate_for_import().is_err());

        let mut no_tos = script_with("T", vec![(0, tap(0.5, 0.5, true))], false);
        no_tos.tos_acknowledged = false;
        let err = no_tos.validate_for_import().unwrap_err().to_string();
        assert!(err.contains("ToS"), "got: {err}");

        let mut off_screen = script_with("O", vec![(0, tap(1.5, 0.5, true))], false);
        off_screen.tos_acknowledged = true;
        assert!(off_screen.validate_for_import().is_err());

        let empty = script_with("E", Vec::new(), false);
        assert!(empty.validate_for_import().is_err());

        let mut backwards = script_with("B", vec![(100, tap(0.5, 0.5, true)), (50, tap(0.5, 0.5, false))], false);
        backwards.tos_acknowledged = true;
        assert!(backwards.validate_for_import().is_err());

        let good = script_with("G", vec![(0, tap(0.5, 0.5, true))], false);
        assert!(good.validate_for_import().is_ok());
    }

    #[test]
    fn export_then_import_from_dir_roundtrips_and_reports_failures() {
        let dir = std::env::temp_dir().join(format!("kuku-scripts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let good = script_with("Good", vec![(0, tap(0.5, 0.5, true)), (80, tap(0.5, 0.5, false))], false);
        good.export_to_file(&dir.join("good.json")).unwrap();

        // A corrupt neighbour must be reported, not silently skipped or fatal.
        std::fs::write(dir.join("broken.json"), b"{ not json").unwrap();
        // A non-JSON file is ignored entirely.
        std::fs::write(dir.join("notes.txt"), b"ignore me").unwrap();

        let results = AutomationScript::import_from_dir(&dir);
        assert_eq!(results.len(), 2, "two .json files");
        let good_result = results
            .iter()
            .find(|(path, _)| path.file_name().unwrap() == "good.json")
            .unwrap();
        assert_eq!(good_result.1.as_ref().unwrap(), &good);
        let broken = results
            .iter()
            .find(|(path, _)| path.file_name().unwrap() == "broken.json")
            .unwrap();
        assert!(broken.1.is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn jitter_is_disabled_by_default_and_bounded_when_enabled() {
        let script = script_with("Jitter", vec![(0, tap(0.5, 0.5, true)), (10, tap(0.5, 0.5, false))], false);

        // Default: exact projection.
        let plain = PlaybackScheduler::build_schedule_with_options(
            &script,
            (1280, 720),
            PlaybackLoopMode::Count(1),
            &PlaybackOptions::default(),
        )
        .unwrap();
        assert_eq!(plain[0].command.x, 640);
        assert_eq!(plain[0].command.y, 360);

        // Enabled: press stays inside the radius, release is never moved.
        let options = PlaybackOptions {
            jitter: Some(JitterConfig::new(20)),
            ..PlaybackOptions::default()
        };
        let jittered = PlaybackScheduler::build_schedule_with_options(
            &script,
            (1280, 720),
            PlaybackLoopMode::Count(1),
            &options,
        )
        .unwrap();
        assert!((jittered[0].command.x as i64 - 640).abs() <= 20);
        assert!((jittered[0].command.y as i64 - 360).abs() <= 20);
        assert_eq!(jittered[1].command.x, 640, "release must not be jittered");
        assert_eq!(jittered[1].command.y, 360);
    }

    #[test]
    fn jitter_clamps_to_display_bounds() {
        // Tap in the very corner with a radius larger than the remaining margin.
        let corner = InputDomainEvent::Tap {
            slot: 0,
            x_norm: 0.0,
            y_norm: 0.0,
            pressed: true,
        };
        let mut rng = JitterRng::new(7);
        let config = JitterConfig::new(200);

        for _ in 0..64 {
            let command = corner.project_to_resolution_with_jitter((1280, 720), Some(&config), &mut rng);
            assert!(command.x < 1280);
            assert!(command.y < 720);
        }
    }

    #[test]
    fn jitter_radius_is_clamped_to_its_ceiling() {
        assert_eq!(JitterConfig::new(10_000).radius_px, JitterConfig::MAX_RADIUS_PX);
        assert!(!JitterConfig::new(0).is_effective());
    }

    #[test]
    fn precision_compaction_strips_intermediate_move_noise_and_keeps_drag_endpoint() {
        let mut rec = EventRecorder::new((1920, 1080));
        rec.acknowledge_tos_compliance();
        rec.start_recording().unwrap();
        // Tap A with jitter moves
        rec.record(0, tap(0.20, 0.30, true)).unwrap();
        rec.record(16, tap(0.201, 0.302, true)).unwrap();
        rec.record(32, tap(0.202, 0.301, true)).unwrap();
        rec.record(50, tap(0.20, 0.30, false)).unwrap();
        // Stray hover move (up) between A and B
        rec.record(90, tap(0.45, 0.50, false)).unwrap();
        // Tap B
        rec.record(120, tap(0.80, 0.70, true)).unwrap();
        rec.record(170, tap(0.80, 0.70, false)).unwrap();
        // Deliberate swipe C -> D with intermediate trajectory frames
        rec.record(200, tap(0.10, 0.50, true)).unwrap();
        rec.record(216, tap(0.25, 0.50, true)).unwrap();
        rec.record(232, tap(0.45, 0.50, true)).unwrap();
        rec.record(248, tap(0.65, 0.50, true)).unwrap();
        rec.record(270, tap(0.85, 0.50, false)).unwrap();

        let precision = rec.stop_and_export("PrecisionTest", false).unwrap();
        assert_eq!(precision.step_mode, RecordingStepMode::Precision);
        // Expected: Down(A), Up(A), Down(B), Up(B), Down(C), Move(D), Up(D) => 7 clean steps (vs 12).
        assert_eq!(precision.events.len(), 7);
    }
}
