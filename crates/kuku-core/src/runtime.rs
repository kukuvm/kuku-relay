//! L1 runtime policy: focus-driven frame-rate downgrade for multi-instance sessions.
//!
//! Architectural boundary (`docs/02-RUNTIME-AND-PERFORMANCE.md`, `docs/03-DELIVERY-ROADMAP.md` G1):
//! this module is **pure policy**. It computes an *effective frame cap*; enforcement happens in the
//! render consumer (`poll_live_frame`) because neither QEMU 11.1.3 nor the Android Emulator exposes a
//! QMP command that changes the guest refresh rate at runtime. The GPU keeps rendering — the UI simply
//! stops pulling frames at full rate. `docs/02` §7 records that semantic explicitly.
//!
//! Red line: this policy never touches `-accel` / `-machine` or the graphics backend.

use serde::{Deserialize, Serialize};

use crate::error::{KukuError, Result};
use crate::vm::VmId;

/// Lowest accepted background frame cap.
pub const MIN_BACKGROUND_FPS: u32 = 1;
/// Highest accepted background frame cap (matches the EDID refresh-rate ceiling).
pub const MAX_BACKGROUND_FPS: u32 = 144;
/// Default cap applied to background (unfocused) instances.
pub const DEFAULT_BACKGROUND_FPS: u32 = 15;

/// Whether an instance's window currently holds keyboard focus.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FocusState {
    /// The window is focused: no downgrade.
    #[default]
    Focused,
    /// The window is in the background: apply the background frame cap.
    Background,
}

/// Frame-rate ceiling applied while an instance is in the background.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackgroundFrameCap {
    /// Frames per second ceiling, clamped to `MIN_BACKGROUND_FPS..=MAX_BACKGROUND_FPS`.
    pub fps: u32,
}

impl Default for BackgroundFrameCap {
    fn default() -> Self {
        Self {
            fps: DEFAULT_BACKGROUND_FPS,
        }
    }
}

impl BackgroundFrameCap {
    /// Builds a cap, clamping `fps` into the accepted range.
    pub fn new(fps: u32) -> Self {
        Self {
            fps: fps.clamp(MIN_BACKGROUND_FPS, MAX_BACKGROUND_FPS),
        }
    }

    /// Minimum interval between two delivered frames.
    pub fn min_interval(&self) -> std::time::Duration {
        std::time::Duration::from_millis((1000 / self.fps.max(MIN_BACKGROUND_FPS) as u64).max(1))
    }
}

/// Workspace-wide runtime policy for focus-driven downgrade.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimePolicy {
    /// Cap applied to background instances.
    pub background_frame_cap: BackgroundFrameCap,
}

impl Default for RuntimePolicy {
    fn default() -> Self {
        Self {
            background_frame_cap: BackgroundFrameCap::default(),
        }
    }
}

impl RuntimePolicy {
    /// Computes the effective frame cap for one instance.
    ///
    /// Returns `None` (uncapped) when:
    /// - the instance is the multi-instance synchronizer **primary** (a downgraded primary would stall
    ///   every follower, so it is never throttled), or
    /// - the instance is focused.
    ///
    /// `override_fps` is the per-instance user override; it replaces the policy default for that
    /// instance but cannot exempt it from the primary rule.
    pub fn frame_cap(
        &self,
        focus: FocusState,
        is_primary: bool,
        override_fps: Option<u32>,
    ) -> Option<u32> {
        if is_primary || focus == FocusState::Focused {
            return None;
        }
        Some(match override_fps {
            Some(fps) => BackgroundFrameCap::new(fps).fps,
            None => self.background_frame_cap.fps,
        })
    }

    /// Validates a user-supplied override before it is stored.
    pub fn validate_override(fps: u32) -> Result<u32> {
        if !(MIN_BACKGROUND_FPS..=MAX_BACKGROUND_FPS).contains(&fps) {
            return Err(KukuError::InvalidConfig(format!(
                "background frame cap must be within {MIN_BACKGROUND_FPS}..={MAX_BACKGROUND_FPS} fps, got {fps}"
            )));
        }
        Ok(fps)
    }
}

/// Delivery gate that enforces a frame cap on the **pull** side (`docs/02` §7).
///
/// This is the single implementation of the throttle: the desktop app's `poll_live_frame` command
/// and the real-guest probe (`crates/kuku-qemu/examples/runtime_probe.rs`) both call it, so measured
/// numbers come from production code instead of a re-implementation of it.
///
/// Semantics:
/// - `cap = None` → always due, and the instance's recorded timestamp is dropped so a later capped
///   stretch starts from a fresh interval.
/// - `cap = Some(fps)` → due at most once per [`BackgroundFrameCap::min_interval`].
/// - A poisoned lock is **fail-open**: a broken gate must never black out the viewport.
#[derive(Debug, Default)]
pub struct FrameGate {
    last_delivery: std::sync::Mutex<std::collections::HashMap<VmId, std::time::Instant>>,
}

impl FrameGate {
    /// Returns `true` when a frame may be delivered now under `cap`.
    pub fn due(&self, id: &VmId, cap: Option<u32>) -> bool {
        self.due_at(id, cap, std::time::Instant::now())
    }

    /// Testable core of [`FrameGate::due`] with an injected clock.
    pub fn due_at(&self, id: &VmId, cap: Option<u32>, now: std::time::Instant) -> bool {
        let Ok(mut gate) = self.last_delivery.lock() else {
            return true;
        };
        let Some(cap) = cap else {
            gate.remove(id);
            return true;
        };
        let min_interval = BackgroundFrameCap::new(cap).min_interval();
        let due = match gate.get(id) {
            Some(last) => now.duration_since(*last) >= min_interval,
            None => true,
        };
        if due {
            gate.insert(id.clone(), now);
        }
        due
    }

    /// Drops all recorded timestamps (used when the workspace is torn down).
    pub fn clear(&self) {
        if let Ok(mut gate) = self.last_delivery.lock() {
            gate.clear();
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_background_cap_is_fifteen_fps() {
        assert_eq!(BackgroundFrameCap::default().fps, 15);
        assert_eq!(RuntimePolicy::default().background_frame_cap.fps, 15);
    }

    #[test]
    fn focused_instance_is_never_capped() {
        let policy = RuntimePolicy::default();
        assert_eq!(policy.frame_cap(FocusState::Focused, false, None), None);
        // An override does not apply while focused either.
        assert_eq!(policy.frame_cap(FocusState::Focused, false, Some(5)), None);
    }

    #[test]
    fn background_instance_gets_the_default_cap() {
        let policy = RuntimePolicy::default();
        assert_eq!(policy.frame_cap(FocusState::Background, false, None), Some(15));
    }

    #[test]
    fn primary_is_never_downgraded_even_in_background() {
        let policy = RuntimePolicy::default();
        assert_eq!(policy.frame_cap(FocusState::Background, true, None), None);
        // The primary rule outranks a user override too.
        assert_eq!(policy.frame_cap(FocusState::Background, true, Some(5)), None);
    }

    #[test]
    fn per_instance_override_replaces_the_default() {
        let policy = RuntimePolicy::default();
        assert_eq!(
            policy.frame_cap(FocusState::Background, false, Some(24)),
            Some(24)
        );
        // Out-of-range overrides are clamped rather than trusted.
        assert_eq!(
            policy.frame_cap(FocusState::Background, false, Some(0)),
            Some(MIN_BACKGROUND_FPS)
        );
        assert_eq!(
            policy.frame_cap(FocusState::Background, false, Some(999)),
            Some(MAX_BACKGROUND_FPS)
        );
    }

    #[test]
    fn validate_override_rejects_out_of_range_values() {
        assert!(RuntimePolicy::validate_override(0).is_err());
        assert!(RuntimePolicy::validate_override(145).is_err());
        assert_eq!(RuntimePolicy::validate_override(15).unwrap(), 15);
        assert_eq!(RuntimePolicy::validate_override(144).unwrap(), 144);
    }

    #[test]
    fn min_interval_matches_the_cap() {
        assert_eq!(
            BackgroundFrameCap::new(15).min_interval(),
            std::time::Duration::from_millis(66)
        );
        assert_eq!(
            BackgroundFrameCap::new(144).min_interval(),
            std::time::Duration::from_millis(6)
        );
        // 1000/1 = 1000ms; guard against divide-by-zero at the floor.
        assert_eq!(
            BackgroundFrameCap::new(0).min_interval(),
            std::time::Duration::from_millis(1000)
        );
    }

    #[test]
    fn focus_state_defaults_to_focused() {
        assert_eq!(FocusState::default(), FocusState::Focused);
    }

    #[test]
    fn uncapped_instances_always_deliver_and_clear_the_gate() {
        let gate = FrameGate::default();
        let id = VmId::new();
        let t0 = std::time::Instant::now();
        assert!(gate.due_at(&id, None, t0));
        assert!(gate.due_at(&id, None, t0));
        // A capped stretch that follows an uncapped one starts immediately.
        assert!(gate.due_at(&id, Some(15), t0));
        assert!(!gate.due_at(&id, Some(15), t0 + std::time::Duration::from_millis(65)));
    }

    #[test]
    fn capped_instances_deliver_at_most_once_per_min_interval() {
        let gate = FrameGate::default();
        let id = VmId::new();
        let t0 = std::time::Instant::now();
        // 15 fps → 66 ms.
        assert!(gate.due_at(&id, Some(15), t0));
        assert!(!gate.due_at(&id, Some(15), t0 + std::time::Duration::from_millis(65)));
        assert!(gate.due_at(&id, Some(15), t0 + std::time::Duration::from_millis(66)));
        // The delivery just recorded moved the window forward: 131 ms is only 65 ms later.
        assert!(!gate.due_at(&id, Some(15), t0 + std::time::Duration::from_millis(131)));
        assert!(gate.due_at(&id, Some(15), t0 + std::time::Duration::from_millis(132)));
    }

    #[test]
    fn raising_the_cap_delivers_sooner() {
        let gate = FrameGate::default();
        let id = VmId::new();
        let t0 = std::time::Instant::now();
        // A 1 fps cap (1000 ms) is still holding at +300 ms…
        assert!(gate.due_at(&id, Some(1), t0));
        assert!(!gate.due_at(&id, Some(1), t0 + std::time::Duration::from_millis(300)));
        // …but the same timestamp satisfies a 60 fps cap (16 ms), because the window is measured
        // from the last delivery rather than from the end of the previous interval.
        assert!(gate.due_at(&id, Some(60), t0 + std::time::Duration::from_millis(300)));
    }

    #[test]
    fn gate_is_per_instance() {
        let gate = FrameGate::default();
        let (a, b) = (VmId::new(), VmId::new());
        let t0 = std::time::Instant::now();
        assert!(gate.due_at(&a, Some(15), t0));
        // Instance B must not be starved by A's window.
        assert!(gate.due_at(&b, Some(15), t0));
        assert!(!gate.due_at(&a, Some(15), t0 + std::time::Duration::from_millis(10)));
        // Clearing releases every instance.
        gate.clear();
        assert!(gate.due_at(&a, Some(15), t0 + std::time::Duration::from_millis(10)));
    }
}
