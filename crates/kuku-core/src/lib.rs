//! `kuku-core`: Domain model, L2 multi-instance synchronizer & admission control,
//! L3 keymap domain events & preset ecosystem, L4 cross-resolution macro recorder/playback scheduler,
//! L1 runtime policy (focus-driven frame downgrade), L5 consumer tools (virtual location / screen
//! recording / file share), external integration surface (adb endpoint / root status), and
//! pure-Rust workspace persistence.

pub mod error;
pub mod fileshare;
pub mod input;
pub mod integration;
pub mod keymap;
pub mod location;
pub mod manager;
pub mod playback;
pub mod runtime;
pub mod screen_record;
pub mod storage;
pub mod vm;

pub use error::{KukuError, Result};
pub use fileshare::{
    MAX_SHARE_BYTES, MAX_SHARE_FILES, SHARE_DIR, ShareFile, plan_share, push_args,
};
pub use input::{
    InputDomainEvent, JitterConfig, JitterRng, KeyBindingEntry, KeymapProfile, TouchSlotCommand,
    scale_touch_coordinate,
};
pub use integration::{ADB_CONSOLE_PORT_BASE, ADB_LOOPBACK_HOST, AdbEndpoint, RootStatus};
pub use keymap::{
    AppliedProfile, BUILTIN_PROFILES, BuiltinProfileInfo, ProfileImportOutcome,
    apply_builtin_profile, builtin_profile, builtin_profile_info, import_profile_file,
    import_profiles_from_dir, sanitize_package_name,
};
pub use location::{GeoPoint, LocationSource};
pub use manager::{
    AdmissionSnapshot, DEFAULT_MAX_HV_ADDRESS_SPACES, DEFAULT_MAX_TOTAL_MEMORY_MB,
    HostAdmissionPolicy, VmHandle, VmInstanceControl, VmLauncher, VmManager,
};
pub use playback::{
    AutomationScript, DEFAULT_RECORDER_RING_CAPACITY, EventRecorder, MAX_PLAYBACK_SPEED,
    MAX_SCHEDULED_PASSES, MIN_PLAYBACK_SPEED, PlaybackLoopMode, PlaybackOptions, PlaybackScheduler,
    RecordedEvent, RecordingStepMode, ScheduledTouchFrame,
};
pub use runtime::{
    BackgroundFrameCap, DEFAULT_BACKGROUND_FPS, FocusState, FrameGate, MAX_BACKGROUND_FPS,
    MIN_BACKGROUND_FPS, RuntimePolicy,
};
pub use screen_record::{
    DEFAULT_RECORDING_SECS, GUEST_MOVIE_DIR, MAX_RECORDING_SECS, RecordingArtifact,
    RecordingOptions, RecordingPlan, is_playable_mp4,
};
pub use storage::{
    AppSettings, SyncGroup, TRASH_RETENTION_DAYS, TRASH_RETENTION_MS, TrashedVmRecord,
    VmDeviceProfile, VmGroup, WorkspaceStore, detect_os_locale_tag, generate_luhn_imei,
    now_unix_ms,
};
pub use vm::{
    DEFAULT_REFRESH_RATE, DEFAULT_RESOLUTION, GraphicsMode, ImageSelection, MAX_CORES,
    MAX_MEMORY_MB, MAX_REFRESH_RATE, MIN_CORES, MIN_MEMORY_MB, MIN_ROOTAVD_ANDROID_API,
    ProvisionProgress, ProvisionedImage, RuntimePaths, VmConfig, VmConfigPatch, VmId, VmStatus,
    VmSummary,
};
