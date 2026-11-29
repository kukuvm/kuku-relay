use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use serde::{Deserialize, Serialize};

use crate::error::{KukuError, Result};
use crate::input::{InputDomainEvent, TouchSlotCommand, scale_touch_coordinate};
use crate::vm::{VmConfig, VmId, VmStatus, VmSummary};
use crate::vm::VmConfigPatch;
use crate::runtime::{FocusState, RuntimePolicy};
use crate::storage::SyncGroup;

/// Per-instance runtime state consumed by the focus-driven frame policy.
#[derive(Debug, Clone, Copy, Default)]
struct InstanceRuntime {
    focus: FocusState,
    cap_override: Option<u32>,
}

use crate::integration::{AdbEndpoint, RootStatus};
/// Default Apple Silicon Hypervisor.framework address space hard limit (`kern.hv.max_address_spaces = 128`).
pub const DEFAULT_MAX_HV_ADDRESS_SPACES: usize = 128;

/// Default host memory budget available to concurrent guest VMs in MiB (64 GiB default ceiling).
pub const DEFAULT_MAX_TOTAL_MEMORY_MB: u32 = 65_536;

/// Host resource admission control policy (`docs/06-MULTI-INSTANCE-MODEL.md`).
///
/// Prevents QEMU from crashing at launch with `HV_NO_RESOURCES` by checking active address spaces
/// and total allocated guest RAM upfront.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostAdmissionPolicy {
    pub max_hv_address_spaces: usize,
    pub max_total_memory_mb: u32,
}

/// Real-time Hypervisor admission usage snapshot for UI telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmissionSnapshot {
    pub active_vms: usize,
    pub max_hv_address_spaces: usize,
    pub allocated_memory_mb: u32,
    pub max_total_memory_mb: u32,
}

impl Default for HostAdmissionPolicy {
    fn default() -> Self {
        Self {
            max_hv_address_spaces: DEFAULT_MAX_HV_ADDRESS_SPACES,
            max_total_memory_mb: DEFAULT_MAX_TOTAL_MEMORY_MB,
        }
    }
}

/// Trait representing the live QEMU child process and QMP control connection owned by `VmHandle`.
///
/// In production, `kuku-qemu::HvfVmControl` provides the implementation wrapping the spawned QEMU process
/// and its connected `QmpClient`.
pub trait VmInstanceControl: Send + Sync {
    /// Sends a low-latency single-finger touch event directly over QMP (`input-send-event`), bypassing `adb`.
    fn send_touch(&mut self, x: u32, y: u32, pressure: u16) -> Result<()>;

    /// Sends a batch of multi-slot multitouch events (e.g., Slot 0 Joystick + Slot 1 Camera + Slot 2 Skill)
    /// in a single QMP frame so concurrent fingers are never merged or serialized.
    fn send_multitouch_batch(&mut self, events: &[TouchSlotCommand]) -> Result<()> {
        for ev in events {
            self.send_touch(ev.x, ev.y, ev.pressure)?;
        }
        Ok(())
    }

    /// Adjusts guest memory target in bytes via QMP `balloon` (for L1/L5 memory reclamation).
    fn set_balloon(&mut self, _target_bytes: u64) -> Result<()> {
        Ok(())
    }

    /// Toggles the guest virtual NIC (`net0`) link state via QMP `set_link` (L5 airplane mode / disconnect).
    fn set_network_link(&mut self, _up: bool) -> Result<()> {
        Ok(())
    }

    /// Exports the guest framebuffer to `path` via QMP `screendump` (P0 vertical slice check).
    fn screendump(&mut self, _path: &Path) -> Result<()> {
        Ok(())
    }

    /// Sends a W3C / Android navigation key event (`"GoBack"`, `"GoHome"`, `"AppSwitch"`, `"AudioVolumeUp"`, etc.).
    fn send_key(&mut self, _key: &str, _event_type: u8) -> Result<()> {
        Ok(())
    }

    /// Rotates the guest display orientation (`0.0` = landscape/portrait natural, `90.0` = rotated).
    fn set_rotation(&mut self, _degrees: f32) -> Result<()> {
        Ok(())
    }

    /// Returns the latest cached `(width, height, seq, rgba_bytes)` framebuffer from live gRPC streaming, if available.
    fn latest_frame(&self) -> Option<(u32, u32, u32, Vec<u8>)> {
        None
    }

    fn latest_frame_shared(&self) -> Option<(u32, u32, u32, Arc<Vec<u8>>)> {
        self.latest_frame()
            .map(|(w, h, seq, rgba)| (w, h, seq, Arc::new(rgba)))
    }

    /// Optional single-copy pre-framed packet `[width_le(4B), height_le(4B), seq_le(4B), rgba...]`
    /// to avoid allocating + copying the ~8 MiB framebuffer twice per frame.
    fn latest_frame_packet(&self) -> Option<Vec<u8>> {
        None
    }

    /// Returns the latest zero-copy host GPU surface handle
    /// `(surface_id, disp_width, disp_height, seq, rotation_degrees)`
    /// (e.g. macOS `IOSurfaceID`) when direct cross-process GPU presentation is active.
    fn latest_iosurface_frame(&self) -> Option<(u32, u32, u32, u32, u16)> {
        None
    }

    /// Returns `(width, height, seq)` metadata of the latest available frame (zero-copy surface
    /// or CPU RGBA fallback) without cloning any pixel bytes.
    fn latest_frame_meta(&self) -> Option<(u32, u32, u32)> {
        if let Some((_, w, h, seq, _)) = self.latest_iosurface_frame() {
            return Some((w, h, seq));
        }
        self.latest_frame_shared().map(|(w, h, seq, _)| (w, h, seq))
    }

    /// Returns **only** the latest frame sequence number, without cloning the RGBA buffer.
    ///
    /// The render consumer needs this to decide "is there a new frame?" before paying for the copy
    /// — dropping a frame under the background cap must not cost a full framebuffer clone
    /// (`docs/02` §7.3). Backends that can read the sequence cheaply should override it.
    fn latest_frame_seq(&self) -> Option<u32> {
        if let Some((_, _, _, seq, _)) = self.latest_iosurface_frame() {
            return Some(seq);
        }
        self.latest_frame().map(|(_, _, seq, _)| seq)
    }

    /// Returns the `adb` device serial (e.g. `"emulator-5554"`) if exposed by this instance for APK install.
    fn adb_serial(&self) -> Option<String> {
        None
    }

    /// Gracefully stops the VM via QMP `quit` and terminates the child process if needed.
    fn shutdown(&mut self) -> Result<()>;
}

/// Active runtime handle for a running VM instance.
///
/// Each running VM has its own `Arc<Mutex<VmHandle>>` and dedicated QMP Unix domain socket so that
/// QMP writes across different instances never block on a global lock (`docs/06-MULTI-INSTANCE-MODEL.md`).
pub struct VmHandle {
    pub id: VmId,
    pub pid: Option<u32>,
    pub qmp_socket: String,
    /// Logical frame-rate ceiling (`None` = uncapped); see `kuku_core::runtime`.
    frame_cap: Option<u32>,
    control: Box<dyn VmInstanceControl>,
}

impl VmHandle {
    pub fn new(
        id: VmId,
        pid: Option<u32>,
        qmp_socket: impl Into<String>,
        control: Box<dyn VmInstanceControl>,
    ) -> Self {
        Self {
            id,
            pid,
            qmp_socket: qmp_socket.into(),
            frame_cap: None,
            control,
        }
    }

    pub fn send_touch(&mut self, x: u32, y: u32, pressure: u16) -> Result<()> {
        self.control.send_touch(x, y, pressure)
    }

    pub fn send_multitouch_batch(&mut self, events: &[TouchSlotCommand]) -> Result<()> {
        self.control.send_multitouch_batch(events)
    }

    pub fn set_balloon(&mut self, target_bytes: u64) -> Result<()> {
        self.control.set_balloon(target_bytes)
    }

    pub fn set_network_link(&mut self, up: bool) -> Result<()> {
        self.control.set_network_link(up)
    }

    pub fn screendump(&mut self, path: &Path) -> Result<()> {
        self.control.screendump(path)
    }

    pub fn send_key(&mut self, key: &str, event_type: u8) -> Result<()> {
        self.control.send_key(key, event_type)
    }

    pub fn set_rotation(&mut self, degrees: f32) -> Result<()> {
        self.control.set_rotation(degrees)
    }

    pub fn latest_frame(&self) -> Option<(u32, u32, u32, Vec<u8>)> {
        self.control.latest_frame()
    }

    pub fn latest_frame_shared(&self) -> Option<(u32, u32, u32, Arc<Vec<u8>>)> {
        self.control.latest_frame_shared()
    }

    pub fn latest_frame_packet(&self) -> Option<Vec<u8>> {
        self.control.latest_frame_packet()
    }

    pub fn latest_iosurface_frame(&self) -> Option<(u32, u32, u32, u32, u16)> {
        self.control.latest_iosurface_frame()
    }

    pub fn latest_frame_meta(&self) -> Option<(u32, u32, u32)> {
        self.control.latest_frame_meta()
    }

    /// Sequence number of the latest frame, without cloning its pixels (`docs/02` §7.3).
    pub fn latest_frame_seq(&self) -> Option<u32> {
        self.control.latest_frame_seq()
    }

    pub fn adb_serial(&self) -> Option<String> {
        self.control.adb_serial()
    }

    /// Logical frame-rate ceiling enforced by the render consumer (`docs/02` §7).
    ///
    /// `None` means uncapped. This is the *enforced* value written by `VmManager`; the policy that
    /// computes it lives in `kuku_core::runtime`. No QMP command is involved — the guest keeps
    /// rendering, the UI just stops pulling frames at full rate.
    pub fn frame_cap(&self) -> Option<u32> {
        self.frame_cap
    }

    /// Stores the logical frame cap for this handle.
    pub fn set_frame_cap(&mut self, cap: Option<u32>) {
        self.frame_cap = cap;
    }

    pub fn shutdown(&mut self) -> Result<()> {
        self.control.shutdown()
    }
}

/// Strategy trait used by `VmManager` to spawn a QEMU process and establish its QMP client.
pub trait VmLauncher: Send + Sync {
    fn launch(&self, config: &VmConfig) -> Result<VmHandle>;
}

/// Default no-op launcher used for configuration and state-machine testing before attaching HVF.
struct DryRunLauncher;

struct DryRunControl;

impl VmInstanceControl for DryRunControl {
    fn send_touch(&mut self, _x: u32, _y: u32, _pressure: u16) -> Result<()> {
        Ok(())
    }

    fn shutdown(&mut self) -> Result<()> {
        Ok(())
    }
}

impl VmLauncher for DryRunLauncher {
    fn launch(&self, config: &VmConfig) -> Result<VmHandle> {
        let qmp_socket = format!("/tmp/kukuvm-{}.qmp.sock", config.id);
        Ok(VmHandle::new(
            config.id.clone(),
            None,
            qmp_socket,
            Box::new(DryRunControl),
        ))
    }
}

use std::time::{SystemTime, UNIX_EPOCH};

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Clone)]
struct ManagedVm {
    config: VmConfig,
    status: VmStatus,
    started_at_ms: Option<u64>,
    is_external: bool,
}

/// Sole authority for VM lifecycle management, per-instance `VmHandle` locks, multi-instance synchronizer,
/// and Hypervisor resource admission control.
///
/// Thread-safety architecture (`docs/06-MULTI-INSTANCE-MODEL.md`):
/// - `instances`: `RwLock<HashMap<VmId, ManagedVm>>` for metadata and status queries.
/// - `handles`: `RwLock<HashMap<VmId, Arc<Mutex<VmHandle>>>>` so QMP writes only lock the target instance's `VmHandle`.
/// - `primary_id` + `sync_enabled`: Multi-instance synchronizer state.
pub struct VmManager {
    instances: RwLock<HashMap<VmId, ManagedVm>>,
    handles: RwLock<HashMap<VmId, Arc<Mutex<VmHandle>>>>,
    primary_id: RwLock<Option<VmId>>,
    sync_enabled: AtomicBool,
    /// Multi-group synchronizer configurations allowing isolated concurrent groups & scripts.
    sync_groups: RwLock<Vec<SyncGroup>>,
    /// UI-only display order of instances (`docs/03` G2 `reorder_instances`).
    ///
    /// Kept separate from `instances` so reordering never touches lifecycle state; persisted by the
    /// Tauri layer through `WorkspaceStore::save_instance_order`.
    order: RwLock<Vec<VmId>>,
    /// Workspace runtime policy (focus-driven frame downgrade, `docs/03` G1).
    runtime_policy: RwLock<RuntimePolicy>,
    /// Per-instance focus state and user frame-cap override.
    instance_runtime: RwLock<HashMap<VmId, InstanceRuntime>>,
    admission: HostAdmissionPolicy,
    launcher: Box<dyn VmLauncher>,
}

impl Default for VmManager {
    fn default() -> Self {
        Self::new()
    }
}

impl VmManager {
    /// Creates a `VmManager` with the default dry-run launcher and default admission policy.
    pub fn new() -> Self {
        Self::with_launcher(Box::new(DryRunLauncher))
    }

    /// Creates a `VmManager` with the default dry-run launcher and a custom host admission policy.
    pub fn with_admission(admission: HostAdmissionPolicy) -> Self {
        Self::with_launcher_and_admission(Box::new(DryRunLauncher), admission)
    }

    /// Creates a `VmManager` backed by a concrete runtime launcher (e.g., HVF + QMP).
    pub fn with_launcher(launcher: Box<dyn VmLauncher>) -> Self {
        Self::with_launcher_and_admission(launcher, HostAdmissionPolicy::default())
    }

    /// Creates a `VmManager` with a custom runtime launcher and host admission policy.
    pub fn with_launcher_and_admission(
        launcher: Box<dyn VmLauncher>,
        admission: HostAdmissionPolicy,
    ) -> Self {
        Self {
            instances: RwLock::new(HashMap::new()),
            handles: RwLock::new(HashMap::new()),
            primary_id: RwLock::new(None),
            sync_enabled: AtomicBool::new(false),
            sync_groups: RwLock::new(Vec::new()),
            order: RwLock::new(Vec::new()),
            runtime_policy: RwLock::new(RuntimePolicy::default()),
            instance_runtime: RwLock::new(HashMap::new()),
            admission,
            launcher,
        }
    }

    /// Validates and registers a new VM configuration.
    pub fn create(&self, config: VmConfig) -> Result<VmId> {
        config.validate()?;

        if config.memory_mb > self.admission.max_total_memory_mb {
            return Err(KukuError::AdmissionDenied(format!(
                "Requested VM memory ({} MiB) exceeds host total memory budget ({} MiB)",
                config.memory_mb, self.admission.max_total_memory_mb
            )));
        }

        let id = config.id.clone();
        let mut instances = self
            .instances
            .write()
            .map_err(|_| KukuError::Backend("VmManager instances RwLock poisoned".to_owned()))?;

        if instances.contains_key(&id) {
            return Err(KukuError::VmAlreadyExists(id.to_string()));
        }

        let is_first = instances.is_empty();
        instances.insert(
            id.clone(),
            ManagedVm {
                config,
                status: VmStatus::Stopped,
                started_at_ms: None,
                is_external: false,
            },
        );
        drop(instances);

        // Automatically designate the first created instance as primary if none is set.
        if is_first {
            let mut primary = self
                .primary_id
                .write()
                .map_err(|_| KukuError::Backend("VmManager primary_id RwLock poisoned".to_owned()))?;
            if primary.is_none() {
                *primary = Some(id.clone());
            }
        }

        Ok(id)
    }

    /// Enforces Hypervisor address space and memory admission limits, starts a registered VM instance,
    /// and stores its per-instance `Arc<Mutex<VmHandle>>`.
    pub fn start(&self, id: &VmId) -> Result<()> {
        let config_snapshot = {
            let mut instances = self
                .instances
                .write()
                .map_err(|_| KukuError::Backend("VmManager instances RwLock poisoned".to_owned()))?;

            // Check current running instance count and allocated RAM for admission control.
            // Externally attached `kuku-remote` physical devices do not consume Apple Silicon HV spaces or host RAM.
            let mut running_count = 0usize;
            let mut running_memory_mb = 0u32;
            for vm in instances.values() {
                if !vm.is_external && matches!(vm.status, VmStatus::Running | VmStatus::Starting) {
                    running_count += 1;
                    running_memory_mb = running_memory_mb.saturating_add(vm.config.memory_mb);
                }
            }

            let vm = instances
                .get_mut(id)
                .ok_or_else(|| KukuError::VmNotFound(id.to_string()))?;

            match vm.status {
                VmStatus::Stopped | VmStatus::Failed { .. } => {}
                ref other => {
                    return Err(KukuError::InvalidState {
                        id: id.to_string(),
                        action: "start",
                        state: other.to_string(),
                    });
                }
            }

            if running_count >= self.admission.max_hv_address_spaces {
                return Err(KukuError::AdmissionDenied(format!(
                    "Active VM count ({running_count}) reached Hypervisor address space limit (kern.hv.max_address_spaces = {})",
                    self.admission.max_hv_address_spaces
                )));
            }

            let projected_memory = running_memory_mb.saturating_add(vm.config.memory_mb);
            if projected_memory > self.admission.max_total_memory_mb {
                return Err(KukuError::AdmissionDenied(format!(
                    "Starting '{}' ({} MiB) would exceed host memory budget ({} / {} MiB in use)",
                    vm.config.name,
                    vm.config.memory_mb,
                    running_memory_mb,
                    self.admission.max_total_memory_mb
                )));
            }

            vm.status = VmStatus::Starting;
            vm.config.clone()
        };

        match self.launcher.launch(&config_snapshot) {
            Ok(handle) => {
                {
                    let mut handles = self
                        .handles
                        .write()
                        .map_err(|_| KukuError::Backend("VmManager handles RwLock poisoned".to_owned()))?;
                    handles.insert(id.clone(), Arc::new(Mutex::new(handle)));
                }
                {
                    let mut instances = self
                        .instances
                        .write()
                        .map_err(|_| KukuError::Backend("VmManager instances RwLock poisoned".to_owned()))?;
                    if let Some(vm) = instances.get_mut(id) {
                        vm.status = VmStatus::Running;
                        vm.started_at_ms = Some(now_unix_ms());
                    }
                }
                // A handle created after a focus/cap change still needs the current effective cap
                // (`docs/03` G1).
                self.apply_frame_cap(id)?;
                Ok(())
            }
            Err(err) => {
                let mut instances = self
                    .instances
                    .write()
                    .map_err(|_| KukuError::Backend("VmManager instances RwLock poisoned".to_owned()))?;
                if let Some(vm) = instances.get_mut(id) {
                    vm.status = VmStatus::Failed {
                        reason: err.to_string(),
                    };
                    vm.started_at_ms = None;
                }
                Err(err)
            }
        }
    }

    /// Stops a running VM instance by issuing QMP `quit` via its dedicated `VmHandle`.
    pub fn stop(&self, id: &VmId) -> Result<()> {
        {
            let mut instances = self
                .instances
                .write()
                .map_err(|_| KukuError::Backend("VmManager instances RwLock poisoned".to_owned()))?;
            let vm = instances
                .get_mut(id)
                .ok_or_else(|| KukuError::VmNotFound(id.to_string()))?;

            if vm.status != VmStatus::Running {
                return Err(KukuError::InvalidState {
                    id: id.to_string(),
                    action: "stop",
                    state: vm.status.to_string(),
                });
            }
            vm.status = VmStatus::Stopping;
        }

        let handle_arc = {
            let mut handles = self
                .handles
                .write()
                .map_err(|_| KukuError::Backend("VmManager handles RwLock poisoned".to_owned()))?;
            handles.remove(id)
        };

        let shutdown_res = if let Some(arc) = handle_arc {
            let mut guard = arc
                .lock()
                .map_err(|_| KukuError::Backend("VmHandle Mutex poisoned".to_owned()))?;
            guard.shutdown()
        } else {
            Ok(())
        };

        {
            let mut instances = self
                .instances
                .write()
                .map_err(|_| KukuError::Backend("VmManager instances RwLock poisoned".to_owned()))?;
            if let Some(vm) = instances.get_mut(id) {
                vm.status = VmStatus::Stopped;
                vm.started_at_ms = None;
            }
        }

        shutdown_res
    }

    /// Acquires the per-instance `Arc<Mutex<VmHandle>>` without holding the global registry lock.
    fn get_handle(&self, id: &VmId) -> Result<Arc<Mutex<VmHandle>>> {
        let handles = self
            .handles
            .read()
            .map_err(|_| KukuError::Backend("VmManager handles RwLock poisoned".to_owned()))?;
        handles
            .get(id)
            .cloned()
            .ok_or_else(|| KukuError::InvalidState {
                id: id.to_string(),
                action: "io_dispatch",
                state: "stopped".to_owned(),
            })
    }

    /// Forwards a single touch input event to the target VM's dedicated `VmHandle` (`QmpClient`).
    ///
    /// Does not block QMP writes on any other running VM instance.
    pub fn send_touch(&self, id: &VmId, x: u32, y: u32, pressure: u16) -> Result<()> {
        let handle_arc = self.get_handle(id)?;
        let mut handle = handle_arc
            .lock()
            .map_err(|_| KukuError::Backend("VmHandle Mutex poisoned".to_owned()))?;
        handle.send_touch(x, y, pressure)
    }

    /// Forwards a multi-slot multitouch batch (e.g., Slot 0 Joystick + Slot 1 Camera + Slot 2 Skill)
    /// to the target VM's dedicated `VmHandle`.
    pub fn send_multitouch_batch(&self, id: &VmId, events: &[TouchSlotCommand]) -> Result<()> {
        let handle_arc = self.get_handle(id)?;
        let mut handle = handle_arc
            .lock()
            .map_err(|_| KukuError::Backend("VmHandle Mutex poisoned".to_owned()))?;
        handle.send_multitouch_batch(events)
    }

    /// Projects a resolution-independent L3 `InputDomainEvent` to the target instance's resolution
    /// and dispatches it over QMP.
    pub fn send_domain_event(&self, id: &VmId, event: &InputDomainEvent) -> Result<()> {
        let target_res = {
            let instances = self
                .instances
                .read()
                .map_err(|_| KukuError::Backend("VmManager instances RwLock poisoned".to_owned()))?;
            let vm = instances
                .get(id)
                .ok_or_else(|| KukuError::VmNotFound(id.to_string()))?;
            vm.config.resolution
        };
        let cmd = event.project_to_resolution(target_res);
        self.send_multitouch_batch(id, &[cmd])
    }

    /// Sets or clears the primary instance for the L2 Multi-Instance Synchronizer.
    pub fn set_primary(&self, id: Option<VmId>) -> Result<()> {
        if let Some(ref target_id) = id {
            let instances = self
                .instances
                .read()
                .map_err(|_| KukuError::Backend("VmManager instances RwLock poisoned".to_owned()))?;
            if !instances.contains_key(target_id) {
                return Err(KukuError::VmNotFound(target_id.to_string()));
            }
        }
        let mut primary = self
            .primary_id
            .write()
            .map_err(|_| KukuError::Backend("VmManager primary_id RwLock poisoned".to_owned()))?;
        *primary = id;
        Ok(())
    }

    /// Returns the currently designated primary instance ID, if any.
    pub fn primary_id(&self) -> Option<VmId> {
        self.primary_id
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Enables or disables the L2 Multi-Instance Synchronizer.
    pub fn set_sync_enabled(&self, enabled: bool) {
        self.sync_enabled.store(enabled, Ordering::SeqCst);
    }

    /// Returns whether the L2 Multi-Instance Synchronizer is currently active.
    pub fn is_sync_enabled(&self) -> bool {
        self.sync_enabled.load(Ordering::SeqCst)
    }

    /// Replaces the active synchronizer groups (`SyncGroup`).
    pub fn set_sync_groups(&self, groups: Vec<SyncGroup>) {
        *self
            .sync_groups
            .write()
            .unwrap_or_else(|e| e.into_inner()) = groups;
    }

    /// Returns a snapshot of configured synchronizer groups.
    pub fn sync_groups(&self) -> Vec<SyncGroup> {
        self.sync_groups
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Returns `true` if `id` should broadcast via either an enabled `SyncGroup` or global legacy sync.
    pub fn is_vm_synced(&self, id: &VmId) -> bool {
        let groups = self
            .sync_groups
            .read()
            .unwrap_or_else(|e| e.into_inner());
        let in_enabled_group = groups.iter().any(|g| {
            g.enabled && (g.primary_id.as_ref() == Some(id) || g.member_ids.contains(id))
        });
        in_enabled_group || self.is_sync_enabled()
    }

    /// Returns `true` when at least one `SyncGroup` is enabled and owns `id`.
    pub fn has_enabled_sync_group_for(&self, id: &VmId) -> bool {
        let groups = self
            .sync_groups
            .read()
            .unwrap_or_else(|e| e.into_inner());
        groups.iter().any(|g| {
            g.enabled && (g.primary_id.as_ref() == Some(id) || g.member_ids.contains(id))
        })
    }

    /// Computes `(source_res, running_targets)` for broadcasting from `source_id`.
    ///
    /// When `source_id` participates in one or more enabled `SyncGroup`s, targets are strictly
    /// scoped to running members within those matching groups (enabling concurrent independent
    /// synchronized script/input execution per group). Otherwise, when legacy global sync is on,
    /// targets include all running instances.
    fn collect_broadcast_targets(&self, source_id: &VmId) -> Result<((u32, u32), Vec<(VmId, (u32, u32))>)> {
        let groups = self
            .sync_groups
            .read()
            .map_err(|_| KukuError::Backend("VmManager sync_groups RwLock poisoned".to_owned()))?
            .clone();
        let matching_groups: Vec<&SyncGroup> = groups
            .iter()
            .filter(|g| g.enabled && (g.primary_id.as_ref() == Some(source_id) || g.member_ids.contains(source_id)))
            .collect();

        let instances = self
            .instances
            .read()
            .map_err(|_| KukuError::Backend("VmManager instances RwLock poisoned".to_owned()))?;
        let source_vm = instances
            .get(source_id)
            .ok_or_else(|| KukuError::VmNotFound(source_id.to_string()))?;
        let src_res = source_vm.config.resolution;

        let running_targets: Vec<(VmId, (u32, u32))> = if !matching_groups.is_empty() {
            let mut scoped_ids: Vec<VmId> = Vec::new();
            for g in matching_groups {
                for mid in g.all_member_ids() {
                    if !scoped_ids.contains(&mid) {
                        scoped_ids.push(mid);
                    }
                }
            }
            if !scoped_ids.contains(source_id) {
                scoped_ids.push(source_id.clone());
            }
            scoped_ids
                .into_iter()
                .filter_map(|id| {
                    instances
                        .get(&id)
                        .filter(|vm| vm.status == VmStatus::Running)
                        .map(|vm| (vm.config.id.clone(), vm.config.resolution))
                })
                .collect()
        } else {
            instances
                .values()
                .filter(|vm| vm.status == VmStatus::Running)
                .map(|vm| (vm.config.id.clone(), vm.config.resolution))
                .collect()
        };

        Ok((src_res, running_targets))
    }

    /// Broadcasts a touch event originating on `source_id` across all running target VM instances in the same frame,
    /// scaling `(x, y)` proportionally from `source_id`'s resolution to each follower's resolution.
    ///
    /// Returns the number of running instances that received the touch frame.
    pub fn broadcast_touch(
        &self,
        source_id: &VmId,
        x: u32,
        y: u32,
        pressure: u16,
    ) -> Result<usize> {
        let (source_res, targets) = self.collect_broadcast_targets(source_id)?;

        // Dispatch scaled coordinates to each running instance's independent VmHandle lock.
        let mut dispatched = 0usize;
        let mut first_err: Option<KukuError> = None;
        for (target_id, target_res) in targets {
            let (scaled_x, scaled_y) = scale_touch_coordinate(x, y, source_res, target_res);
            if let Ok(handle_arc) = self.get_handle(&target_id) {
                if let Ok(mut handle) = handle_arc.lock() {
                    if let Err(err) = handle.send_touch(scaled_x, scaled_y, pressure) {
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                    } else {
                        dispatched += 1;
                    }
                }
            }
        }
        if dispatched == 0
            && let Some(err) = first_err
        {
            return Err(err);
        }

        Ok(dispatched)
    }

    /// Broadcasts a multi-slot multitouch batch from `source_id` across all running target VM instances,
    /// scaling every slot's `(x, y)` proportionally to each follower's display resolution.
    pub fn broadcast_multitouch_batch(
        &self,
        source_id: &VmId,
        events: &[TouchSlotCommand],
    ) -> Result<usize> {
        if events.is_empty() {
            return Ok(0);
        }
        let (source_res, targets) = self.collect_broadcast_targets(source_id)?;

        let mut dispatched = 0usize;
        let mut first_err: Option<KukuError> = None;
        for (target_id, target_res) in targets {
            let scaled_events: Vec<TouchSlotCommand> = events
                .iter()
                .map(|ev| {
                    let (sx, sy) = scale_touch_coordinate(ev.x, ev.y, source_res, target_res);
                    TouchSlotCommand {
                        slot: ev.slot,
                        tracking_id: ev.tracking_id,
                        x: sx,
                        y: sy,
                        pressure: ev.pressure,
                    }
                })
                .collect();
            if let Ok(handle_arc) = self.get_handle(&target_id) {
                if let Ok(mut handle) = handle_arc.lock() {
                    if let Err(err) = handle.send_multitouch_batch(&scaled_events) {
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                    } else {
                        dispatched += 1;
                    }
                }
            }
        }
        if dispatched == 0
            && let Some(err) = first_err
        {
            return Err(err);
        }
        Ok(dispatched)
    }

    /// Broadcasts a key event from `source_id` scoped to its enabled `SyncGroup` (or all running VMs when global sync is active).
    pub fn broadcast_key_from(&self, source_id: &VmId, key: &str, event_type: u8) -> Result<usize> {
        let (_, targets) = self.collect_broadcast_targets(source_id)?;
        let mut dispatched = 0usize;
        let mut first_err: Option<KukuError> = None;
        for (id, _) in targets {
            if let Ok(handle_arc) = self.get_handle(&id) {
                if let Ok(mut handle) = handle_arc.lock() {
                    if let Err(err) = handle.send_key(key, event_type) {
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                    } else {
                        dispatched += 1;
                    }
                }
            }
        }
        if dispatched == 0
            && let Some(err) = first_err
        {
            return Err(err);
        }
        Ok(dispatched)
    }

    /// Broadcasts a navigation/keyboard key across all running VM instances when the L2 Synchronizer is active.
    pub fn broadcast_key(&self, key: &str, event_type: u8) -> Result<usize> {
        let running_ids: Vec<VmId> = {
            let instances = self
                .instances
                .read()
                .map_err(|_| KukuError::Backend("VmManager instances RwLock poisoned".to_owned()))?;
            instances
                .values()
                .filter(|vm| vm.status == VmStatus::Running)
                .map(|vm| vm.config.id.clone())
                .collect()
        };
        let mut dispatched = 0usize;
        for id in running_ids {
            if let Ok(handle_arc) = self.get_handle(&id) {
                let mut handle = handle_arc
                    .lock()
                    .map_err(|_| KukuError::Backend("VmHandle Mutex poisoned".to_owned()))?;
                handle.send_key(key, event_type)?;
                dispatched += 1;
            }
        }
        Ok(dispatched)
    }

    /// Gracefully shuts down all currently running VM instances (used on application exit).
    pub fn stop_all(&self) {
        let running_ids: Vec<VmId> = {
            let instances = self
                .instances
                .read()
                .unwrap_or_else(|e| e.into_inner());
            instances
                .values()
                .filter(|vm| matches!(vm.status, VmStatus::Running | VmStatus::Starting))
                .map(|vm| vm.config.id.clone())
                .collect()
        };
        for id in running_ids {
            let _ = self.stop(&id);
        }
    }

    /// Returns a real-time snapshot of Hypervisor address space and memory allocation vs host budget.
    pub fn admission_snapshot(&self) -> AdmissionSnapshot {
        let instances = self
            .instances
            .read()
            .unwrap_or_else(|e| e.into_inner());
        let mut active_vms = 0usize;
        let mut allocated_memory_mb = 0u32;
        for vm in instances.values() {
            if !vm.is_external && matches!(vm.status, VmStatus::Running | VmStatus::Starting) {
                active_vms += 1;
                allocated_memory_mb = allocated_memory_mb.saturating_add(vm.config.memory_mb);
            }
        }
        AdmissionSnapshot {
            active_vms,
            max_hv_address_spaces: self.admission.max_hv_address_spaces,
            allocated_memory_mb,
            max_total_memory_mb: self.admission.max_total_memory_mb,
        }
    }

    /// Dynamically attaches a live external `kuku-remote` target (e.g. a physical Android phone
    /// wrapped in `RemotePhoneVmControl`) directly as a running instance without charging Apple
    /// Silicon Hypervisor address spaces or host RAM (`docs/08` §6.1.B).
    pub fn attach_external_running(&self, config: VmConfig, handle: VmHandle) -> Result<VmId> {
        config.validate()?;
        let id = config.id.clone();
        {
            let mut instances = self
                .instances
                .write()
                .map_err(|_| KukuError::Backend("VmManager instances RwLock poisoned".to_owned()))?;
            if instances.contains_key(&id) {
                return Err(KukuError::VmAlreadyExists(id.to_string()));
            }
            instances.insert(
                id.clone(),
                ManagedVm {
                    config,
                    status: VmStatus::Running,
                    started_at_ms: Some(now_unix_ms()),
                    is_external: true,
                },
            );
        }
        {
            let mut handles = self
                .handles
                .write()
                .map_err(|_| KukuError::Backend("VmManager handles RwLock poisoned".to_owned()))?;
            handles.insert(id.clone(), Arc::new(Mutex::new(handle)));
        }
        let _ = self.apply_frame_cap(&id);
        Ok(id)
    }

    /// Returns `true` when `id` is an externally attached `kuku-remote` device rather than a local VM.
    pub fn is_external_instance(&self, id: &VmId) -> bool {
        self.instances
            .read()
            .ok()
            .and_then(|map| map.get(id).map(|vm| vm.is_external))
            .unwrap_or(false)
    }

    /// Disconnects and removes an externally attached `kuku-remote` device in one step.
    pub fn detach_external(&self, id: &VmId) -> Result<()> {
        if !self.is_external_instance(id) {
            return Err(KukuError::InvalidConfig(format!(
                "instance '{id}' is not an external kuku-remote device"
            )));
        }
        let _ = self.stop(id);
        self.remove(id)
    }

    /// Sends a QMP `balloon` target memory command (in MiB) to a running VM (L1/L5 memory reclamation).
    pub fn set_balloon_mb(&self, id: &VmId, target_mb: u32) -> Result<()> {
        let handle_arc = self.get_handle(id)?;
        let mut handle = handle_arc
            .lock()
            .map_err(|_| KukuError::Backend("VmHandle Mutex poisoned".to_owned()))?;
        let target_bytes = (target_mb as u64) * 1024 * 1024;
        handle.set_balloon(target_bytes)
    }

    /// Toggles a running VM's virtual network link state via QMP `set_link` (L5 airplane mode / disconnect).
    pub fn set_network_link(&self, id: &VmId, up: bool) -> Result<()> {
        let handle_arc = self.get_handle(id)?;
        let mut handle = handle_arc
            .lock()
            .map_err(|_| KukuError::Backend("VmHandle Mutex poisoned".to_owned()))?;
        handle.set_network_link(up)
    }

    /// Exports a framebuffer screenshot from a running VM via QMP `screendump`.
    pub fn screendump(&self, id: &VmId, path: &Path) -> Result<()> {
        let handle_arc = self.get_handle(id)?;
        let mut handle = handle_arc
            .lock()
            .map_err(|_| KukuError::Backend("VmHandle Mutex poisoned".to_owned()))?;
        handle.screendump(path)
    }

    /// Sends a navigation / keyboard key event (`"GoBack"`, `"GoHome"`, `"AppSwitch"`, etc.) to a running VM.
    pub fn send_key(&self, id: &VmId, key: &str, event_type: u8) -> Result<()> {
        let handle_arc = self.get_handle(id)?;
        let mut handle = handle_arc
            .lock()
            .map_err(|_| KukuError::Backend("VmHandle Mutex poisoned".to_owned()))?;
        handle.send_key(key, event_type)
    }

    /// Rotates a running VM display orientation (`degrees`: `0.0`, `90.0`, `180.0`, `270.0`).
    pub fn set_rotation(&self, id: &VmId, degrees: f32) -> Result<()> {
        let handle_arc = self.get_handle(id)?;
        let mut handle = handle_arc
            .lock()
            .map_err(|_| KukuError::Backend("VmHandle Mutex poisoned".to_owned()))?;
        handle.set_rotation(degrees)
    }

    /// Returns the latest cached live RGBA8888 framebuffer `(width, height, seq, rgba_bytes)` if available.
    pub fn latest_frame(&self, id: &VmId) -> Option<(u32, u32, u32, Vec<u8>)> {
        let handle_arc = self.get_handle(id).ok()?;
        let handle = handle_arc.lock().ok()?;
        handle.latest_frame()
    }

    /// Zero-copy shared handle to the latest cached live RGBA8888 framebuffer.
    pub fn latest_frame_shared(&self, id: &VmId) -> Option<(u32, u32, u32, Arc<Vec<u8>>)> {
        let handle_arc = self.get_handle(id).ok()?;
        let handle = handle_arc.lock().ok()?;
        handle.latest_frame_shared()
    }

    /// Single-copy live packet `[width_le, height_le, seq_le, rgba...]` when supported by backend.
    pub fn latest_frame_packet(&self, id: &VmId) -> Option<Vec<u8>> {
        let handle_arc = self.get_handle(id).ok()?;
        let handle = handle_arc.lock().ok()?;
        handle.latest_frame_packet()
    }

    /// Zero-copy host GPU surface handle `(surface_id, disp_w, disp_h, seq, rotation_degrees)` when active.
    pub fn latest_iosurface_frame(&self, id: &VmId) -> Option<(u32, u32, u32, u32, u16)> {
        let handle_arc = self.get_handle(id).ok()?;
        let handle = handle_arc.lock().ok()?;
        handle.latest_iosurface_frame()
    }

    /// Latest frame dimensions and sequence `(width, height, seq)` without copying pixel bytes.
    pub fn latest_frame_meta(&self, id: &VmId) -> Option<(u32, u32, u32)> {
        let handle_arc = self.get_handle(id).ok()?;
        let handle = handle_arc.lock().ok()?;
        handle.latest_frame_meta()
    }

    /// Sequence number of the latest frame, without cloning its pixels.
    ///
    /// The render consumer checks this first so a frame dropped by the background cap never pays
    /// for an RGBA clone (`docs/02` §7.3).
    pub fn latest_frame_seq(&self, id: &VmId) -> Option<u32> {
        let handle_arc = self.get_handle(id).ok()?;
        let handle = handle_arc.lock().ok()?;
        handle.latest_frame_seq()
    }

    /// Returns the OS child PID of a running VM if backed by a live QEMU process.
    pub fn get_pid(&self, id: &VmId) -> Option<u32> {
        let handle_arc = self.get_handle(id).ok()?;
        let handle = handle_arc.lock().ok()?;
        handle.pid
    }

    /// Returns the `adb` serial of a running VM for APK installation (if available).
    pub fn get_adb_serial(&self, id: &VmId) -> Option<String> {
        let handle_arc = self.get_handle(id).ok()?;
        let handle = handle_arc.lock().ok()?;
        handle.adb_serial()
    }

    /// Returns the adb endpoint an external program can connect to for a running VM.
    ///
    /// `docs/03-DELIVERY-ROADMAP.md` G6: advertises the Emulator's adb daemon (`console port + 1`)
    /// so third-party tooling can `adb connect` without guessing the port. Returns `None` when the
    /// instance exposes no adb serial yet (not started, or a non-Emulator launcher).
    pub fn adb_endpoint(&self, id: &VmId) -> Option<AdbEndpoint> {
        AdbEndpoint::from_serial(&self.get_adb_serial(id)?)
    }

    /// Returns the configured `root_enabled` flag for an instance (root intent, not guest state).
    ///
    /// Actual `su` availability inside the guest is probed by
    /// `kuku_qemu::adb::AdbClient::root_status`; this only reports what the config asked for.
    pub fn root_enabled(&self, id: &VmId) -> Option<bool> {
        let instances = self.instances.read().ok()?;
        instances.get(id).map(|managed| managed.config.root_enabled)
    }

    /// Returns a `RootStatus` explaining why root is unavailable, when the config never enabled it.
    pub fn root_status_if_disabled(&self, id: &VmId) -> Option<RootStatus> {
        if self.root_enabled(id)? {
            None
        } else {
            Some(RootStatus::disabled())
        }
    }

    /// Updates the configuration of a stopped or failed VM after validating domain invariants.
    pub fn update_config(&self, config: VmConfig) -> Result<()> {
        config.validate()?;
        if config.memory_mb > self.admission.max_total_memory_mb {
            return Err(KukuError::AdmissionDenied(format!(
                "Requested VM memory ({} MiB) exceeds host total memory budget ({} MiB)",
                config.memory_mb, self.admission.max_total_memory_mb
            )));
        }

        let mut instances = self
            .instances
            .write()
            .map_err(|_| KukuError::Backend("VmManager instances RwLock poisoned".to_owned()))?;
        let vm = instances
            .get_mut(&config.id)
            .ok_or_else(|| KukuError::VmNotFound(config.id.to_string()))?;

        if matches!(vm.status, VmStatus::Running | VmStatus::Starting | VmStatus::Stopping) {
            return Err(KukuError::InvalidState {
                id: config.id.to_string(),
                action: "update_config",
                state: vm.status.to_string(),
            });
        }

        vm.config = config;
        Ok(())
    }

    /// Returns a clone of an instance's current configuration.
    pub fn config(&self, id: &VmId) -> Option<VmConfig> {
        let instances = self
            .instances
            .read()
            .unwrap_or_else(|e| e.into_inner());
        instances.get(id).map(|vm| vm.config.clone())
    }

    /// Validates that `source_id` is stopped/failed and prepares a cloned `VmConfig` under `target_id`.
    ///
    /// Automatically derives a non-colliding display name (`"<source> <suffix>"`, `"<source> <suffix> 2"`, ...)
    /// when `new_name` is omitted or blank.
    pub fn prepare_clone_config(
        &self,
        source_id: &VmId,
        target_id: VmId,
        new_name: Option<String>,
    ) -> Result<VmConfig> {
        self.prepare_clone_config_with_suffix(source_id, target_id, new_name, "副本")
    }

    /// Variant of [`VmManager::prepare_clone_config`] allowing callers to supply a localized clone suffix.
    pub fn prepare_clone_config_with_suffix(
        &self,
        source_id: &VmId,
        target_id: VmId,
        new_name: Option<String>,
        clone_suffix: &str,
    ) -> Result<VmConfig> {
        let suffix = if clone_suffix.trim().is_empty() {
            "Copy"
        } else {
            clone_suffix.trim()
        };
        let instances = self
            .instances
            .read()
            .map_err(|_| KukuError::Backend("VmManager instances RwLock poisoned".to_owned()))?;
        let vm = instances
            .get(source_id)
            .ok_or_else(|| KukuError::VmNotFound(source_id.to_string()))?;
        if matches!(
            vm.status,
            VmStatus::Running | VmStatus::Starting | VmStatus::Stopping
        ) {
            return Err(KukuError::InvalidState {
                id: source_id.to_string(),
                action: "clone",
                state: vm.status.to_string(),
            });
        }

        let requested = new_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let clone_name = match requested {
            Some(name) => name,
            None => {
                let existing_names: Vec<&str> =
                    instances.values().map(|v| v.config.name.as_str()).collect();
                let base = format!("{} {suffix}", vm.config.name);
                if !existing_names.contains(&base.as_str()) {
                    base
                } else {
                    let mut n = 2usize;
                    loop {
                        let cand = format!("{} {suffix} {n}", vm.config.name);
                        if !existing_names.contains(&cand.as_str()) {
                            break cand;
                        }
                        n += 1;
                    }
                }
            }
        };

        let mut cloned = vm.config.clone();
        cloned.id = target_id;
        cloned.name = clone_name;
        cloned.validate()?;
        Ok(cloned)
    }

    /// Removes a stopped or failed VM registration from `VmManager`.
    pub fn remove(&self, id: &VmId) -> Result<()> {
        let mut instances = self
            .instances
            .write()
            .map_err(|_| KukuError::Backend("VmManager instances RwLock poisoned".to_owned()))?;
        let vm = instances
            .get(id)
            .ok_or_else(|| KukuError::VmNotFound(id.to_string()))?;
        if matches!(vm.status, VmStatus::Running | VmStatus::Starting | VmStatus::Stopping) {
            return Err(KukuError::InvalidState {
                id: id.to_string(),
                action: "remove",
                state: vm.status.to_string(),
            });
        }
        instances.remove(id);
        drop(instances);

        let mut primary = self
            .primary_id
            .write()
            .map_err(|_| KukuError::Backend("VmManager primary_id RwLock poisoned".to_owned()))?;
        if primary.as_ref() == Some(id) {
            *primary = None;
        }
        Ok(())
    }


    /// Returns instance ids in UI display order.
    ///
    /// Reconciles the persisted order with the live registry: unknown ids are dropped, and instances
    /// missing from the stored order are appended sorted by id — so a stale payload can never hide an
    /// instance (`docs/03-DELIVERY-ROADMAP.md` G2).
    pub fn ordered_ids(&self) -> Vec<VmId> {
        let known: Vec<VmId> = {
            let instances = self
                .instances
                .read()
                .unwrap_or_else(|e| e.into_inner());
            instances.keys().cloned().collect()
        };
        let stored: Vec<VmId> = self
            .order
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();

        let mut next: Vec<VmId> = Vec::with_capacity(known.len());
        for id in stored {
            if known.contains(&id) && !next.contains(&id) {
                next.push(id);
            }
        }
        let mut leftovers: Vec<VmId> = known.into_iter().filter(|id| !next.contains(id)).collect();
        leftovers.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        next.extend(leftovers);
        next
    }

    /// Reorders the multi-instance panel and returns the reconciled order for persistence.
    ///
    /// Persistence lives in the Tauri layer (`WorkspaceStore::save_instance_order`) because
    /// `VmManager` owns no data directory.
    pub fn reorder_instances(&self, ordered_ids: &[VmId]) -> Vec<VmId> {
        {
            let mut order = self
                .order
                .write()
                .unwrap_or_else(|e| e.into_inner());
            *order = ordered_ids.to_vec();
        }
        let reconciled = self.ordered_ids();
        {
            let mut order = self
                .order
                .write()
                .unwrap_or_else(|e| e.into_inner());
            *order = reconciled.clone();
        }
        reconciled
    }

    /// [`VmManager::list`] but sorted by the UI display order.
    pub fn list_ordered(&self) -> Vec<VmSummary> {
        let order = self.ordered_ids();
        let mut summaries = self.list();
        summaries.sort_by_key(|summary| {
            order
                .iter()
                .position(|id| id == &summary.id)
                .unwrap_or(usize::MAX)
        });
        summaries
    }

    /// Applies a [`VmConfigPatch`] to many instances, returning one result per requested id.
    ///
    /// Partial success is intentional: an invalid patch, a missing id or a running instance fails
    /// alone without aborting the batch (`docs/03-DELIVERY-ROADMAP.md` G2).
    pub fn batch_update_config(&self, updates: &[(VmId, VmConfigPatch)]) -> Vec<(VmId, Result<()>)> {
        updates
            .iter()
            .map(|(id, patch)| (id.clone(), self.apply_patch(id, patch)))
            .collect()
    }

    fn apply_patch(&self, id: &VmId, patch: &VmConfigPatch) -> Result<()> {
        if patch.is_empty() {
            return Ok(());
        }
        let current = {
            let instances = self
                .instances
                .read()
                .map_err(|_| KukuError::Backend("VmManager instances RwLock poisoned".to_owned()))?;
            instances
                .get(id)
                .map(|vm| vm.config.clone())
                .ok_or_else(|| KukuError::VmNotFound(id.to_string()))?
        };
        self.update_config(patch.apply_to(&current))
    }

    /// Starts many instances, one result per id.
    ///
    /// Each `start` re-checks [`HostAdmissionPolicy`] individually, so exceeding the quota yields
    /// "N succeeded, the rest denied with a readable reason" instead of an all-or-nothing failure.
    pub fn batch_start(&self, ids: &[VmId]) -> Vec<(VmId, Result<()>)> {
        ids.iter().map(|id| (id.clone(), self.start(id))).collect()
    }

    /// Stops many instances, one result per id.
    pub fn batch_stop(&self, ids: &[VmId]) -> Vec<(VmId, Result<()>)> {
        ids.iter().map(|id| (id.clone(), self.stop(id))).collect()
    }

    /// Removes many instances, one result per id.
    pub fn batch_remove(&self, ids: &[VmId]) -> Vec<(VmId, Result<()>)> {
        ids.iter().map(|id| (id.clone(), self.remove(id))).collect()
    }

    /// Returns a summary list of all registered VMs sorted by name.
    pub fn list(&self) -> Vec<VmSummary> {
        let primary = self.primary_id();
        let instances = self
            .instances
            .read()
            .unwrap_or_else(|e| e.into_inner());
        let mut summaries: Vec<VmSummary> = instances
            .values()
            .map(|vm| {
                let is_primary = primary.as_ref() == Some(&vm.config.id);
                let mut summary =
                    VmSummary::from_config_and_status(&vm.config, vm.status.clone(), is_primary);
                summary.started_at_ms = vm.started_at_ms;
                summary
            })
            .collect();
        summaries.sort_by(|a, b| a.name.cmp(&b.name));
        for summary in &mut summaries {
            summary.frame_cap = self.frame_cap(&summary.id);
        }
        summaries
    }

    /// Looks up a clone of the configuration of a registered VM.
    pub fn get_config(&self, id: &VmId) -> Result<VmConfig> {
        let instances = self
            .instances
            .read()
            .map_err(|_| KukuError::Backend("VmManager instances RwLock poisoned".to_owned()))?;
        instances
            .get(id)
            .map(|vm| vm.config.clone())
            .ok_or_else(|| KukuError::VmNotFound(id.to_string()))
    }
    /// Updates an instance's focus state and re-applies its effective frame cap (`docs/03` G1).
    pub fn set_focus_state(&self, id: &VmId, focus: FocusState) -> Result<()> {
        if self.config(id).is_none() {
            return Err(KukuError::VmNotFound(id.to_string()));
        }
        {
            let mut runtime = self
                .instance_runtime
                .write()
                .map_err(|_| KukuError::Backend("VmManager instance_runtime RwLock poisoned".to_owned()))?;
            runtime.entry(id.clone()).or_default().focus = focus;
        }
        self.apply_frame_cap(id)
    }

    /// Overrides the background frame cap for one instance; `None` restores the policy default.
    pub fn set_background_frame_cap(&self, id: &VmId, fps: Option<u32>) -> Result<()> {
        if self.config(id).is_none() {
            return Err(KukuError::VmNotFound(id.to_string()));
        }
        let cap_override = match fps {
            Some(value) => Some(RuntimePolicy::validate_override(value)?),
            None => None,
        };
        {
            let mut runtime = self
                .instance_runtime
                .write()
                .map_err(|_| KukuError::Backend("VmManager instance_runtime RwLock poisoned".to_owned()))?;
            runtime.entry(id.clone()).or_default().cap_override = cap_override;
        }
        self.apply_frame_cap(id)
    }

    /// Returns the focus state recorded for an instance (defaults to `Focused`).
    pub fn focus_state(&self, id: &VmId) -> FocusState {
        self.instance_runtime
            .read()
            .ok()
            .and_then(|runtime| runtime.get(id).map(|state| state.focus))
            .unwrap_or_default()
    }

    /// Returns the **effective** frame cap for an instance (`None` = uncapped).
    ///
    /// Recomputed from the policy on every call, so a primary-instance change or a focus flip takes
    /// effect immediately without extra bookkeeping.
    pub fn frame_cap(&self, id: &VmId) -> Option<u32> {
        let (focus, cap_override) = self
            .instance_runtime
            .read()
            .ok()
            .and_then(|runtime| runtime.get(id).map(|state| (state.focus, state.cap_override)))
            .unwrap_or((FocusState::Focused, None));
        let is_primary = self.primary_id().as_ref() == Some(id);
        self.runtime_policy
            .read()
            .map(|policy| policy.frame_cap(focus, is_primary, cap_override))
            .unwrap_or(None)
    }

    /// Reads the workspace runtime policy.
    pub fn runtime_policy(&self) -> RuntimePolicy {
        self.runtime_policy
            .read()
            .map(|policy| *policy)
            .unwrap_or_default()
    }

    /// Replaces the workspace runtime policy and re-applies caps to every registered instance.
    pub fn set_runtime_policy(&self, policy: RuntimePolicy) -> Result<()> {
        {
            let mut guard = self
                .runtime_policy
                .write()
                .map_err(|_| KukuError::Backend("VmManager runtime_policy RwLock poisoned".to_owned()))?;
            *guard = policy;
        }
        for id in self.ordered_ids() {
            self.apply_frame_cap(&id)?;
        }
        Ok(())
    }

    fn apply_frame_cap(&self, id: &VmId) -> Result<()> {
        let cap = self.frame_cap(id);
        let handle = self
            .handles
            .read()
            .ok()
            .and_then(|handles| handles.get(id).cloned());
        if let Some(arc) = handle {
            let mut guard = arc
                .lock()
                .map_err(|_| KukuError::Backend("VmHandle Mutex poisoned".to_owned()))?;
            guard.set_frame_cap(cap);
        }
        Ok(())
    }

    /// G3 老板键（boss key）：把所有**运行中**实例标记为 `Background`，返回被标记的实例。
    ///
    /// Stopped instances are skipped: they have no frames to throttle, and they pick the cap up from
    /// the policy the next time they start. The multi-instance primary stays uncapped by the usual
    /// rule (`RuntimePolicy::frame_cap`), because throttling it would stall every follower.
    pub fn background_all(&self) -> Vec<VmId> {
        let running: Vec<VmId> = {
            let instances = self
                .instances
                .read()
                .unwrap_or_else(|e| e.into_inner());
            instances
                .iter()
                .filter(|(_, vm)| matches!(vm.status, VmStatus::Running))
                .map(|(id, _)| id.clone())
                .collect()
        };
        for id in &running {
            // `set_focus_state` only fails for an unknown id, which cannot happen here.
            let _ = self.set_focus_state(id, FocusState::Background);
        }
        running
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::BackgroundFrameCap;
    use crate::vm::{DEFAULT_RESOLUTION, GraphicsMode, ImageSelection};

    fn test_config_with_res(id: &str, resolution: (u32, u32), memory_mb: u32) -> VmConfig {
        VmConfig {
            id: VmId::from(id),
            name: format!("Instance-{id}"),
            cores: 4,
            memory_mb,
            resolution,
            refresh_rate: 120,
            image: ImageSelection::PureAosp { android_api: 35 },
            graphics: GraphicsMode::KosmicKrisp,
            root_enabled: false,
        }
    }

    fn test_config(id: &str) -> VmConfig {
        test_config_with_res(id, DEFAULT_RESOLUTION, 4096)
    }

    #[test]
    fn lifecycle_create_start_touch_stop() {
        let mgr = VmManager::new();
        let cfg = test_config("vm-01");
        let id = mgr.create(cfg).expect("create should succeed");

        assert_eq!(mgr.list().len(), 1);
        assert_eq!(mgr.list()[0].status, VmStatus::Stopped);
        assert_eq!(mgr.list()[0].started_at_ms, None);
        assert!(mgr.list()[0].is_primary);

        mgr.start(&id).expect("start should succeed");
        assert_eq!(mgr.list()[0].status, VmStatus::Running);
        assert!(mgr.list()[0].started_at_ms.is_some());

        mgr.send_touch(&id, 960, 540, 1000)
            .expect("send_touch while running should succeed");

        mgr.stop(&id).expect("stop should succeed");
        assert_eq!(mgr.list()[0].status, VmStatus::Stopped);
        assert_eq!(mgr.list()[0].started_at_ms, None);
    }

    #[test]
    fn duplicate_vm_id_is_rejected() {
        let mgr = VmManager::new();
        mgr.create(test_config("dup")).unwrap();
        assert!(mgr.create(test_config("dup")).is_err());
    }

    #[test]
    fn synchronizer_broadcast_touch_scales_coordinates_across_instances() {
        #[derive(Default)]
        struct RecordingLauncher {
            recorded: Arc<Mutex<Vec<(String, u32, u32, u16)>>>,
        }

        struct RecordingControl {
            id: String,
            recorded: Arc<Mutex<Vec<(String, u32, u32, u16)>>>,
        }

        impl VmInstanceControl for RecordingControl {
            fn send_touch(&mut self, x: u32, y: u32, pressure: u16) -> Result<()> {
                self.recorded
                    .lock()
                    .unwrap()
                    .push((self.id.clone(), x, y, pressure));
                Ok(())
            }

            fn shutdown(&mut self) -> Result<()> {
                Ok(())
            }
        }

        impl VmLauncher for RecordingLauncher {
            fn launch(&self, config: &VmConfig) -> Result<VmHandle> {
                Ok(VmHandle::new(
                    config.id.clone(),
                    Some(1001),
                    format!("/tmp/{}.sock", config.id),
                    Box::new(RecordingControl {
                        id: config.id.to_string(),
                        recorded: Arc::clone(&self.recorded),
                    }),
                ))
            }
        }

        let log = Arc::new(Mutex::new(Vec::new()));
        let launcher = RecordingLauncher {
            recorded: Arc::clone(&log),
        };
        let mgr = VmManager::with_launcher(Box::new(launcher));

        // Primary instance at 1920x1080, Follower instance at 1280x720
        let id_primary = mgr
            .create(test_config_with_res("primary-1080p", (1920, 1080), 4096))
            .unwrap();
        let id_follower = mgr
            .create(test_config_with_res("follower-720p", (1280, 720), 4096))
            .unwrap();

        mgr.start(&id_primary).unwrap();
        mgr.start(&id_follower).unwrap();
        mgr.set_sync_enabled(true);

        // Touch center (960, 540) on 1920x1080 primary -> should broadcast (960, 540) to primary and (640, 360) to 720p follower
        let count = mgr.broadcast_touch(&id_primary, 960, 540, 800).unwrap();
        assert_eq!(count, 2);

        let events = log.lock().unwrap();
        assert!(events.contains(&("primary-1080p".to_owned(), 960, 540, 800)));
        assert!(events.contains(&("follower-720p".to_owned(), 640, 360, 800)));
    }

    #[test]
    fn admission_control_rejects_when_hv_address_spaces_or_memory_exceeded() {
        let policy = HostAdmissionPolicy {
            max_hv_address_spaces: 2,
            max_total_memory_mb: 8192,
        };
        let mgr = VmManager::with_launcher_and_admission(Box::new(DryRunLauncher), policy);

        let id1 = mgr.create(test_config_with_res("vm-1", (1920, 1080), 4096)).unwrap();
        let id2 = mgr.create(test_config_with_res("vm-2", (1920, 1080), 4096)).unwrap();
        let id3 = mgr.create(test_config_with_res("vm-3", (1920, 1080), 2048)).unwrap();

        mgr.start(&id1).unwrap();
        mgr.start(&id2).unwrap();

        // Starting 3rd VM must fail admission control (both address space limit=2 and RAM budget=8192)
        let err = mgr.start(&id3).unwrap_err();
        assert!(matches!(err, KukuError::AdmissionDenied(_)));
    }

    #[test]
    fn batch_update_config_applies_to_every_instance_and_survives_reload() {
        let mgr = VmManager::new();
        let ids: Vec<VmId> = (1..=4)
            .map(|i| {
                mgr.create(test_config_with_res(&format!("vm-{i}"), (1920, 1080), 4096))
                    .unwrap()
            })
            .collect();

        let patch = VmConfigPatch {
            resolution: Some((1280, 720)),
            ..Default::default()
        };
        let updates: Vec<(VmId, VmConfigPatch)> =
            ids.iter().map(|id| (id.clone(), patch.clone())).collect();

        let results = mgr.batch_update_config(&updates);
        assert_eq!(results.len(), 4, "one result per requested instance");
        assert!(results.iter().all(|(_, res)| res.is_ok()), "all four must succeed");

        // Each instance really holds the new resolution (state, not just the returned Result).
        let listed = mgr.list();
        for id in &ids {
            let summary = listed.iter().find(|s| &s.id == id).expect("instance listed");
            assert_eq!(summary.resolution, (1280, 720), "instance {id} kept its patch");
        }
    }

    #[test]
    fn batch_update_config_fails_only_for_running_or_missing_instances() {
        let mgr = VmManager::new();
        let running = mgr
            .create(test_config_with_res("vm-run", (1920, 1080), 2048))
            .unwrap();
        let stopped = mgr
            .create(test_config_with_res("vm-stop", (1920, 1080), 2048))
            .unwrap();
        mgr.start(&running).unwrap();

        let patch = VmConfigPatch {
            resolution: Some((1280, 720)),
            ..Default::default()
        };
        let results = mgr.batch_update_config(&[
            (running.clone(), patch.clone()),
            (stopped.clone(), patch.clone()),
            (VmId::from("ghost"), patch),
        ]);

        assert!(
            matches!(results[0].1, Err(KukuError::InvalidState { .. })),
            "a running instance must reject a config change on its own"
        );
        assert!(results[1].1.is_ok(), "the stopped instance still gets patched");
        assert!(
            matches!(results[2].1, Err(KukuError::VmNotFound(_))),
            "unknown id reports VmNotFound instead of aborting the batch"
        );

        let listed = mgr.list();
        let stopped_summary = listed.iter().find(|s| s.id == stopped).unwrap();
        assert_eq!(stopped_summary.resolution, (1280, 720));
        let running_summary = listed.iter().find(|s| s.id == running).unwrap();
        assert_eq!(running_summary.resolution, (1920, 1080), "unchanged");
    }

    #[test]
    fn batch_update_config_with_empty_patch_is_a_noop_success() {
        let mgr = VmManager::new();
        let id = mgr
            .create(test_config_with_res("vm-noop", (1920, 1080), 2048))
            .unwrap();

        let results = mgr.batch_update_config(&[(id.clone(), VmConfigPatch::default())]);
        assert!(results[0].1.is_ok());
        let summary = mgr.list().into_iter().find(|s| s.id == id).unwrap();
        assert_eq!(summary.resolution, (1920, 1080));
    }

    #[test]
    fn batch_start_returns_partial_success_with_readable_denial() {
        let policy = HostAdmissionPolicy {
            max_hv_address_spaces: 4,
            max_total_memory_mb: 65_536,
        };
        let mgr = VmManager::with_launcher_and_admission(Box::new(DryRunLauncher), policy);
        let ids: Vec<VmId> = (1..=5)
            .map(|i| {
                mgr.create(test_config_with_res(&format!("vm-{i}"), (1920, 1080), 2048))
                    .unwrap()
            })
            .collect();

        let results = mgr.batch_start(&ids);
        let succeeded = results.iter().filter(|(_, res)| res.is_ok()).count();
        let denied: Vec<&(VmId, Result<()>)> =
            results.iter().filter(|(_, res)| res.is_err()).collect();

        assert_eq!(results.len(), 5, "every requested id gets a result");
        assert_eq!(succeeded, 4, "quota allows exactly four");
        assert_eq!(denied.len(), 1, "the fifth is denied, not silently dropped");
        let err = denied[0].1.as_ref().unwrap_err();
        assert!(matches!(err, KukuError::AdmissionDenied(_)));
        let message = err.to_string();
        assert!(
            message.contains("address space") || message.contains("memory"),
            "denial reason must be readable, got: {message}"
        );
    }

    #[test]
    fn reorder_instances_drops_unknown_ids_and_appends_missing_ones() {
        let mgr = VmManager::new();
        let a = mgr.create(test_config_with_res("vm-a", (1920, 1080), 2048)).unwrap();
        let b = mgr.create(test_config_with_res("vm-b", (1920, 1080), 2048)).unwrap();
        let c = mgr.create(test_config_with_res("vm-c", (1920, 1080), 2048)).unwrap();

        let ordered = mgr.reorder_instances(&[c.clone(), VmId::from("ghost"), a.clone()]);

        assert_eq!(ordered, vec![c.clone(), a.clone(), b.clone()]);
        assert_eq!(mgr.ordered_ids(), ordered);
        let listed: Vec<VmId> = mgr.list_ordered().into_iter().map(|s| s.id).collect();
        assert_eq!(listed, ordered, "list_ordered follows the panel order");
    }

    #[test]
    fn batch_stop_and_remove_report_per_instance_results() {
        let mgr = VmManager::new();
        let id1 = mgr.create(test_config_with_res("vm-1", (1920, 1080), 2048)).unwrap();
        let id2 = mgr.create(test_config_with_res("vm-2", (1920, 1080), 2048)).unwrap();
        mgr.start(&id1).unwrap();
        mgr.start(&id2).unwrap();

        let stopped = mgr.batch_stop(&[id1.clone(), id2.clone()]);
        assert!(stopped.iter().all(|(_, res)| res.is_ok()));

        // Stopping again is an InvalidState for each instance, not a batch abort.
        let again = mgr.batch_stop(&[id1.clone()]);
        assert!(matches!(again[0].1, Err(KukuError::InvalidState { .. })));

        let removed = mgr.batch_remove(&[id1, id2]);
        assert!(removed.iter().all(|(_, res)| res.is_ok()));
        assert!(mgr.list().is_empty());
    }

    // ---- G1: focus-driven frame-rate downgrade (`docs/03` G1) ----

    /// Reads the cap actually pushed onto a running instance's handle.
    fn handle_cap(mgr: &VmManager, id: &VmId) -> Option<u32> {
        let handles = mgr.handles.read().expect("handles RwLock poisoned");
        let arc = handles.get(id).expect("instance should have a handle");
        arc.lock().expect("VmHandle Mutex poisoned").frame_cap()
    }

    #[test]
    fn focusing_another_instance_caps_the_background_one() {
        let mgr = VmManager::new();
        let primary = mgr.create(test_config_with_res("vm-p", (1920, 1080), 2048)).unwrap();
        let second = mgr.create(test_config_with_res("vm-s", (1920, 1080), 2048)).unwrap();
        mgr.start(&primary).unwrap();
        mgr.start(&second).unwrap();

        // Both start focused => uncapped.
        assert_eq!(mgr.frame_cap(&primary), None);
        assert_eq!(mgr.frame_cap(&second), None);
        assert_eq!(handle_cap(&mgr, &second), None);

        mgr.set_focus_state(&second, FocusState::Background).unwrap();

        assert_eq!(mgr.focus_state(&second), FocusState::Background);
        assert_eq!(mgr.frame_cap(&second), Some(15), "default background cap");
        assert_eq!(
            handle_cap(&mgr, &second),
            Some(15),
            "the cap must reach the live handle, not just the summary"
        );

        // Regaining focus lifts the cap again.
        mgr.set_focus_state(&second, FocusState::Focused).unwrap();
        assert_eq!(mgr.frame_cap(&second), None);
        assert_eq!(handle_cap(&mgr, &second), None);
    }

    #[test]
    fn primary_is_exempt_from_the_background_cap() {
        let mgr = VmManager::new();
        let primary = mgr.create(test_config_with_res("vm-p", (1920, 1080), 2048)).unwrap();
        let second = mgr.create(test_config_with_res("vm-s", (1920, 1080), 2048)).unwrap();
        mgr.start(&primary).unwrap();
        mgr.start(&second).unwrap();
        assert_eq!(mgr.primary_id().as_ref(), Some(&primary));

        mgr.set_focus_state(&primary, FocusState::Background).unwrap();
        assert_eq!(
            mgr.frame_cap(&primary),
            None,
            "a throttled primary would stall every follower"
        );

        // The exemption is tied to the primary flag, not to the instance: move it and the cap follows.
        mgr.set_primary(Some(second.clone())).unwrap();
        assert_eq!(mgr.frame_cap(&primary), Some(15));
        assert_eq!(mgr.frame_cap(&second), None);
    }

    #[test]
    fn per_instance_override_is_validated_and_applied() {
        let mgr = VmManager::new();
        let primary = mgr.create(test_config_with_res("vm-p", (1920, 1080), 2048)).unwrap();
        let second = mgr.create(test_config_with_res("vm-s", (1920, 1080), 2048)).unwrap();
        mgr.start(&primary).unwrap();
        mgr.start(&second).unwrap();
        mgr.set_focus_state(&second, FocusState::Background).unwrap();

        assert!(matches!(
            mgr.set_background_frame_cap(&second, Some(0)),
            Err(KukuError::InvalidConfig(_))
        ));
        assert!(matches!(
            mgr.set_background_frame_cap(&second, Some(145)),
            Err(KukuError::InvalidConfig(_))
        ));
        // A rejected override must not have been stored.
        assert_eq!(mgr.frame_cap(&second), Some(15));

        mgr.set_background_frame_cap(&second, Some(24)).unwrap();
        assert_eq!(mgr.frame_cap(&second), Some(24));
        assert_eq!(handle_cap(&mgr, &second), Some(24));

        // `None` clears the override back to the policy default.
        mgr.set_background_frame_cap(&second, None).unwrap();
        assert_eq!(mgr.frame_cap(&second), Some(15));

        // Unknown instances are rejected rather than silently creating runtime state.
        let ghost = VmId::from("ghost");
        assert!(matches!(
            mgr.set_focus_state(&ghost, FocusState::Background),
            Err(KukuError::VmNotFound(_))
        ));
        assert!(matches!(
            mgr.set_background_frame_cap(&ghost, Some(30)),
            Err(KukuError::VmNotFound(_))
        ));
    }

    #[test]
    fn changing_the_runtime_policy_updates_the_default_cap() {
        let mgr = VmManager::new();
        let primary = mgr.create(test_config_with_res("vm-p", (1920, 1080), 2048)).unwrap();
        let second = mgr.create(test_config_with_res("vm-s", (1920, 1080), 2048)).unwrap();
        mgr.start(&primary).unwrap();
        mgr.start(&second).unwrap();
        mgr.set_focus_state(&second, FocusState::Background).unwrap();
        assert_eq!(mgr.frame_cap(&second), Some(15));

        let policy = RuntimePolicy {
            background_frame_cap: BackgroundFrameCap::new(10),
        };
        mgr.set_runtime_policy(policy).unwrap();

        assert_eq!(mgr.runtime_policy(), policy);
        assert_eq!(mgr.frame_cap(&second), Some(10));
        assert_eq!(
            handle_cap(&mgr, &second),
            Some(10),
            "a policy change re-applies caps to live handles"
        );
    }

    #[test]
    fn instance_listed_summary_carries_the_effective_frame_cap() {
        let mgr = VmManager::new();
        let primary = mgr.create(test_config_with_res("vm-p", (1920, 1080), 2048)).unwrap();
        let second = mgr.create(test_config_with_res("vm-s", (1920, 1080), 2048)).unwrap();
        mgr.set_focus_state(&second, FocusState::Background).unwrap();

        let listed = mgr.list();
        let primary_summary = listed.iter().find(|s| s.id == primary).unwrap();
        let second_summary = listed.iter().find(|s| s.id == second).unwrap();
        assert_eq!(primary_summary.frame_cap, None);
        assert_eq!(second_summary.frame_cap, Some(15));
    }

    // ---- G3: boss key (`docs/03` G3) ----

    #[test]
    fn boss_key_backgrounds_every_running_instance_and_spares_the_primary() {
        let mgr = VmManager::new();
        let primary = mgr.create(test_config_with_res("vm-p", (1920, 1080), 2048)).unwrap();
        let second = mgr.create(test_config_with_res("vm-s", (1920, 1080), 2048)).unwrap();
        let stopped = mgr.create(test_config_with_res("vm-t", (1920, 1080), 2048)).unwrap();
        mgr.start(&primary).unwrap();
        mgr.start(&second).unwrap();

        let marked = mgr.background_all();

        // Only running instances are touched: a stopped VM has no frames to throttle.
        assert_eq!(marked.len(), 2);
        assert!(marked.contains(&primary));
        assert!(marked.contains(&second));
        assert!(!marked.contains(&stopped));

        // Everything that was running is now Background...
        assert_eq!(mgr.focus_state(&primary), FocusState::Background);
        assert_eq!(mgr.focus_state(&second), FocusState::Background);
        // ...but the primary stays uncapped, and the follower gets the default cap on its handle.
        assert_eq!(mgr.frame_cap(&primary), None);
        assert_eq!(mgr.frame_cap(&second), Some(15));
        assert_eq!(handle_cap(&mgr, &second), Some(15));
        // A stopped instance keeps the default (focused) state so it does not start throttled.
        assert_eq!(mgr.focus_state(&stopped), FocusState::Focused);
    }

    #[test]
    fn boss_key_is_reversible_by_focusing_again() {
        let mgr = VmManager::new();
        let primary = mgr.create(test_config_with_res("vm-p", (1920, 1080), 2048)).unwrap();
        let second = mgr.create(test_config_with_res("vm-s", (1920, 1080), 2048)).unwrap();
        mgr.start(&primary).unwrap();
        mgr.start(&second).unwrap();

        assert_eq!(mgr.background_all().len(), 2);
        assert_eq!(mgr.frame_cap(&second), Some(15));

        // Restoring the window re-focuses the instance the user was looking at.
        mgr.set_focus_state(&second, FocusState::Focused).unwrap();
        assert_eq!(mgr.frame_cap(&second), None);
        assert_eq!(handle_cap(&mgr, &second), None);
    }
    /// G1 DoD, stated literally: with **four** instances open and three in the background, the three
    /// background instances may deliver at most the configured cap while the focused one keeps its
    /// full rate (`docs/03` G1 门禁条件, `docs/02` §7.2).
    ///
    /// This is a deterministic simulation rather than a four-guest measurement: it drives the real
    /// `VmManager` policy and the real `FrameGate` with an injected clock, so it pins the *numbers*
    /// the DoD asks for. The four-guest run on this host is blocked by swap headroom
    /// (`docs/02` §7.5.2); the two-guest coexistence run is recorded in `docs/evidence/g1/`.
    #[test]
    fn four_instances_with_three_background_cap_at_the_configured_rate() {
        use crate::runtime::{FrameGate, FocusState};
        use std::time::{Duration, Instant};

        let mgr = VmManager::new();
        let mut ids = Vec::new();
        for n in 0..4 {
            let id = mgr.create(test_config(&format!("vm-{n}"))).expect("create");
            mgr.start(&id).expect("start");
            ids.push(id);
        }
        // Instance 0 is the focused one; `create()` already marked it primary, and the other three
        // go to the background.
        let _ = mgr.set_primary(Some(ids[0].clone()));
        mgr.set_focus_state(&ids[0], FocusState::Focused).unwrap();
        for id in &ids[1..] {
            mgr.set_focus_state(id, FocusState::Background).unwrap();
        }

        let caps = ids.iter().map(|id| mgr.frame_cap(id)).collect::<Vec<_>>();
        assert_eq!(caps[0], None, "the focused instance must stay uncapped");
        assert_eq!(
            &caps[1..],
            &[Some(15), Some(15), Some(15)],
            "all three background instances must carry the default 15 fps cap"
        );

        // Simulate a 60 Hz frame source for 2 s, applying the production order
        // (new frame → gate → deliver) against the real gate.
        let source_hz = 60u32;
        let period = Duration::from_millis(1000 / source_hz as u64);
        let window = Duration::from_secs(2);
        let gate = FrameGate::default();
        let start = Instant::now();
        let mut supplied = 0u32;
        let mut delivered = vec![0u32; ids.len()];

        let mut t = start;
        while t.duration_since(start) < window {
            supplied += 1;
            for (idx, id) in ids.iter().enumerate() {
                if gate.due_at(id, caps[idx], t) {
                    delivered[idx] += 1;
                }
            }
            t += period;
        }

        let seconds = window.as_secs_f64();
        let focused_hz = delivered[0] as f64 / seconds;
        // 60 Hz nominal, but the last tick lands exactly on the boundary, hence the tolerant band.
        assert!(
            focused_hz >= 55.0,
            "the focused instance must keep its full rate, got {focused_hz:.1} Hz of {source_hz}"
        );
        for (idx, count) in delivered.iter().enumerate().skip(1) {
            let hz = *count as f64 / seconds;
            assert!(
                hz <= 15.0 + 1.0,
                "background instance {} must stay at or under the 15 fps cap, got {hz:.1} Hz",
                idx
            );
            assert!(
                hz >= 10.0,
                "background instance {} should still get frames, got {hz:.1} Hz",
                idx
            );
        }
        assert!(supplied as f64 / seconds >= source_hz as f64 - 1.0);
    }

    #[test]
    fn prepare_clone_config_rejects_running_and_disambiguates_stopped_names() {
        let mgr = VmManager::new();
        let mut cfg = test_config("vm-src");
        cfg.name = "主力手游机".to_owned();
        let src = mgr.create(cfg).unwrap();

        let clone1_cfg = mgr
            .prepare_clone_config(&src, VmId::from("vm-clone-1"), None)
            .unwrap();
        assert_eq!(clone1_cfg.name, "主力手游机 副本");
        assert_eq!(clone1_cfg.resolution, DEFAULT_RESOLUTION);
        mgr.create(clone1_cfg).unwrap();

        let clone2_cfg = mgr
            .prepare_clone_config(&src, VmId::from("vm-clone-2"), None)
            .unwrap();
        assert_eq!(clone2_cfg.name, "主力手游机 副本 2");

        let en_clone_cfg = mgr
            .prepare_clone_config_with_suffix(&src, VmId::from("vm-clone-en"), None, "Copy")
            .unwrap();
        assert_eq!(en_clone_cfg.name, "主力手游机 Copy");

        mgr.start(&src).unwrap();
        let err = mgr
            .prepare_clone_config(&src, VmId::from("vm-clone-3"), None)
            .unwrap_err();
        assert!(err.to_string().contains("clone"));
        mgr.stop(&src).unwrap();
    }

    #[test]
    fn synchronizer_groups_isolate_concurrent_broadcasts() {
        let mgr = VmManager::new();
        let a1 = mgr.create(test_config("grp-a1")).unwrap();
        let a2 = mgr.create(test_config("grp-a2")).unwrap();
        let b1 = mgr.create(test_config("grp-b1")).unwrap();
        let b2 = mgr.create(test_config("grp-b2")).unwrap();
        mgr.start(&a1).unwrap();
        mgr.start(&a2).unwrap();
        mgr.start(&b1).unwrap();
        mgr.start(&b2).unwrap();

        mgr.set_sync_groups(vec![
            SyncGroup {
                id: "g-a".to_owned(),
                name: "Group A".to_owned(),
                enabled: true,
                primary_id: Some(a1.clone()),
                member_ids: vec![a1.clone(), a2.clone()],
            },
            SyncGroup {
                id: "g-b".to_owned(),
                name: "Group B".to_owned(),
                enabled: true,
                primary_id: Some(b1.clone()),
                member_ids: vec![b1.clone(), b2.clone()],
            },
        ]);

        assert!(mgr.is_vm_synced(&a1));
        assert!(mgr.is_vm_synced(&b1));
        // Broadcasting from Group A primary must hit only Group A's 2 instances.
        assert_eq!(mgr.broadcast_touch(&a1, 500, 400, 800).unwrap(), 2);
        // Broadcasting from Group B primary hits only Group B's 2 instances concurrently.
        assert_eq!(mgr.broadcast_touch(&b1, 200, 300, 800).unwrap(), 2);

        mgr.stop(&a1).unwrap();
        mgr.stop(&a2).unwrap();
        mgr.stop(&b1).unwrap();
        mgr.stop(&b2).unwrap();
    }
}
