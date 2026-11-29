use thiserror::Error;

/// Unified domain error type for KuKuVM core operations across L1–L5.
#[derive(Debug, Error)]
pub enum KukuError {
    #[error("Invalid VM configuration: {0}")]
    InvalidConfig(String),

    #[error("VM not found: {0}")]
    VmNotFound(String),

    #[error("VM already exists: {0}")]
    VmAlreadyExists(String),

    #[error("Invalid VM state transition for '{id}': cannot {action} while in {state} state")]
    InvalidState {
        id: String,
        action: &'static str,
        state: String,
    },

    #[error("Hypervisor admission denied: {0}")]
    AdmissionDenied(String),

    #[error("Root compatibility check failed: {0}")]
    RootIncompatible(String),

    #[error("QEMU backend error: {0}")]
    Backend(String),

    #[error("QMP protocol error: {0}")]
    Qmp(String),

    #[error("Image provisioning error: {0}")]
    ImageProvision(String),

    #[error("Graphics environment error: {0}")]
    Graphics(String),

    #[error("Automation / playback error: {0}")]
    Automation(String),

    #[error("Virtual location error: {0}")]
    Location(String),

    #[error("Screen recording error: {0}")]
    Recording(String),

    #[error("File share error: {0}")]
    FileShare(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, KukuError>;
