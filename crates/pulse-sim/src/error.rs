//! Simulator errors. Each maps to a stable code printed by the CLI so Go
//! tests can assert on it. Device-side refusals mirror what the platform
//! keystore would do (no signature is produced and no state advances).

use thiserror::Error;

#[derive(Debug, Error)]
pub enum SimError {
    /// The biometric did not match (`biometric_ok = false`).
    #[error("biometric authentication failed")]
    BiometricFailed,
    /// Too many failed attempts; biometry is locked out until the device
    /// passcode re-enables it. The passcode never authorizes a signature.
    #[error("biometry locked out after repeated failures")]
    BiometricLockout,
    /// The ASK was permanently invalidated by a biometric-set change.
    #[error("action signing key permanently invalidated (biometric set changed)")]
    KeyInvalidated,
    /// The device is locked; neither the ASK nor the GK can be used.
    #[error("device is locked")]
    DeviceLocked,
    /// The simulator has no server identity yet (`bind`).
    #[error("device not bound to a user/credential")]
    NotBound,
    #[error("no live grace chain")]
    GraceNotActive,
    #[error("grace window expired (client margin)")]
    GraceExpired,
    #[error("grace chain limit reached")]
    GraceLimitReached,
    #[error("grace is not allowed here: {0}")]
    GraceNotAllowed(String),
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    #[error("attestation: {0}")]
    Attestation(String),
    #[error(transparent)]
    Core(#[from] pulse_core::CoreError),
    #[error("state: {0}")]
    State(String),
}

impl SimError {
    /// Stable machine-readable code.
    pub fn code(&self) -> &'static str {
        match self {
            SimError::BiometricFailed => "BIOMETRIC_FAILED",
            SimError::BiometricLockout => "BIOMETRIC_LOCKOUT",
            SimError::KeyInvalidated => "KEY_INVALIDATED",
            SimError::DeviceLocked => "DEVICE_LOCKED",
            SimError::NotBound => "NOT_BOUND",
            SimError::GraceNotActive => "GRACE_NOT_ACTIVE",
            SimError::GraceExpired => "GRACE_EXPIRED",
            SimError::GraceLimitReached => "GRACE_LIMIT_REACHED",
            SimError::GraceNotAllowed(_) => "GRACE_NOT_ALLOWED",
            SimError::InvalidRequest(_) => "INVALID_REQUEST",
            SimError::Attestation(_) => "ATTESTATION_ERROR",
            SimError::Core(e) => e.api_code(),
            SimError::State(_) => "STATE_ERROR",
        }
    }
}

pub type Result<T> = std::result::Result<T, SimError>;

pub(crate) fn invalid<T>(msg: impl Into<String>) -> Result<T> {
    Err(SimError::InvalidRequest(msg.into()))
}
