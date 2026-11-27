//! Modelled biometric gate (BiometricPrompt Class 3 with a `CryptoObject`,
//! or LocalAuthentication with `.biometryCurrentSet`; DESIGN §4.2).
//!
//! * Each ASK signature needs a fresh match: the caller supplies an explicit
//!   `biometric_ok` input (auth timeout 0, no reuse window).
//! * There is no passcode fallback for signing. After
//!   [`MAX_FAILED_ATTEMPTS`] consecutive failures biometry locks out; the
//!   device passcode only re-enables biometry, it never authorizes.
//! * A biometric-set change (fingerprint added, face re-enrolled) bumps the
//!   enrolled-set generation; a key bound to an older generation is
//!   permanently invalidated (`KeyPermanentlyInvalidatedException`).

use serde::{Deserialize, Serialize};

use crate::error::{Result, SimError};

/// Consecutive failures before biometry locks out (iOS and Android: 5).
pub const MAX_FAILED_ATTEMPTS: u32 = 5;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BiometricGate {
    /// Generation of the enrolled biometric set.
    pub enrolled_set: u32,
    pub failed_attempts: u32,
    pub locked_out: bool,
}

impl BiometricGate {
    /// Run one biometric prompt. `biometric_ok` is the modelled matcher
    /// result. Returns `Ok` only for a match while not locked out.
    pub fn prompt(&mut self, biometric_ok: bool) -> Result<()> {
        if self.locked_out {
            return Err(SimError::BiometricLockout);
        }
        if !biometric_ok {
            self.failed_attempts += 1;
            if self.failed_attempts >= MAX_FAILED_ATTEMPTS {
                self.locked_out = true;
            }
            return Err(SimError::BiometricFailed);
        }
        self.failed_attempts = 0;
        Ok(())
    }

    /// The user entered the device passcode: biometry is re-enabled. This
    /// grants nothing by itself.
    pub fn passcode_entered(&mut self) {
        self.locked_out = false;
        self.failed_attempts = 0;
    }

    /// The enrolled biometric set changed.
    pub fn set_changed(&mut self) {
        self.enrolled_set = self.enrolled_set.wrapping_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lockout_after_five_failures_and_passcode_only_reenables() {
        let mut g = BiometricGate::default();
        for _ in 0..4 {
            assert!(matches!(g.prompt(false), Err(SimError::BiometricFailed)));
        }
        assert!(!g.locked_out);
        assert!(matches!(g.prompt(false), Err(SimError::BiometricFailed)));
        assert!(g.locked_out);
        // Even a matching biometric is refused while locked out.
        assert!(matches!(g.prompt(true), Err(SimError::BiometricLockout)));
        g.passcode_entered();
        assert!(g.prompt(true).is_ok());
    }

    #[test]
    fn success_resets_failure_count() {
        let mut g = BiometricGate::default();
        let _ = g.prompt(false);
        let _ = g.prompt(false);
        g.prompt(true).unwrap();
        assert_eq!(g.failed_attempts, 0);
    }
}
