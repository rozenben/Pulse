//! Pulse device simulator (M04).
//!
//! A software device that holds a P-256 Action Signing Key behind a
//! modelled biometric gate and emits exactly the assertions, attestations
//! and Grace Keys a real phone would (DESIGN §4.2, §4.3, §5.6.3, §6.8, §6.12).
//! The server cannot tell it from a phone except by attestation policy: its
//! attestations chain to the dev **test attestation root**, which production
//! config never trusts.
//!
//! * [`device::Device`] — keystore (ASK, GK, DPoP, E2EE identity), gate,
//!   `seq`, lock state, grace chain, persistence;
//! * [`gate`] — `biometric_ok` input, lockout, biometric-set change;
//! * [`attest`] — android-key-like / app-attest-like chains and negative
//!   variants;
//! * [`keys`] — key types and DPoP proofs;
//! * [`requests`] — JSON shapes shared with the `pulse-sim` CLI.

#![forbid(unsafe_code)]

pub mod attest;
pub mod device;
pub mod e2ee;
pub mod error;
pub mod gate;
pub mod keys;
pub mod outbox;
pub mod requests;
pub mod webauthn;

pub use attest::{TestRoot, Variant};
pub use device::{AskStatus, Device};
pub use error::{Result, SimError};
