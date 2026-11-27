//! JSON request and response shapes of the simulator (library and CLI).

use pulse_core::attestation::AttestationObject;
use pulse_core::enrollment::{E2eeKeys, EnrollmentBinding, Platform};
use pulse_core::envelope::{Envelope, GraceEnvelope};
use pulse_core::types::{ActionType, MgmtType, Target};
use serde::{Deserialize, Serialize};

/// Grace limits the sender asks for on an anchor. The simulator generates
/// (or takes the pre-generated) Grace Key and embeds its public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraceAsk {
    pub x_s: u32,
    pub y_max: u32,
    pub policy_version: u64,
}

/// `sign-action` / `sign-mgmt` input.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SingleRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_type: Option<ActionType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mgmt_type: Option<MgmtType>,
    pub target: Target,
    pub content_hash: String,
    pub challenge_id: String,
    /// b64url 32-byte challenge from `POST /v1/actions/challenge`.
    pub challenge: String,
    /// Defaults to a fresh UUIDv7.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_action_id: Option<String>,
    /// Defaults to the simulator clock.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_ts: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grace: Option<GraceAsk>,
    /// TEST HOOK: sign with this `seq` (models a restored/cloned app whose
    /// counter rolled back). The stored counter is set to it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub force_seq: Option<u64>,
}

/// One batch item.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchItemRequest {
    pub action_type: ActionType,
    pub target: Target,
    pub content_hash: String,
    /// Defaults to a fresh UUIDv7.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
}

/// `sign-batch` input.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchRequest {
    pub actions: Vec<BatchItemRequest>,
    pub challenge_id: String,
    pub challenge: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_action_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_ts: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub force_seq: Option<u64>,
}

/// `sign-grace` input.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraceRequest {
    /// Server-assigned id of the anchor (from the `message.ack`). Required
    /// for the first grace message of a chain; must match afterwards.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_assertion_id: Option<String>,
    /// `sha256:` of the Sealed Content `C`.
    pub content_hash: String,
    /// Sealed content length in bytes, if known; the client refuses > 4 KB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_len: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_action_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_ts: Option<i64>,
}

/// The grant actually embedded in an anchor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraceOffer {
    pub gk_pub: String,
    pub x_s: u32,
    pub y_max: u32,
    pub policy_version: u64,
}

/// Result of an ASK signature.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedAssertion {
    pub envelope: Envelope,
    /// `sha256:` digest (= `action_hash`).
    pub digest: String,
    pub seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grace: Option<GraceOffer>,
}

/// Result of a Grace Key signature.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedGrace {
    pub envelope: GraceEnvelope,
    pub digest: String,
    pub grace_index: u32,
    /// True if this message used the last index and the GK was destroyed.
    pub chain_ended: bool,
}

/// `enroll-material` output: what `/devices/enrollment/verify` receives.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollmentMaterial {
    pub platform: Platform,
    /// b64url ASK SPKI DER.
    pub credential_public_key: String,
    pub attestation: AttestationObject,
    pub binding: EnrollmentBinding,
    /// b64url DER ECDSA by the ASK over the binding digest.
    pub binding_signature: String,
    /// b64url Ed25519 by the identity key over the ASK SPKI.
    pub identity_xsig: String,
    pub e2ee: E2eeKeys,
    pub dpop_jkt: String,
    pub dpop_jwk: serde_json::Value,
}

/// Grace chain view in `status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainStatus {
    pub conversation_id: String,
    pub anchor_digest: String,
    pub anchor_assertion_id: Option<String>,
    pub gk_pub: String,
    pub x_s: u32,
    pub y_max: u32,
    pub next_index: u32,
    pub client_expires_at: i64,
}

/// `status` output.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Status {
    pub platform: Platform,
    /// `VALID` or `INVALIDATED`.
    pub ask_status: String,
    pub ask_public_key: String,
    pub seq: u64,
    pub locked: bool,
    pub biometric_locked_out: bool,
    pub failed_attempts: u32,
    pub user_id: Option<String>,
    pub credential_id: Option<String>,
    pub device_id: Option<String>,
    pub pending_gk: bool,
    pub grace: Option<ChainStatus>,
}
