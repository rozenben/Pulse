//! Recipient-side verification primitives (§7.3 checks 1–4, §5.6.3 grace
//! chain). Pure functions: the caller supplies the ledger-derived public key
//! and liveness window; check 5 (session cross-binding) belongs to the
//! session layer.
//!
//! A failure means "drop and report", never "render as unverified" (INV-27).

use p256::ecdsa::VerifyingKey;
use serde_json::Value;

use crate::digest::{assertion_digest, verify_grace_assertion, verify_native_assertion};
use crate::encoding::{b64url_decode, b64url_encode, sha256, Sha256Hash};
use crate::envelope::{Format, ParsedEnvelope};
use crate::payload::{AssertionKind, GraceGrant, GracePayload, SignedPayload};
use crate::payload::{GRACE_X_HARD_MAX, GRACE_Y_HARD_MAX};
use crate::sealed::{self, BodyKind, Capsule, Opened, GRACE_MAX_SEALED_LEN};
use crate::sig;
use crate::types::{ActionType, TargetType};

/// Which check failed, with a stable code for the report.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
    #[error("check 1: content hash mismatch ({0})")]
    ContentHash(&'static str),
    #[error("check 2: sealed content does not open: {0}")]
    Open(String),
    #[error("check 3: assertion signature invalid: {0}")]
    Signature(String),
    #[error("check 3: credential not live at assertion time")]
    CredentialNotLive,
    #[error("check 4: wrong target or action: {0}")]
    Target(&'static str),
    #[error("grace: {0}")]
    Grace(&'static str),
}

impl VerifyError {
    /// Stable report code.
    pub fn code(&self) -> &'static str {
        match self {
            VerifyError::ContentHash(_) => "CONTENT_HASH_MISMATCH",
            VerifyError::Open(_) => "SEALED_CONTENT_INVALID",
            VerifyError::Signature(_) => "ASSERTION_SIGNATURE_INVALID",
            VerifyError::CredentialNotLive => "CREDENTIAL_NOT_LIVE",
            VerifyError::Target(_) => "TARGET_MISMATCH",
            VerifyError::Grace(_) => "GRACE_CHAIN_INVALID",
        }
    }
}

/// Check 1: `SHA-256(C)` equals the capsule's and the assertion's `content_hash`.
pub fn check_content_hash(
    c: &[u8],
    capsule: &Capsule,
    assertion_content_hash: &Sha256Hash,
) -> Result<Sha256Hash, VerifyError> {
    let h = Sha256Hash::of(c);
    if h != capsule.content_hash {
        return Err(VerifyError::ContentHash("capsule"));
    }
    if &h != assertion_content_hash {
        return Err(VerifyError::ContentHash("assertion"));
    }
    Ok(h)
}

/// Check 2: open `C` with the capsule key; AEAD, AAD ids and commitment.
pub fn check_open(
    c: &[u8],
    capsule: &Capsule,
    conversation_id: &str,
    sender_credential_id: &str,
) -> Result<Opened, VerifyError> {
    sealed::open(c, &capsule.k_c, conversation_id, sender_credential_id)
        .map_err(|e| VerifyError::Open(e.to_string()))
}

/// Ledger-derived validity window of a credential, ms since epoch
/// (`until` is the revocation/invalidation time, if any).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveWindow {
    pub from_ms: i64,
    pub until_ms: Option<i64>,
}

impl LiveWindow {
    fn contains(&self, ts: i64) -> bool {
        ts >= self.from_ms && self.until_ms.is_none_or(|u| ts < u)
    }
}

/// Check 3: the assertion signature verifies against the ledgered ASK and the
/// credential was live at `client_ts`. Returns the digest (`action_hash`).
pub fn check_assertion_signature(
    env: &ParsedEnvelope,
    ask: &VerifyingKey,
    window: &LiveWindow,
) -> Result<Sha256Hash, VerifyError> {
    let p = &env.payload;
    let digest = match env.envelope.format {
        Format::Native => verify_native_assertion(ask, p, &env.signature)
            .map_err(|e| VerifyError::Signature(e.to_string()))?,
        Format::WebAuthn => verify_webauthn_signature(env, ask)?,
    };
    if !window.contains(p.common().client_ts) {
        return Err(VerifyError::CredentialNotLive);
    }
    Ok(digest)
}

fn verify_webauthn_signature(
    env: &ParsedEnvelope,
    ask: &VerifyingKey,
) -> Result<Sha256Hash, VerifyError> {
    let bad = |m: &str| VerifyError::Signature(m.to_string());
    let ad = env
        .authenticator_data
        .as_deref()
        .ok_or_else(|| bad("no authenticator_data"))?;
    let cdj = env
        .client_data_json
        .as_deref()
        .ok_or_else(|| bad("no client_data_json"))?;
    let digest = assertion_digest(&env.payload);
    let cd: Value = serde_json::from_slice(cdj).map_err(|_| bad("client_data_json"))?;
    if cd.get("type").and_then(Value::as_str) != Some("webauthn.get") {
        return Err(bad("client data type"));
    }
    if cd.get("challenge").and_then(Value::as_str) != Some(&b64url_encode(digest.as_bytes())) {
        return Err(bad("client data challenge is not the digest"));
    }
    if ad.len() < 37 || ad[32] & 0x01 == 0 || ad[32] & 0x04 == 0 {
        return Err(bad("UP/UV flags not set"));
    }
    let mut msg = ad.to_vec();
    msg.extend_from_slice(&sha256(cdj));
    sig::verify_message_normalizing(ask, &msg, &env.signature)
        .map_err(|e| VerifyError::Signature(e.to_string()))?;
    Ok(digest)
}

/// Check 4: the assertion is a single `expected` action targeting this
/// conversation. Returns the signed `content_hash`.
pub fn check_target(
    p: &SignedPayload,
    expected: ActionType,
    conversation_id: &str,
) -> Result<Sha256Hash, VerifyError> {
    let SignedPayload::Single(a) = p else {
        return Err(VerifyError::Target("batch where single expected"));
    };
    if a.kind != AssertionKind::Action(expected) {
        return Err(VerifyError::Target("action type"));
    }
    if a.target.kind != TargetType::Conversation || a.target.id != conversation_id {
        return Err(VerifyError::Target("conversation"));
    }
    Sha256Hash::parse(&a.content_hash).map_err(|_| VerifyError::Target("content_hash"))
}

/// Checks 1–4 for a single `MESSAGE_SEND`. Returns the opened content and digest.
pub fn verify_message(
    c: &[u8],
    capsule: &Capsule,
    env: &ParsedEnvelope,
    ask: &VerifyingKey,
    window: &LiveWindow,
    conversation_id: &str,
) -> Result<(Opened, Sha256Hash), VerifyError> {
    let signed_hash = check_target(&env.payload, ActionType::MessageSend, conversation_id)?;
    check_content_hash(c, capsule, &signed_hash)?;
    let opened = check_open(
        c,
        capsule,
        conversation_id,
        &env.payload.common().credential_id,
    )?;
    let digest = check_assertion_signature(env, ask, window)?;
    Ok((opened, digest))
}

/// A verified anchor, as seen by the recipient.
#[derive(Debug, Clone)]
pub struct AnchorInfo {
    pub assertion_id: String,
    pub digest: Sha256Hash,
    pub actor_id: String,
    pub credential_id: String,
    pub conversation_id: String,
    pub client_ts: i64,
    pub grant: GraceGrant,
}

/// Recipient's own effective grace policy for this conversation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecipientPolicy {
    pub x_s: u32,
    pub y_max: u32,
}

/// Grant check: anchor's grant within the recipient's policy and hard maxima.
pub fn check_grant(anchor: &AnchorInfo, policy: &RecipientPolicy) -> Result<(), VerifyError> {
    let g = &anchor.grant;
    if g.check_structure().is_err() {
        return Err(VerifyError::Grace("grant malformed"));
    }
    if g.x_s > policy.x_s.min(GRACE_X_HARD_MAX) || g.y_max > policy.y_max.min(GRACE_Y_HARD_MAX) {
        return Err(VerifyError::Grace("grant exceeds recipient policy"));
    }
    Ok(())
}

/// Verify one grace message's link in the chain (§5.6.3): grant, binding to
/// the anchor, index, `prev_digest`, time window, GK signature, text-only
/// and size. `prev_digest_expected` is the anchor digest for index 1 and
/// the previous grace digest otherwise. Returns this message's digest.
pub fn check_grace_link(
    anchor: &AnchorInfo,
    policy: &RecipientPolicy,
    expected_index: u32,
    prev_digest_expected: &Sha256Hash,
    msg: &GracePayload,
    gk_sig: &[u8],
) -> Result<Sha256Hash, VerifyError> {
    check_grant(anchor, policy)?;
    let g = &anchor.grant;
    if msg.validate().is_err() {
        return Err(VerifyError::Grace("payload malformed"));
    }
    if msg.anchor_assertion_id != anchor.assertion_id
        || msg.actor_id != anchor.actor_id
        || msg.credential_id != anchor.credential_id
    {
        return Err(VerifyError::Grace("not bound to this anchor"));
    }
    if msg.target.kind != TargetType::Conversation || msg.target.id != anchor.conversation_id {
        return Err(VerifyError::Grace("conversation mismatch"));
    }
    if msg.grace_index != expected_index {
        return Err(VerifyError::Grace("grace_index out of order"));
    }
    if msg.grace_index == 0 || msg.grace_index > g.y_max {
        return Err(VerifyError::Grace("grace_index exceeds y_max"));
    }
    match Sha256Hash::parse(&msg.prev_digest) {
        Ok(d) if &d == prev_digest_expected => {}
        _ => return Err(VerifyError::Grace("prev_digest does not link")),
    }
    let dt = msg.client_ts - anchor.client_ts;
    if dt < 0 || dt > i64::from(g.x_s) * 1000 {
        return Err(VerifyError::Grace("client_ts outside x_s window"));
    }
    let gk = b64url_decode(&g.gk_pub)
        .ok()
        .and_then(|d| sig::public_key_from_spki(&d).ok())
        .ok_or(VerifyError::Grace("gk_pub invalid"))?;
    verify_grace_assertion(&gk, msg, gk_sig).map_err(|_| VerifyError::Grace("GK signature"))
}

/// Grace content rules: sealed size ≤ 4 KB and text only.
pub fn check_grace_content(c: &[u8], opened: &Opened) -> Result<(), VerifyError> {
    if c.len() > GRACE_MAX_SEALED_LEN {
        return Err(VerifyError::Grace("sealed content over 4 KB"));
    }
    if opened.kind != BodyKind::Text {
        return Err(VerifyError::Grace("grace content must be text"));
    }
    Ok(())
}
