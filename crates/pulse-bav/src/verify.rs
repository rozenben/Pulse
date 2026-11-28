//! Challenge issuance and the ordered VerifyAndConsume checklist
//! (DESIGN §4.6 merged with §11.2; digest §4.2).
//!
//! Order: 1 schema · 2 session/actor · 3 credential · 4 payload
//! reconstruction · 5 challenge (GETDEL) · 6 freshness · 7 signature ·
//! 8 counter · 9 idempotency · 10 persist · 11 token + next challenge.
//! Any failure returns a typed error, emits an `assertion.rejected` audit
//! event and writes no assertion row (D-17, INV-43).

use std::str::FromStr;
use std::sync::Arc;

use pulse_core::cose;
use pulse_core::digest::verify_native_assertion;
use pulse_core::encoding::{b64url_decode, b64url_encode, Sha256Hash};
use pulse_core::envelope::{Envelope, Format, ParsedEnvelope};
use pulse_core::ids::{parse_client_action_id, IdKind, PulseId};
use pulse_core::jcs;
use pulse_core::payload::{ActionPayload, AssertionKind, BatchItem, BatchPayload, SignedPayload};
use pulse_core::receipt::{sign_receipt, ReceiptInput};
use pulse_core::types::{ActionType, MgmtType, Target};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::db::{AssertionCommon, AssertionRow, CredInfo, CredStatus};
use crate::error::{BavError, BavResult, Code};
use crate::redis_store::ChallengeRecord;
use crate::token::{self, Claims};
use crate::App;

/// Audit stream (Go `events.StreamAudit`).
pub const STREAM_AUDIT: &str = "pulse.audit";
/// Security stream (Go `events.StreamSecurity`).
pub const STREAM_SECURITY: &str = "pulse.security";

// ---------------------------------------------------------------- requests

/// `POST /internal/v1/challenges`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChallengeRequest {
    pub user_id: String,
    pub credential_id: String,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
    pub action_type: String,
    #[serde(default)]
    pub count: Option<u32>,
}

/// One issued challenge.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChallengeOut {
    pub challenge_id: String,
    pub challenge: String,
    pub action_type: String,
    pub expires_at: i64,
}

/// One expected batch item (server-side view).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectedItem {
    pub action_type: String,
    pub target: Target,
    pub content_hash: String,
}

/// What the domain service itself derived from the request (§8.4 step 3):
/// the action type comes from the endpoint, target from the route/body and
/// `content_hash` from the received bytes.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expected {
    pub user_id: String,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
    pub action_type: String,
    #[serde(default)]
    pub target: Option<Target>,
    #[serde(default)]
    pub content_hash: Option<String>,
    /// Present for batch endpoints only.
    #[serde(default)]
    pub items: Option<Vec<ExpectedItem>>,
    /// WebSocket connection of an anchor `message.send` (grace binding).
    #[serde(default)]
    pub ws_connection_id: Option<String>,
}

/// `POST /internal/v1/verify`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyRequest {
    /// The raw envelope JSON exactly as received from the client.
    pub assertion: String,
    pub expected: Expected,
}

// ---------------------------------------------------------------- helpers

pub(crate) fn err(code: Code, detail: impl Into<String>) -> BavError {
    BavError::new(code, detail)
}

fn parse_kind(s: &str) -> BavResult<AssertionKind> {
    if let Ok(a) = ActionType::from_str(s) {
        return Ok(AssertionKind::Action(a));
    }
    if let Ok(m) = MgmtType::from_str(s) {
        return Ok(AssertionKind::Mgmt(m));
    }
    Err(err(
        Code::AssertionMalformed,
        format!("unknown action type {s:?}"),
    ))
}

pub(crate) fn parse_id(s: &str, kind: IdKind, what: &str) -> BavResult<Uuid> {
    PulseId::parse_kind(s, kind)
        .map(|p| p.uuid)
        .map_err(|_| err(Code::AssertionMalformed, format!("bad {what}")))
}

pub(crate) fn wire(kind: IdKind, u: Uuid) -> String {
    PulseId { kind, uuid: u }.to_wire()
}

pub(crate) fn new_id(kind: IdKind, now_ms: i64) -> PulseId {
    let mut r = [0u8; 10];
    OsRng.fill_bytes(&mut r);
    PulseId::from_parts(kind, now_ms.max(0) as u64, r)
}

/// Management types that grant authority: `ACTIVE` only (INV-11, §6.6).
fn is_granting(m: MgmtType) -> bool {
    use MgmtType::*;
    matches!(
        m,
        DeviceLink
            | PrimaryTransfer
            | PrimarySponsor
            | DeviceRevoke
            | RecoveryAttest
            | ReenrollGrant
            | Unfreeze
            | HandleChange
            | RecoveryContactsSet
            | StrictModeSet
    )
}

/// Role rules (§6.5).
fn role_allows(role: &str, m: MgmtType) -> bool {
    use MgmtType::*;
    match m {
        DeviceLink | PrimaryTransfer | HandleChange | RecoveryContactsSet | StrictModeSet => {
            role == "PRIMARY"
        }
        PrimarySponsor => role == "LINKED",
        _ => true,
    }
}

/// RFC 3339 UTC timestamp with milliseconds (Go `time.Time` JSON).
pub fn rfc3339(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let milli = ms.rem_euclid(1000);
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    // Civil-from-days (H. Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{milli:03}Z",
        sod / 3600,
        (sod / 60) % 60,
        sod % 60
    )
}

impl App {
    /// Publish an event (Go `events.Event` shape). Best effort for audit.
    pub fn publish(
        &self,
        stream: &str,
        typ: &str,
        user_id: Option<&str>,
        data: Value,
    ) -> BavResult<()> {
        let now = self.clock.now_ms();
        let mut e = json!({
            "id": new_id(IdKind::Assertion, now).uuid.hyphenated().to_string(),
            "type": typ,
            "time": rfc3339(now),
            "data": data,
        });
        if let Some(u) = user_id {
            e["user_id"] = Value::String(u.to_string());
        }
        self.redis.xadd(stream, &e.to_string())
    }
}

// ------------------------------------------------------- credential policy

/// Step 3: credential status, role, attestation and account state.
pub(crate) fn check_credential(
    app: &App,
    cred: &CredInfo,
    kind: AssertionKind,
    target: Option<&Target>,
) -> BavResult<()> {
    let mgmt = match kind {
        AssertionKind::Mgmt(m) => Some(m),
        AssertionKind::Action(_) => None,
    };
    if cred.device_revoked {
        return Err(err(Code::CredentialRevoked, "device revoked"));
    }
    match cred.status {
        CredStatus::Pending | CredStatus::Hold => {
            return Err(err(
                Code::CredentialOnHold,
                "credential is not yet approved",
            ))
        }
        CredStatus::Invalidated | CredStatus::Revoked => {
            return Err(err(
                Code::CredentialRevoked,
                format!("credential {}", cred.status.as_str()),
            ))
        }
        CredStatus::Frozen => {
            // A frozen (lost-mode) credential may only sign its own UNFREEZE.
            let own = target.is_some_and(|t| {
                t.id == wire(IdKind::Credential, cred.id)
                    || t.id == wire(IdKind::Device, cred.device_id)
            });
            if !(mgmt == Some(MgmtType::Unfreeze) && own) {
                return Err(err(Code::CredentialRevoked, "credential FROZEN"));
            }
        }
        CredStatus::Probation => {
            if mgmt.is_some_and(is_granting) {
                return Err(err(
                    Code::ProbationRestricted,
                    "not allowed during probation",
                ));
            }
        }
        CredStatus::Active => {}
    }
    if cred.device_lost && mgmt != Some(MgmtType::Unfreeze) {
        return Err(err(Code::CredentialRevoked, "device in lost mode"));
    }
    if let Some(m) = mgmt {
        if !role_allows(&cred.role, m) {
            return Err(err(
                Code::RoleNotPermitted,
                format!("{} cannot sign {m}", cred.role),
            ));
        }
    }
    // Attestation within policy (INV-13).
    if !cred.attestation_verified {
        return Err(err(Code::AttestationRejected, "attestation not verified"));
    }
    if cred.attestation_strength.as_deref() == Some("DEV_TEST_ATTESTED")
        && !app.config.env.is_dev_or_test()
    {
        return Err(err(
            Code::AttestationRejected,
            "dev test attestation not trusted in production",
        ));
    }
    match cred.attested_at_ms {
        Some(at) if app.clock.now_ms() - at <= app.config.params.reattest_ms => {}
        _ => return Err(err(Code::AttestationRejected, "re-attestation required")),
    }
    if cred.account_frozen
        && !matches!(
            mgmt,
            Some(MgmtType::Unfreeze | MgmtType::OnboardingVeto | MgmtType::DeviceRevoke)
        )
    {
        return Err(err(Code::AccountFrozen, "account frozen"));
    }
    Ok(())
}

fn load_cred(
    app: &App,
    cred_id: Uuid,
    user_id: Uuid,
    device_id: Option<Uuid>,
) -> BavResult<Arc<CredInfo>> {
    let cred = app
        .cache
        .get(&app.db, cred_id)?
        .ok_or_else(|| err(Code::CredentialUnknown, "unknown credential"))?;
    if cred.user_id != user_id {
        return Err(err(
            Code::CredentialUnknown,
            "credential belongs to another user",
        ));
    }
    if device_id.is_some_and(|d| d != cred.device_id) {
        return Err(err(
            Code::CredentialUnknown,
            "credential bound to another device",
        ));
    }
    Ok(cred)
}

// ------------------------------------------------------------- challenges

impl App {
    /// IssueChallenge: 1–5 challenges of 32 bytes, TTL 120 s, bound to
    /// `(user, credential, action_type)` (and session/device when given).
    pub fn issue_challenges(&self, req: &ChallengeRequest) -> BavResult<Vec<ChallengeOut>> {
        let r = self.issue_inner(req);
        if let Err(e) = &r {
            let _ = self.publish(
                STREAM_AUDIT,
                "challenge.rejected",
                Some(&req.user_id),
                json!({"code": e.code.as_str(), "credential_id": req.credential_id, "action_type": req.action_type}),
            );
        }
        r
    }

    fn issue_inner(&self, req: &ChallengeRequest) -> BavResult<Vec<ChallengeOut>> {
        let p = &self.config.params;
        let count = req.count.unwrap_or(1);
        if count == 0 || count as usize > p.max_outstanding {
            return Err(err(Code::AssertionMalformed, "count must be 1..=5"));
        }
        let kind = parse_kind(&req.action_type)?;
        if kind == AssertionKind::Action(ActionType::MessageSendGrace) {
            return Err(err(
                Code::AssertionMalformed,
                "MESSAGE_SEND_GRACE uses no challenge",
            ));
        }
        let user = parse_id(&req.user_id, IdKind::User, "user_id")?;
        let cred_id = parse_id(&req.credential_id, IdKind::Credential, "credential_id")?;
        let device = req
            .device_id
            .as_deref()
            .map(|d| parse_id(d, IdKind::Device, "device_id"))
            .transpose()?;
        let cred = load_cred(self, cred_id, user, device)?;
        match cred.status {
            CredStatus::Pending | CredStatus::Hold => {
                return Err(err(
                    Code::CredentialOnHold,
                    "credential is not yet approved",
                ))
            }
            CredStatus::Invalidated | CredStatus::Revoked => {
                return Err(err(Code::CredentialRevoked, "credential not live"))
            }
            CredStatus::Frozen if kind != AssertionKind::Mgmt(MgmtType::Unfreeze) => {
                return Err(err(Code::CredentialRevoked, "credential FROZEN"))
            }
            _ => {}
        }
        if cred.device_revoked {
            return Err(err(Code::CredentialRevoked, "device revoked"));
        }
        // INV-13: the dev test attestation root is never trusted in production.
        if !cred.attestation_verified
            || (cred.attestation_strength.as_deref() == Some("DEV_TEST_ATTESTED")
                && !self.config.env.is_dev_or_test())
        {
            return Err(err(
                Code::AttestationRejected,
                "attestation not trusted by this environment",
            ));
        }
        let now_us = self.clock.now_us();
        let now = now_us.div_euclid(1000);
        let n = self
            .redis
            .count_issuance(&req.credential_id, now, count as u64)?;
        if n > p.issue_per_minute {
            return Err(err(Code::RateLimited, "challenge issuance rate exceeded"));
        }
        let mut recs = Vec::with_capacity(count as usize);
        for i in 0..count {
            let mut c = [0u8; 32];
            OsRng.fill_bytes(&mut c);
            let score = now_us + p.challenge_ttl_ms * 1000 + i as i64;
            recs.push((
                ChallengeRecord {
                    challenge_id: new_id(IdKind::Challenge, now).to_wire(),
                    challenge: b64url_encode(&c),
                    user_id: req.user_id.clone(),
                    credential_id: req.credential_id.clone(),
                    device_id: Some(wire(IdKind::Device, cred.device_id)),
                    session_id: req.session_id.clone(),
                    action_type: kind.as_str().to_string(),
                    issued_at_ms: now,
                    expires_at_ms: now + p.challenge_ttl_ms,
                },
                score,
            ));
        }
        self.redis.store_challenges(
            &req.credential_id,
            &recs,
            now_us,
            p.max_outstanding,
            p.challenge_ttl_ms + p.challenge_tombstone_ms,
        )?;
        Ok(recs
            .into_iter()
            .map(|(r, _)| ChallengeOut {
                challenge_id: r.challenge_id,
                challenge: r.challenge,
                action_type: r.action_type,
                expires_at: r.expires_at_ms,
            })
            .collect())
    }
}

// ------------------------------------------------------------ verification

/// Step 4: rebuild the payload from the server's own view and the client's
/// common fields (and batch nonces / grace grant, which the server cannot
/// derive) and require byte equality of the JCS encoding (INV-4).
fn rebuild(parsed: &ParsedEnvelope, exp: &Expected) -> BavResult<SignedPayload> {
    let kind = parse_kind(&exp.action_type)?;
    let mismatch = |d: &str| err(Code::AssertionPayloadMismatch, d.to_string());
    let rebuilt = match (&parsed.payload, &exp.items) {
        (SignedPayload::Single(p), None) => {
            if p.kind != kind {
                return Err(err(
                    Code::AssertionActionMismatch,
                    "action type differs from endpoint",
                ));
            }
            let target = exp
                .target
                .clone()
                .ok_or_else(|| err(Code::AssertionMalformed, "expected.target required"))?;
            let ch = exp
                .content_hash
                .clone()
                .ok_or_else(|| err(Code::AssertionMalformed, "expected.content_hash required"))?;
            SignedPayload::Single(ActionPayload {
                kind,
                common: p.common.clone(),
                target,
                content_hash: ch,
                grace: p.grace.clone(),
            })
        }
        (SignedPayload::Batch(b), Some(items)) => {
            if AssertionKind::Action(b.action_type()) != kind {
                return Err(err(
                    Code::AssertionActionMismatch,
                    "batch type differs from endpoint",
                ));
            }
            if items.len() != b.actions.len() {
                return Err(mismatch("batch item count differs"));
            }
            let mut actions = Vec::with_capacity(items.len());
            for (it, signed) in items.iter().zip(&b.actions) {
                if it.action_type != signed.action_type.as_str() {
                    return Err(err(
                        Code::AssertionActionMismatch,
                        "batch item type differs",
                    ));
                }
                actions.push(BatchItem {
                    action_type: signed.action_type,
                    target: it.target.clone(),
                    content_hash: it.content_hash.clone(),
                    nonce: signed.nonce.clone(),
                });
            }
            SignedPayload::Batch(BatchPayload {
                common: b.common.clone(),
                actions,
            })
        }
        _ => {
            return Err(err(
                Code::AssertionActionMismatch,
                "single/batch shape differs from endpoint",
            ))
        }
    };
    let a = jcs::canonicalize(&rebuilt.to_value()).map_err(BavError::from)?;
    let b = jcs::canonicalize(&parsed.envelope.signed_payload).map_err(BavError::from)?;
    if a != b {
        return Err(mismatch(
            "signed payload differs from the server reconstruction",
        ));
    }
    Ok(rebuilt)
}

/// The full verification result returned to the caller.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyOutcome {
    /// Stored result (assertion id, digest, receipts, ...).
    pub result: Value,
    /// 5-second verification token bound to the digest (INV-42).
    pub token: String,
    pub next_challenge: Option<ChallengeOut>,
    /// True when an identical retry returned the original result.
    pub replayed: bool,
    /// Grace grant for an anchor, or grace chain status for a grace message.
    pub grace: Value,
}

struct Ctx {
    cred: Arc<CredInfo>,
    kind: String,
}

impl App {
    /// VerifyAndConsume. `caller` is the authenticated caller name (token audience).
    pub fn verify_and_consume(
        &self,
        caller: &str,
        req: &VerifyRequest,
    ) -> BavResult<VerifyOutcome> {
        let mut ctx = None;
        let r = self.verify_inner(caller, req, &mut ctx);
        match &r {
            Ok(o) => {
                let _ = self.publish(
                    STREAM_AUDIT,
                    if o.replayed {
                        "assertion.replayed"
                    } else {
                        "assertion.accepted"
                    },
                    Some(&req.expected.user_id),
                    json!({
                        "assertion_id": o.result["assertion_id"],
                        "action_type": o.result["action_type"],
                        "credential_id": o.result["credential_id"],
                        "digest": o.result["digest"],
                        "batch_size": o.result["batch_size"],
                    }),
                );
            }
            Err(e) => {
                let (cred, kind) = match &ctx {
                    Some(c) => (
                        Some(wire(IdKind::Credential, c.cred.id)),
                        Some(c.kind.clone()),
                    ),
                    None => (None, None),
                };
                let _ = self.publish(
                    STREAM_AUDIT,
                    "assertion.rejected",
                    Some(&req.expected.user_id),
                    json!({
                        "code": e.code.as_str(),
                        "detail": e.detail,
                        "expected_action_type": req.expected.action_type,
                        "credential_id": cred,
                        "signed_type": kind,
                    }),
                );
            }
        }
        r
    }

    fn verify_inner(
        &self,
        caller: &str,
        req: &VerifyRequest,
        ctx_out: &mut Option<Ctx>,
    ) -> BavResult<VerifyOutcome> {
        let p = &self.config.params;
        let exp = &req.expected;
        // 1. Schema and version.
        let parsed = Envelope::parse_json(&req.assertion)
            .map_err(|e| err(Code::AssertionMalformed, e.to_string()))?;
        let common = parsed.payload.common().clone();
        let signed_kind = parse_kind(parsed.payload.bound_type())?;
        // 2. Session: the signed actor is the session user.
        let user = parse_id(&exp.user_id, IdKind::User, "expected.user_id")?;
        if common.actor_id != exp.user_id {
            return Err(err(
                Code::AssertionPayloadMismatch,
                "actor_id differs from session user",
            ));
        }
        // 3. Credential.
        let cred_id = parse_id(&common.credential_id, IdKind::Credential, "credential_id")?;
        let device = exp
            .device_id
            .as_deref()
            .map(|d| parse_id(d, IdKind::Device, "expected.device_id"))
            .transpose()?;
        let cred = load_cred(self, cred_id, user, device)?;
        *ctx_out = Some(Ctx {
            cred: cred.clone(),
            kind: signed_kind.as_str().to_string(),
        });
        let webauthn = parsed.envelope.format == Format::WebAuthn;
        if (cred.kind == "WEBAUTHN") != webauthn {
            return Err(err(
                Code::AssertionMalformed,
                "assertion format does not match the credential kind",
            ));
        }
        let target = match &parsed.payload {
            SignedPayload::Single(sp) => Some(&sp.target),
            SignedPayload::Batch(_) => None,
        };
        check_credential(self, &cred, signed_kind, target)?;
        // 4. Payload reconstruction.
        let rebuilt = rebuild(&parsed, exp)?;
        let digest = pulse_core::digest::assertion_digest(&rebuilt);
        let challenge_uuid = parse_id(&common.challenge_id, IdKind::Challenge, "challenge_id")?;
        // 5. Challenge: atomic single use.
        let now = self.clock.now_ms();
        match self
            .redis
            .consume(&common.challenge_id, p.consumed_ttl_ms)?
        {
            Some(rec) => {
                if rec.challenge != common.challenge
                    || rec.user_id != exp.user_id
                    || rec.credential_id != common.credential_id
                    || (rec.session_id.is_some()
                        && exp.session_id.is_some()
                        && rec.session_id != exp.session_id)
                    || (rec.session_id.is_some() && exp.session_id.is_none())
                {
                    return Err(err(Code::ChallengeUnknown, "challenge bound elsewhere"));
                }
                if rec.action_type != signed_kind.as_str() {
                    return Err(err(
                        Code::AssertionActionMismatch,
                        "challenge bound to another action type",
                    ));
                }
                if now > rec.expires_at_ms {
                    return Err(err(Code::ChallengeExpired, "challenge expired"));
                }
            }
            None => {
                return self.challenge_miss(
                    caller,
                    exp.session_id.as_deref(),
                    &parsed,
                    &rebuilt,
                    &cred,
                    challenge_uuid,
                    digest,
                    now,
                )
            }
        }
        // 6. Freshness.
        if (now - common.client_ts).abs() > p.clock_skew_ms {
            return Err(err(Code::AssertionClockSkew, "client_ts outside ±90 s"));
        }
        let vk = cose::decode_p256(&cred.public_key_cose)
            .map_err(|_| BavError::unavailable("stored key undecodable"))?;
        let sign_count = if webauthn {
            // 7. Signature over authenticatorData ‖ SHA-256(clientDataJSON),
            //    normalized to low-S (D-11).
            let ad = parsed.authenticator_data.as_deref().unwrap_or_default();
            let cdj = parsed.client_data_json.as_deref().unwrap_or_default();
            let msg = [ad, &pulse_core::encoding::sha256(cdj)].concat();
            pulse_core::sig::verify_message_normalizing(&vk, &msg, &parsed.signature)
                .map_err(|_| err(Code::AssertionSignatureInvalid, "signature does not verify"))?;
            // 8. WebAuthn checks: type, challenge = b64url(digest), origin,
            //    rpIdHash, UP and UV.
            let n =
                crate::webauthn::check_assertion(&self.trust.webauthn, ad, cdj, digest.as_bytes())?;
            // 9. signCount strictly increasing (or both zero).
            self.advance_sign_count(&cred, n)?;
            Some(n as i64)
        } else {
            // 7. Signature (native: low-S required).
            verify_native_assertion(&vk, &rebuilt, &parsed.signature)
                .map_err(|_| err(Code::AssertionSignatureInvalid, "signature does not verify"))?;
            // 8. Counter (strictly increasing, atomic CAS).
            let seq = common
                .seq
                .ok_or_else(|| err(Code::AssertionMalformed, "native envelope lacks seq"))?;
            self.advance_seq(&cred, seq)?;
            None
        };
        // 9. Idempotency by (actor, client_action_id).
        let cai = parse_client_action_id(&common.client_action_id).map_err(BavError::from)?;
        if let Some((d, aid)) = self.db.find_idempotency(user, cai)? {
            if d == digest.as_bytes() {
                let result = self
                    .db
                    .result_for_assertion(aid)?
                    .ok_or_else(|| BavError::unavailable("idempotency result missing"))?;
                return self.outcome(caller, exp.session_id.as_deref(), &cred, result, true);
            }
            return Err(err(
                Code::ClientActionIdReused,
                "client_action_id reused with a different payload",
            ));
        }
        // 10. Persist.
        let result = self.persist(
            &parsed,
            &rebuilt,
            &cred,
            challenge_uuid,
            cai,
            digest,
            now,
            sign_count,
        )?;
        // 12. Grace grant (never fails the message).
        let grace = self.anchor_hook(&rebuilt, &cred, exp, &result);
        let mut o = self.outcome(caller, exp.session_id.as_deref(), &cred, result, false)?;
        o.grace = grace;
        Ok(o)
    }
}

impl App {
    /// Step 5, key missing: replay, expiry or unknown (D-7).
    #[allow(clippy::too_many_arguments)]
    fn challenge_miss(
        &self,
        caller: &str,
        session: Option<&str>,
        parsed: &ParsedEnvelope,
        rebuilt: &SignedPayload,
        cred: &CredInfo,
        challenge_id: Uuid,
        digest: Sha256Hash,
        now: i64,
    ) -> BavResult<VerifyOutcome> {
        if let Some(c) = self.db.find_consumed(challenge_id)? {
            if c.digest == digest.as_bytes()
                && c.user_id == cred.user_id
                && c.credential_id == cred.id
            {
                // Identical retry: only honoured for a genuinely signed payload.
                let vk = cose::decode_p256(&cred.public_key_cose)
                    .map_err(|_| BavError::unavailable("stored key undecodable"))?;
                if parsed.envelope.format == Format::WebAuthn {
                    // Same signature and client-data checks as a first
                    // submission (the counter already advanced for it).
                    let ad = parsed.authenticator_data.as_deref().unwrap_or_default();
                    let cdj = parsed.client_data_json.as_deref().unwrap_or_default();
                    let msg = [ad, &pulse_core::encoding::sha256(cdj)].concat();
                    pulse_core::sig::verify_message_normalizing(&vk, &msg, &parsed.signature)
                        .map_err(|_| {
                            err(Code::AssertionSignatureInvalid, "signature does not verify")
                        })?;
                    crate::webauthn::check_assertion(
                        &self.trust.webauthn,
                        ad,
                        cdj,
                        digest.as_bytes(),
                    )?;
                } else {
                    verify_native_assertion(&vk, rebuilt, &parsed.signature).map_err(|_| {
                        err(Code::AssertionSignatureInvalid, "signature does not verify")
                    })?;
                }
                return self.outcome(caller, session, cred, c.result, true);
            }
            return Err(err(
                Code::ChallengeAlreadyUsed,
                "challenge already consumed",
            ));
        }
        if self
            .redis
            .was_burnt(&wire(IdKind::Challenge, challenge_id))?
        {
            return Err(err(
                Code::ChallengeAlreadyUsed,
                "challenge already consumed",
            ));
        }
        // UUIDv7 carries the issuance time: past TTL means expired.
        let issued_ms = challenge_id
            .get_timestamp()
            .map(|t| {
                let (s, n) = t.to_unix();
                s as i64 * 1000 + (n / 1_000_000) as i64
            })
            .unwrap_or(0);
        if issued_ms + self.config.params.challenge_ttl_ms < now {
            return Err(err(Code::ChallengeExpired, "challenge expired"));
        }
        Err(err(Code::ChallengeUnknown, "challenge unknown"))
    }

    /// Step 8: `seq` strictly greater than the last accepted (INV-9). On
    /// regression the credential is flagged and the user notified.
    fn advance_seq(&self, cred: &CredInfo, seq: u64) -> BavResult<()> {
        let key = wire(IdKind::Credential, cred.id);
        let ok = match self.redis.seq_cas(&key, seq, None)? {
            Some(ok) => ok,
            None => {
                let fresh = self
                    .db
                    .load_credential(cred.id)?
                    .ok_or_else(|| err(Code::CredentialUnknown, "unknown credential"))?;
                self.redis
                    .seq_cas(&key, seq, Some(fresh.last_seq.max(0) as u64))?
                    .unwrap_or(false)
            }
        };
        if ok {
            return Ok(());
        }
        let now = self.clock.now_ms();
        self.db.flag_credential(cred.id, now)?;
        self.cache.invalidate(cred.id);
        let _ = self.publish(
            STREAM_SECURITY,
            "credential.counter_regression",
            Some(&wire(IdKind::User, cred.user_id)),
            json!({"credential_id": key, "device_id": wire(IdKind::Device, cred.device_id), "seq": seq}),
        );
        Err(err(
            Code::AssertionCounterRegression,
            "seq did not increase",
        ))
    }

    /// WebAuthn counter (INV-8): `signCount` strictly greater than the stored
    /// value, or both zero (authenticators without a counter). Atomic in
    /// Postgres; a regression flags the credential and notifies the user.
    fn advance_sign_count(&self, cred: &CredInfo, n: u32) -> BavResult<()> {
        if self.db.cas_sign_count(cred.id, i64::from(n))? {
            return Ok(());
        }
        let now = self.clock.now_ms();
        self.db.flag_credential(cred.id, now)?;
        self.cache.invalidate(cred.id);
        let key = wire(IdKind::Credential, cred.id);
        let _ = self.publish(
            STREAM_SECURITY,
            "credential.counter_regression",
            Some(&wire(IdKind::User, cred.user_id)),
            json!({"credential_id": key, "device_id": wire(IdKind::Device, cred.device_id), "sign_count": n}),
        );
        Err(err(
            Code::AssertionCounterRegression,
            "signCount did not increase",
        ))
    }

    /// Step 10: persist one evidence row per item, with receipts.
    #[allow(clippy::too_many_arguments)]
    fn persist(
        &self,
        parsed: &ParsedEnvelope,
        rebuilt: &SignedPayload,
        cred: &CredInfo,
        challenge_id: Uuid,
        client_action_id: Uuid,
        digest: Sha256Hash,
        now: i64,
        sign_count: Option<i64>,
    ) -> BavResult<Value> {
        let aid = new_id(IdKind::Assertion, now);
        let aid_wire = aid.to_wire();
        let items: Vec<(AssertionKind, Target, String)> = match rebuilt {
            SignedPayload::Single(p) => vec![(p.kind, p.target.clone(), p.content_hash.clone())],
            SignedPayload::Batch(b) => b
                .actions
                .iter()
                .map(|i| {
                    (
                        AssertionKind::Action(i.action_type),
                        i.target.clone(),
                        i.content_hash.clone(),
                    )
                })
                .collect(),
        };
        let message = matches!(items[0].0, AssertionKind::Action(ActionType::MessageSend));
        let mut rows = Vec::with_capacity(items.len());
        let mut receipts = Vec::with_capacity(items.len());
        for (i, (kind, target, ch)) in items.iter().enumerate() {
            let content_hash = Sha256Hash::parse(ch).map_err(BavError::from)?;
            let input = ReceiptInput {
                assertion_id: aid_wire.clone(),
                batch_index: i as u32,
                digest,
                content_hash,
                verified_at: now,
            };
            let sig = sign_receipt(&self.keys.receipt, &input).map_err(BavError::from)?;
            receipts.push(json!({
                "batch_index": i,
                "action_type": kind.as_str(),
                "target": target,
                "content_hash": ch,
                "bav_receipt_sig": b64url_encode(&sig),
            }));
            rows.push(AssertionRow {
                batch_index: i as i16,
                action_type: kind.as_str().to_string(),
                is_mgmt: matches!(kind, AssertionKind::Mgmt(_)),
                target_type: target.kind.as_str().to_string(),
                target_id: target.id.clone(),
                content_hash: content_hash.as_bytes().to_vec(),
                receipt_sig: sig,
            });
        }
        let common = rebuilt.common();
        let result = json!({
            "assertion_id": aid_wire,
            "action_type": rebuilt.bound_type(),
            "user_id": common.actor_id,
            "device_id": wire(IdKind::Device, cred.device_id),
            "credential_id": common.credential_id,
            "challenge_id": common.challenge_id,
            "client_action_id": common.client_action_id,
            "digest": digest.to_wire(),
            "batch_size": rows.len(),
            "verified_at": now,
            "receipts": receipts,
        });
        let signed_payload =
            jcs::canonicalize(&parsed.envelope.signed_payload).map_err(BavError::from)?;
        let a = AssertionCommon {
            assertion_id: aid.uuid,
            batch_size: rows.len() as i16,
            user_id: cred.user_id,
            device_id: cred.device_id,
            credential_id: cred.id,
            challenge_id,
            bound_type: rebuilt.bound_type().to_string(),
            digest: digest.as_bytes().to_vec(),
            signed_payload,
            format: match parsed.envelope.format {
                Format::Native => "pulse-native-v1",
                Format::WebAuthn => "webauthn",
            }
            .into(),
            client_action_id,
            client_ts: common.client_ts,
            signature: parsed.signature.clone(),
            authenticator_data: parsed.authenticator_data.clone(),
            client_data_json: parsed.client_data_json.clone(),
            sign_count,
            seq: common.seq.map(|s| s as i64),
            verified_at_ms: now,
            message,
            result: result.clone(),
        };
        self.db.persist(&a, &rows)?;
        Ok(result)
    }

    /// Step 11: mint the verification token and the next challenge.
    fn outcome(
        &self,
        caller: &str,
        session: Option<&str>,
        cred: &CredInfo,
        result: Value,
        replayed: bool,
    ) -> BavResult<VerifyOutcome> {
        let now = self.clock.now_ms();
        let s = |k: &str| result[k].as_str().unwrap_or_default().to_string();
        let claims = Claims {
            v: 1,
            aud: caller.to_string(),
            assertion_id: s("assertion_id"),
            digest: s("digest"),
            user_id: s("user_id"),
            device_id: s("device_id"),
            credential_id: s("credential_id"),
            action_type: s("action_type"),
            batch_size: result["batch_size"].as_u64().unwrap_or(1) as u32,
            iat_ms: now,
            exp_ms: now + self.config.params.vtoken_ttl_ms,
        };
        let token = token::mint(&self.keys.vtoken, &claims);
        // Next challenge for the same (credential, action type); best effort:
        // the write already succeeded, so a failure here is not an error.
        let next = self
            .issue_inner(&ChallengeRequest {
                user_id: claims.user_id.clone(),
                credential_id: claims.credential_id.clone(),
                device_id: Some(wire(IdKind::Device, cred.device_id)),
                session_id: session.map(str::to_string),
                action_type: claims.action_type.clone(),
                count: Some(1),
            })
            .ok()
            .and_then(|mut v| v.pop());
        Ok(VerifyOutcome {
            result,
            token,
            next_challenge: next,
            replayed,
            grace: Value::Null,
        })
    }
}

/// Decode a b64url field (tests and RPC helpers).
pub fn b64(s: &str) -> BavResult<Vec<u8>> {
    b64url_decode(s).map_err(BavError::from)
}
