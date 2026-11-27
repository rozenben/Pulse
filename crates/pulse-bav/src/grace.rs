//! Grace period (DESIGN §5.6): anchor grant checks, per-credential chain
//! state in Redis and the per-message checks for `MESSAGE_SEND_GRACE`.
//!
//! * A grant is evaluated only after the anchor `MESSAGE_SEND` was fully
//!   verified and persisted. A failed grant never fails the message; the
//!   ack reports `grace: null` (INV-22).
//! * Chain state lives in the Redis hash `grace:{credential_id}` with a TTL
//!   (one live chain per credential, INV-23). The window runs from server
//!   acceptance of the anchor and never slides.
//! * Every grace message runs the ordered §5.6.4 checks. Any failure deletes
//!   the chain state (INV-24); the index advances by atomic compare-and-set.

use std::collections::HashMap;
use std::sync::Arc;

use pulse_core::digest::{grace_digest, verify_grace_assertion};
use pulse_core::encoding::{b64url_decode, b64url_encode, Sha256Hash};
use pulse_core::envelope::GraceEnvelope;
use pulse_core::ids::{parse_client_action_id, IdKind};
use pulse_core::jcs;
use pulse_core::payload::{GracePayload, SignedPayload};
use pulse_core::receipt::{sign_receipt, ReceiptInput};
use pulse_core::sig::public_key_from_spki;
use pulse_core::types::{ActionType, Target, TargetType};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::db::{CredInfo, CredStatus, GraceRow};
use crate::error::{BavError, BavResult, Code};
use crate::token::{self, Claims};
use crate::verify::{
    check_credential, err, new_id, parse_id, wire, Expected, VerifyOutcome, STREAM_AUDIT,
};
use crate::App;

/// Sealed content limit for grace messages (INV-21): 4 KB.
pub const GRACE_MAX_SEALED: usize = 4096;
/// Recipient default policy when none is set (§5.6.2): X = 60 s, Y = 5.
pub const DEFAULT_POLICY: (u32, u32) = (60, 5);
/// Real-time slack added to the Redis TTL; the authoritative expiry is the
/// stored `expires_at`, compared against the BAV clock.
const TTL_SLACK_MS: i64 = 5_000;
/// Index of every live chain (kill switch and limit changes).
const LIVE_SET: &str = "grace:live";

fn chain_key(cred_wire: &str) -> String {
    format!("grace:{cred_wire}")
}

/// What the domain service derived for a grace frame.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraceExpected {
    pub user_id: String,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
    pub conversation_id: String,
    /// `sha256:` of the received sealed content bytes.
    pub content_hash: String,
    /// The WebSocket connection the frame arrived on.
    pub ws_connection_id: String,
    /// Length of the received sealed content.
    pub sealed_len: usize,
}

/// `POST /internal/v1/grace/verify`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraceVerifyRequest {
    pub assertion: String,
    pub expected: GraceExpected,
}

/// `POST /internal/v1/grace/end`: end every chain matching all filters.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraceEndRequest {
    #[serde(default)]
    pub credential_id: Option<String>,
    /// Chains whose sender is this user.
    #[serde(default)]
    pub user_id: Option<String>,
    /// Chains whose recipient is this user.
    #[serde(default)]
    pub peer_user_id: Option<String>,
    #[serde(default)]
    pub conversation_id: Option<String>,
    #[serde(default)]
    pub ws_connection_id: Option<String>,
    pub reason: String,
}

/// `POST /internal/v1/grace/limits`: runtime system maximums (kill switch
/// at 0). Values above the configured hard maximums are clamped.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraceLimits {
    pub x_max: u32,
    pub y_max: u32,
}

/// Decoded chain state.
#[derive(Debug, Clone)]
struct Chain {
    anchor: String,
    actor: String,
    conversation: String,
    peer: String,
    gk_pub: String,
    x_s: u32,
    y_max: u32,
    policy_version: u64,
    sender_version: u64,
    expires_at: i64,
    next_index: u32,
    last_digest: String,
    ws_conn: String,
}

impl Chain {
    fn fields(&self) -> Vec<(&'static str, String)> {
        vec![
            ("anchor", self.anchor.clone()),
            ("actor", self.actor.clone()),
            ("conversation", self.conversation.clone()),
            ("peer", self.peer.clone()),
            ("gk_pub", self.gk_pub.clone()),
            ("x_s", self.x_s.to_string()),
            ("y_max", self.y_max.to_string()),
            ("policy_version", self.policy_version.to_string()),
            ("sender_version", self.sender_version.to_string()),
            ("expires_at", self.expires_at.to_string()),
            ("next_index", self.next_index.to_string()),
            ("last_digest", self.last_digest.clone()),
            ("ws_conn", self.ws_conn.clone()),
        ]
    }

    fn from_map(m: &HashMap<String, String>) -> Option<Chain> {
        let s = |k: &str| m.get(k).cloned();
        let n = |k: &str| m.get(k).and_then(|v| v.parse::<i64>().ok());
        Some(Chain {
            anchor: s("anchor")?,
            actor: s("actor")?,
            conversation: s("conversation")?,
            peer: s("peer")?,
            gk_pub: s("gk_pub")?,
            x_s: n("x_s")? as u32,
            y_max: n("y_max")? as u32,
            policy_version: n("policy_version")? as u64,
            sender_version: n("sender_version")? as u64,
            expires_at: n("expires_at")?,
            next_index: n("next_index")? as u32,
            last_digest: s("last_digest")?,
            ws_conn: s("ws_conn")?,
        })
    }
}

/// Credential kinds that may anchor grace: native hardware keys only
/// (never WebAuthn, external FIDO or companion-relayed; §5.6.4).
fn native_kind(kind: &str) -> bool {
    matches!(kind, "IOS_SECURE_ENCLAVE" | "ANDROID_KEYSTORE")
}

/// Status allows anchoring (D-12): ACTIVE, or PROBATION after FIRST / flow A.
fn status_allows_grace(c: &CredInfo) -> bool {
    match c.status {
        CredStatus::Active => true,
        CredStatus::Probation => matches!(c.onboarding_flow.as_deref(), Some("FIRST" | "A")),
        _ => false,
    }
}

impl App {
    /// Effective runtime system maximums: the configured hard maximums,
    /// tightened by the runtime setting (`(0, 0)` is the kill switch).
    pub fn grace_sysmax(&self) -> BavResult<(u32, u32)> {
        let p = &self.config.params;
        let (mut x, mut y) = (p.grace_x_max.min(120), p.grace_y_max.min(10));
        if let Some((rx, ry)) = self.redis.grace_sysmax()? {
            x = x.min(rx);
            y = y.min(ry);
        }
        Ok((x, y))
    }

    /// Set the runtime maximums and end every live chain they no longer
    /// allow (INV-26). Returns the effective values and the number ended.
    pub fn set_grace_limits(&self, l: &GraceLimits) -> BavResult<Value> {
        let p = &self.config.params;
        let (x, y) = (l.x_max.min(p.grace_x_max), l.y_max.min(p.grace_y_max));
        self.redis.set_grace_sysmax(x, y)?;
        let mut ended = 0;
        for key in self.redis.smembers(LIVE_SET)? {
            let m = self.redis.grace_get(&key)?;
            let Some(c) = Chain::from_map(&m) else {
                self.redis.srem(LIVE_SET, &key)?;
                continue;
            };
            let over = x == 0 || y == 0 || c.x_s > x || c.y_max > y;
            if over && self.end_chain_key(&key, "system_limits")? {
                ended += 1;
            }
        }
        Ok(json!({"x_max": x, "y_max": y, "ended": ended}))
    }

    fn end_chain_key(&self, key: &str, reason: &str) -> BavResult<bool> {
        let gone = self.redis.grace_del(key)?;
        let _ = self.redis.srem(LIVE_SET, key);
        if gone {
            let _ = self.publish(
                STREAM_AUDIT,
                "grace.chain_ended",
                None,
                json!({"credential_id": key.trim_start_matches("grace:"), "reason": reason}),
            );
        }
        Ok(gone)
    }

    /// End one credential's chain (revocation, freeze, invalidation, new anchor).
    pub fn end_grace_for_credential(&self, cred_wire: &str, reason: &str) -> BavResult<bool> {
        self.end_chain_key(&chain_key(cred_wire), reason)
    }

    /// End every chain matching all filters of `req`. Returns the ended
    /// chains as `[{credential_id, conversation_id, actor, peer}]`.
    pub fn end_grace(&self, req: &GraceEndRequest) -> BavResult<Value> {
        let keys: Vec<String> = if let Some(c) = &req.credential_id {
            parse_id(c, IdKind::Credential, "credential_id")?;
            vec![chain_key(c)]
        } else if let Some(u) = &req.user_id {
            parse_id(u, IdKind::User, "user_id")?;
            self.redis.smembers(&format!("grace:user:{u}"))?
        } else if let Some(p) = &req.peer_user_id {
            parse_id(p, IdKind::User, "peer_user_id")?;
            self.redis.smembers(&format!("grace:peer:{p}"))?
        } else {
            self.redis.smembers(LIVE_SET)?
        };
        let mut ended = Vec::new();
        for key in keys {
            let m = self.redis.grace_get(&key)?;
            let Some(c) = Chain::from_map(&m) else {
                let _ = self.redis.srem(LIVE_SET, &key);
                continue;
            };
            let ok = req.user_id.as_ref().is_none_or(|u| *u == c.actor)
                && req.peer_user_id.as_ref().is_none_or(|p| *p == c.peer)
                && req
                    .conversation_id
                    .as_ref()
                    .is_none_or(|v| *v == c.conversation)
                && req
                    .ws_connection_id
                    .as_ref()
                    .is_none_or(|w| *w == c.ws_conn);
            if ok && self.end_chain_key(&key, &req.reason)? {
                ended.push(json!({
                    "credential_id": key.trim_start_matches("grace:"),
                    "conversation_id": c.conversation,
                    "user_id": c.actor,
                    "peer_user_id": c.peer,
                    "anchor_assertion_id": c.anchor,
                }));
            }
        }
        Ok(json!({"ended": ended}))
    }

    /// Hook run after an accepted (persisted) `MESSAGE_SEND`. Any accepted
    /// message from the credential ends its previous chain (a new anchor
    /// ends the previous chain, INV-23); a valid grant then starts a new
    /// one. Never fails the message: problems yield `null` (INV-22).
    pub(crate) fn anchor_hook(
        &self,
        rebuilt: &SignedPayload,
        cred: &CredInfo,
        exp: &Expected,
        result: &Value,
    ) -> Value {
        let is_message = match rebuilt {
            SignedPayload::Single(p) => {
                p.kind == pulse_core::payload::AssertionKind::Action(ActionType::MessageSend)
            }
            SignedPayload::Batch(b) => b.action_type() == ActionType::MessageSend,
        };
        if !is_message {
            return Value::Null;
        }
        let cred_wire = wire(IdKind::Credential, cred.id);
        if self
            .end_grace_for_credential(&cred_wire, "new_anchor")
            .is_err()
        {
            // Fail closed: without Redis there is no grace.
            return Value::Null;
        }
        let SignedPayload::Single(p) = rebuilt else {
            return Value::Null; // a batch never anchors grace (INV-28)
        };
        if p.grace.is_none() {
            return Value::Null;
        }
        match self.grant(p, cred, exp, result) {
            Ok(v) => v,
            Err(reason) => {
                let _ = self.publish(
                    STREAM_AUDIT,
                    "grace.grant_refused",
                    Some(&exp.user_id),
                    json!({"assertion_id": result["assertion_id"], "credential_id": cred_wire,
                           "reason": reason}),
                );
                Value::Null
            }
        }
    }

    /// The §5.6.4 grant checks. `Err` carries the refusal reason (audit only).
    fn grant(
        &self,
        p: &pulse_core::payload::ActionPayload,
        cred: &CredInfo,
        exp: &Expected,
        result: &Value,
    ) -> Result<Value, String> {
        let g = p.grace.as_ref().ok_or("no grant")?;
        let be = |e: BavError| format!("{}: {}", e.code.as_str(), e.detail);
        g.check_structure()
            .map_err(|e| format!("malformed grant: {e}"))?;
        let ws = exp
            .ws_connection_id
            .as_deref()
            .filter(|w| !w.is_empty())
            .ok_or("anchor not sent on a WebSocket connection")?;
        if !native_kind(&cred.kind) {
            return Err(format!("credential kind {} cannot anchor grace", cred.kind));
        }
        if !status_allows_grace(cred) {
            return Err(format!(
                "credential status {} cannot anchor grace",
                cred.status.as_str()
            ));
        }
        if p.target.kind != TargetType::Conversation {
            return Err("target is not a conversation".into());
        }
        let conv = parse_id(&p.target.id, IdKind::Conversation, "target").map_err(be)?;
        let info = self
            .db
            .grace_conversation(conv, cred.user_id)
            .map_err(be)?
            .ok_or("unknown conversation")?;
        if !info.direct {
            return Err("conversation is not DIRECT".into());
        }
        if !info.accepted {
            return Err("conversation is a pending message request".into());
        }
        let peer = match (info.actor_member, info.peer) {
            (true, Some(peer)) => peer,
            _ => return Err("not a two-party conversation of the actor".into()),
        };
        if self.db.blocked_either(cred.user_id, peer).map_err(be)? {
            return Err("blocked".into());
        }
        // X_eff / Y_eff: recipient policy (per chat overrides default),
        // sender cap and system maximum (§5.6.2).
        let scope = conv.hyphenated().to_string();
        let recipient = match self.db.grace_policy_row(peer, &scope).map_err(be)? {
            Some(v) => v,
            None => self
                .db
                .grace_policy_row(peer, "default")
                .map_err(be)?
                .unwrap_or(DEFAULT_POLICY),
        };
        let cap = self
            .db
            .grace_policy_row(cred.user_id, "sender_cap")
            .map_err(be)?
            .unwrap_or((120, 10));
        let (sx, sy) = self.grace_sysmax().map_err(be)?;
        let x_eff = recipient.0.min(cap.0).min(sx).min(120);
        let y_eff = recipient.1.min(cap.1).min(sy).min(10);
        if sx == 0 || sy == 0 {
            return Err("kill switch".into());
        }
        if x_eff == 0 || y_eff == 0 {
            return Err("grace is off for this chat".into());
        }
        if g.x_s > x_eff || g.y_max > y_eff {
            return Err(format!(
                "grant x_s={} y_max={} exceeds X_eff={x_eff} Y_eff={y_eff}",
                g.x_s, g.y_max
            ));
        }
        let head = self.db.grace_policy_head(peer).map_err(be)?;
        if g.policy_version != head {
            return Err(format!(
                "policy_version {} is not current ({head})",
                g.policy_version
            ));
        }
        let sender_version = self.db.grace_policy_head(cred.user_id).map_err(be)?;
        let accepted_at = result["verified_at"].as_i64().ok_or("no verified_at")?;
        let expires_at = accepted_at + i64::from(g.x_s) * 1000;
        let anchor = result["assertion_id"]
            .as_str()
            .ok_or("no assertion_id")?
            .to_string();
        let digest = result["digest"].as_str().ok_or("no digest")?.to_string();
        let chain = Chain {
            anchor: anchor.clone(),
            actor: exp.user_id.clone(),
            conversation: p.target.id.clone(),
            peer: wire(IdKind::User, peer),
            gk_pub: g.gk_pub.clone(),
            x_s: g.x_s,
            y_max: g.y_max,
            policy_version: g.policy_version,
            sender_version,
            expires_at,
            next_index: 1,
            last_digest: digest,
            ws_conn: ws.to_string(),
        };
        let key = chain_key(&wire(IdKind::Credential, cred.id));
        let sets = vec![
            LIVE_SET.to_string(),
            format!("grace:user:{}", chain.actor),
            format!("grace:peer:{}", chain.peer),
        ];
        let ttl = (expires_at - self.clock.now_ms()).max(0) + TTL_SLACK_MS;
        self.redis
            .grace_put(&key, &chain.fields(), ttl, &sets)
            .map_err(be)?;
        Ok(json!({
            "anchor_assertion_id": anchor,
            "grace_expires_at": expires_at,
            "x_s": g.x_s,
            "y_max": g.y_max,
            "policy_version": g.policy_version,
        }))
    }
}

impl App {
    /// VerifyGrace: the ordered §5.6.4 per-message checks. Any failure
    /// deletes the sender credential's chain state (INV-24).
    pub fn verify_grace(&self, caller: &str, req: &GraceVerifyRequest) -> BavResult<VerifyOutcome> {
        let mut owned_cred: Option<String> = None;
        let r = self.verify_grace_inner(caller, req, &mut owned_cred);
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
                        "action_type": "MESSAGE_SEND_GRACE",
                        "credential_id": o.result["credential_id"],
                        "digest": o.result["digest"],
                        "anchor_assertion_id": o.result["anchor_assertion_id"],
                        "grace_index": o.result["grace_index"],
                    }),
                );
            }
            Err(e) => {
                // Only a chain the session user owns may be ended by a
                // failed frame (owned_cred is set once that is established).
                let ended = owned_cred
                    .as_deref()
                    .map(|c| {
                        self.end_grace_for_credential(c, e.code.as_str())
                            .unwrap_or(false)
                    })
                    .unwrap_or(false);
                let _ = self.publish(
                    STREAM_AUDIT,
                    "assertion.rejected",
                    Some(&req.expected.user_id),
                    json!({
                        "code": e.code.as_str(),
                        "detail": e.detail,
                        "expected_action_type": "MESSAGE_SEND_GRACE",
                        "credential_id": owned_cred,
                        "chain_ended": ended,
                    }),
                );
            }
        }
        r
    }

    fn verify_grace_inner(
        &self,
        caller: &str,
        req: &GraceVerifyRequest,
        owned_cred: &mut Option<String>,
    ) -> BavResult<VerifyOutcome> {
        let exp = &req.expected;
        let skew = self.config.params.clock_skew_ms;
        let (p, sig) = GraceEnvelope::parse_json(&req.assertion)
            .map_err(|e| err(Code::AssertionMalformed, e.to_string()))?;
        // 1. Session: the signed actor is the session user.
        let user = parse_id(&exp.user_id, IdKind::User, "expected.user_id")?;
        if p.actor_id != exp.user_id {
            return Err(err(
                Code::AssertionPayloadMismatch,
                "actor_id differs from session user",
            ));
        }
        // 2. Credential still eligible: read uncached so that a revocation
        //    or freeze ends the chain at once (INV-26).
        let cred_id = parse_id(&p.credential_id, IdKind::Credential, "credential_id")?;
        let cred = self
            .db
            .load_credential(cred_id)?
            .ok_or_else(|| err(Code::CredentialUnknown, "unknown credential"))?;
        if cred.user_id != user {
            return Err(err(
                Code::CredentialUnknown,
                "credential belongs to another user",
            ));
        }
        *owned_cred = Some(p.credential_id.clone());
        if let Some(d) = exp.device_id.as_deref() {
            if parse_id(d, IdKind::Device, "expected.device_id")? != cred.device_id {
                return Err(err(
                    Code::CredentialUnknown,
                    "credential bound to another device",
                ));
            }
        }
        let cred = Arc::new(cred);
        check_credential(
            self,
            &cred,
            pulse_core::payload::AssertionKind::Action(ActionType::MessageSend),
            None,
        )?;
        if !native_kind(&cred.kind) || !status_allows_grace(&cred) {
            return Err(err(Code::GraceNotActive, "credential cannot use grace"));
        }
        // Idempotency (INV-10): an identical retry returns the original result
        // without touching the chain.
        let cai = parse_client_action_id(&p.client_action_id).map_err(BavError::from)?;
        let claimed = grace_digest(&p);
        if let Some((d, aid)) = self.db.find_idempotency(user, cai)? {
            if d == claimed.as_bytes() {
                if let Some((gk, result)) = self.db.grace_result(aid)? {
                    let vk = public_key_from_spki(&gk)
                        .map_err(|_| BavError::unavailable("stored gk undecodable"))?;
                    verify_grace_assertion(&vk, &p, &sig).map_err(|_| {
                        err(Code::AssertionSignatureInvalid, "signature does not verify")
                    })?;
                    return Ok(self.grace_outcome(caller, result, true));
                }
            }
            return Err(err(Code::ClientActionIdReused, "client_action_id reused"));
        }
        // 3. Chain state exists and matches anchor, actor, credential,
        //    conversation and the anchor's WebSocket connection.
        let key = chain_key(&p.credential_id);
        let chain = Chain::from_map(&self.redis.grace_get(&key)?)
            .ok_or_else(|| err(Code::GraceNotActive, "no live grace chain"))?;
        if chain.anchor != p.anchor_assertion_id
            || chain.actor != exp.user_id
            || chain.conversation != p.target.id
            || chain.conversation != exp.conversation_id
        {
            return Err(err(Code::GraceNotActive, "grace chain does not match"));
        }
        if chain.ws_conn != exp.ws_connection_id {
            return Err(err(
                Code::GraceNotActive,
                "grace frame on another connection",
            ));
        }
        let (sx, sy) = self.grace_sysmax()?;
        if sx == 0 || sy == 0 || chain.x_s > sx || chain.y_max > sy {
            return Err(err(Code::GraceNotActive, "grace disabled by system limits"));
        }
        // 4. Expiry from anchor acceptance (never slides) and client_ts.
        let now = self.clock.now_ms();
        if now > chain.expires_at {
            return Err(err(Code::GraceExpired, "grace window elapsed"));
        }
        if (now - p.client_ts).abs() > skew {
            return Err(err(Code::AssertionClockSkew, "client_ts outside ±90 s"));
        }
        // 5. Index, limit and link.
        if chain.next_index > chain.y_max || p.grace_index > chain.y_max {
            return Err(err(Code::GraceLimitReached, "grace limit reached"));
        }
        if p.grace_index != chain.next_index {
            return Err(err(Code::GraceChainBroken, "unexpected grace_index"));
        }
        if p.prev_digest != chain.last_digest {
            return Err(err(Code::GraceChainBroken, "prev_digest does not link"));
        }
        // 6. Payload rebuilt from the server's own view; size limit.
        if exp.sealed_len > GRACE_MAX_SEALED {
            return Err(err(Code::PayloadTooLarge, "grace content exceeds 4 KB"));
        }
        let rebuilt = GracePayload {
            target: Target {
                kind: TargetType::Conversation,
                id: exp.conversation_id.clone(),
            },
            content_hash: exp.content_hash.clone(),
            ..p.clone()
        };
        let raw: Value = serde_json::from_str::<Value>(&req.assertion)
            .ok()
            .and_then(|v| v.get("signed_payload").cloned())
            .ok_or_else(|| err(Code::AssertionMalformed, "no signed_payload"))?;
        if jcs::canonicalize(&rebuilt.to_value()).map_err(BavError::from)?
            != jcs::canonicalize(&raw).map_err(BavError::from)?
        {
            return Err(err(
                Code::AssertionPayloadMismatch,
                "signed payload differs from the server reconstruction",
            ));
        }
        // 7. GK signature (PULSE-GA-v1 domain, low-S).
        let gk_der = b64url_decode(&chain.gk_pub).map_err(BavError::from)?;
        let gk = public_key_from_spki(&gk_der)
            .map_err(|_| BavError::unavailable("chain gk undecodable"))?;
        let digest = verify_grace_assertion(&gk, &rebuilt, &sig).map_err(|_| {
            err(
                Code::AssertionSignatureInvalid,
                "grace signature does not verify",
            )
        })?;
        // 8. Policy unchanged since the anchor, conversation still eligible,
        //    no block.
        let peer = parse_id(&chain.peer, IdKind::User, "peer")?;
        if self.db.grace_policy_head(peer)? != chain.policy_version
            || self.db.grace_policy_head(user)? != chain.sender_version
        {
            return Err(err(Code::GracePolicyChanged, "grace policy changed"));
        }
        let conv = parse_id(
            &exp.conversation_id,
            IdKind::Conversation,
            "conversation_id",
        )?;
        let info = self
            .db
            .grace_conversation(conv, user)?
            .ok_or_else(|| err(Code::ForbiddenTarget, "unknown conversation"))?;
        if !info.actor_member || info.peer != Some(peer) {
            return Err(err(Code::ForbiddenTarget, "not a member"));
        }
        if !info.direct || !info.accepted {
            return Err(err(Code::GraceNotActive, "conversation no longer eligible"));
        }
        if self.db.blocked_either(user, peer)? {
            return Err(err(Code::ForbiddenTarget, "blocked"));
        }
        // 9. Atomic advance, then persist the evidence row.
        match self.redis.grace_cas(
            &key,
            &chain.anchor,
            &chain.ws_conn,
            p.grace_index,
            &p.prev_digest,
            &digest.to_wire(),
        )? {
            1 => {}
            -1 => return Err(err(Code::GraceNotActive, "grace chain ended")),
            _ => return Err(err(Code::GraceChainBroken, "concurrent grace message")),
        }
        let result =
            self.persist_grace(&p, &rebuilt, &sig, &cred, &chain, cai, digest, &gk_der, now)?;
        Ok(self.grace_outcome(caller, result, false))
    }

    #[allow(clippy::too_many_arguments)]
    fn persist_grace(
        &self,
        p: &GracePayload,
        rebuilt: &GracePayload,
        sig: &[u8],
        cred: &CredInfo,
        chain: &Chain,
        cai: Uuid,
        digest: Sha256Hash,
        gk_der: &[u8],
        now: i64,
    ) -> BavResult<Value> {
        let aid = new_id(IdKind::Assertion, now);
        let aid_wire = aid.to_wire();
        let content_hash = Sha256Hash::parse(&rebuilt.content_hash).map_err(BavError::from)?;
        let receipt = sign_receipt(
            &self.keys.receipt,
            &ReceiptInput {
                assertion_id: aid_wire.clone(),
                batch_index: 0,
                digest,
                content_hash,
                verified_at: now,
            },
        )
        .map_err(BavError::from)?;
        let result = json!({
            "assertion_id": aid_wire,
            "action_type": "MESSAGE_SEND_GRACE",
            "user_id": p.actor_id,
            "device_id": wire(IdKind::Device, cred.device_id),
            "credential_id": p.credential_id,
            "challenge_id": Value::Null,
            "client_action_id": p.client_action_id,
            "digest": digest.to_wire(),
            "batch_size": 1,
            "verified_at": now,
            "anchor_assertion_id": chain.anchor,
            "grace_index": p.grace_index,
            "grace_expires_at": chain.expires_at,
            "y_max": chain.y_max,
            "receipts": [{
                "batch_index": 0,
                "action_type": "MESSAGE_SEND_GRACE",
                "target": rebuilt.target,
                "content_hash": rebuilt.content_hash,
                "bav_receipt_sig": b64url_encode(&receipt),
            }],
        });
        let anchor = parse_id(&chain.anchor, IdKind::Assertion, "anchor_assertion_id")?;
        let raw = jcs::canonicalize(&rebuilt.to_value()).map_err(BavError::from)?;
        self.db.persist_grace(&GraceRow {
            assertion_id: aid.uuid,
            user_id: cred.user_id,
            device_id: cred.device_id,
            credential_id: cred.id,
            target_id: rebuilt.target.id.clone(),
            content_hash: content_hash.as_bytes().to_vec(),
            digest: digest.as_bytes().to_vec(),
            signed_payload: raw,
            client_action_id: cai,
            client_ts: p.client_ts,
            signature: sig.to_vec(),
            verified_at_ms: now,
            receipt_sig: receipt,
            anchor_assertion_id: anchor,
            grace_index: p.grace_index as i16,
            gk_pub: gk_der.to_vec(),
            result: result.clone(),
        })?;
        Ok(result)
    }

    /// Verification token bound to the GA digest (INV-42). Grace messages
    /// carry no challenge, so there is no `next_challenge`.
    fn grace_outcome(&self, caller: &str, result: Value, replayed: bool) -> VerifyOutcome {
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
            action_type: "MESSAGE_SEND_GRACE".into(),
            batch_size: 1,
            iat_ms: now,
            exp_ms: now + self.config.params.vtoken_ttl_ms,
        };
        let token = token::mint(&self.keys.vtoken, &claims);
        let grace = json!({
            "anchor_assertion_id": result["anchor_assertion_id"],
            "grace_index": result["grace_index"],
            "grace_expires_at": result["grace_expires_at"],
            "y_max": result["y_max"],
        });
        VerifyOutcome {
            result,
            token,
            next_challenge: None,
            replayed,
            grace,
        }
    }
}
