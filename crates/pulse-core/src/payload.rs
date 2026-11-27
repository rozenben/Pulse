//! Canonical signed payloads (digest §3.2, §3.4, §3.6).
//!
//! Three shapes exist:
//! * [`ActionPayload`] — a single gated action or a management assertion,
//!   optionally carrying a grace grant (anchor);
//! * [`BatchPayload`] — 1–10 frozen items under one signature (§5.4);
//! * [`GracePayload`] — a Grace-Key-signed `MESSAGE_SEND_GRACE` (§5.6.3).
//!
//! The first two are signed under `PULSE-AA-v1`, the last under `PULSE-GA-v1`
//! (see [`crate::digest`]). Every constructor and parser validates; an
//! invalid payload cannot be represented by these types once built.
//! Parsing additionally requires that the canonical form of the typed value is
//! byte-equal to the canonical form of the input (no explicit `null`s, no
//! unknown members, no duplicate names), so the bytes that were signed are
//! exactly the bytes the server rebuilds.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::encoding::{b64url_decode, b64url_decode_fixed, Sha256Hash};
use crate::error::{malformed, CoreError, Result};
use crate::ids::{parse_client_action_id, IdKind, PulseId};
use crate::jcs;
use crate::types::{ActionType, MgmtType, Target, TargetType};

/// Signed payload format version (`"v": 1`).
pub const PAYLOAD_VERSION: u32 = 1;
/// Maximum batch size (§5.4).
pub const MAX_BATCH_ITEMS: usize = 10;
/// Hard system maximum for grace X in seconds (§5.6).
pub const GRACE_X_HARD_MAX: u32 = 120;
/// Hard system maximum for grace Y (§5.6).
pub const GRACE_Y_HARD_MAX: u32 = 10;
/// Largest integer that JCS (IEEE-754 doubles) represents exactly.
pub const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// What a single (non-batch) assertion authorizes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssertionKind {
    /// A gated action (`action_type`).
    Action(ActionType),
    /// A management assertion (`mgmt_type`).
    Mgmt(MgmtType),
}

impl AssertionKind {
    /// Wire string stored in the `action_type` column and bound to challenges.
    pub fn as_str(self) -> &'static str {
        match self {
            AssertionKind::Action(a) => a.as_str(),
            AssertionKind::Mgmt(m) => m.as_str(),
        }
    }
}

/// Grace grant carried by an anchor `MESSAGE_SEND` (§5.6.3). Only its shape is
/// checked at parse time; whether it is *honoured* is a BAV policy decision
/// (an invalid grant is ignored and the message still accepted, INV-22).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraceGrant {
    /// b64url of the Grace Key's P-256 SubjectPublicKeyInfo DER.
    pub gk_pub: String,
    pub x_s: u32,
    pub y_max: u32,
    pub policy_version: u64,
}

impl GraceGrant {
    /// Structural soundness: decodable P-256 key, values within the hard
    /// system maximums, positive policy version. Used by the BAV grant check.
    pub fn check_structure(&self) -> Result<()> {
        let der = b64url_decode(&self.gk_pub)?;
        crate::sig::public_key_from_spki(&der)?;
        if self.x_s == 0 || self.x_s > GRACE_X_HARD_MAX {
            return malformed(format!(
                "grace x_s {} outside 1..={GRACE_X_HARD_MAX}",
                self.x_s
            ));
        }
        if self.y_max == 0 || self.y_max > GRACE_Y_HARD_MAX {
            return malformed(format!(
                "grace y_max {} outside 1..={GRACE_Y_HARD_MAX}",
                self.y_max
            ));
        }
        if self.policy_version == 0 || self.policy_version > MAX_SAFE_INTEGER {
            return malformed("grace policy_version out of range");
        }
        Ok(())
    }
}

/// Fields common to single and batch payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommonFields {
    pub actor_id: String,
    pub credential_id: String,
    pub challenge_id: String,
    /// b64url of the 32-byte challenge.
    pub challenge: String,
    pub client_action_id: String,
    /// Client time, integer ms since the epoch (D-2).
    pub client_ts: i64,
    /// Native monotonic counter; `None` for WebAuthn (D-5).
    pub seq: Option<u64>,
}

impl CommonFields {
    fn validate(&self) -> Result<()> {
        PulseId::parse_kind(&self.actor_id, IdKind::User)?;
        PulseId::parse_kind(&self.credential_id, IdKind::Credential)?;
        PulseId::parse_kind(&self.challenge_id, IdKind::Challenge)?;
        b64url_decode_fixed::<32>(&self.challenge)?;
        parse_client_action_id(&self.client_action_id)?;
        check_ts(self.client_ts)?;
        if let Some(s) = self.seq {
            if s > MAX_SAFE_INTEGER {
                return malformed("seq exceeds 2^53-1");
            }
        }
        Ok(())
    }

    fn write_into(&self, m: &mut Map<String, Value>) {
        m.insert("v".into(), PAYLOAD_VERSION.into());
        m.insert("actor_id".into(), self.actor_id.clone().into());
        m.insert("credential_id".into(), self.credential_id.clone().into());
        m.insert("challenge_id".into(), self.challenge_id.clone().into());
        m.insert("challenge".into(), self.challenge.clone().into());
        m.insert(
            "client_action_id".into(),
            self.client_action_id.clone().into(),
        );
        m.insert("client_ts".into(), self.client_ts.into());
        if let Some(s) = self.seq {
            m.insert("seq".into(), s.into());
        }
    }
}

fn check_ts(ts: i64) -> Result<()> {
    if ts < 0 || ts as u64 > MAX_SAFE_INTEGER {
        return malformed("client_ts out of range");
    }
    Ok(())
}

fn check_hash(s: &str) -> Result<()> {
    Sha256Hash::parse(s).map(|_| ())
}

/// A single gated action or management assertion (§4.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionPayload {
    pub kind: AssertionKind,
    pub common: CommonFields,
    pub target: Target,
    pub content_hash: String,
    pub grace: Option<GraceGrant>,
}

impl ActionPayload {
    /// Construct and validate.
    pub fn new(
        kind: AssertionKind,
        common: CommonFields,
        target: Target,
        content_hash: impl Into<String>,
        grace: Option<GraceGrant>,
    ) -> Result<Self> {
        let p = ActionPayload {
            kind,
            common,
            target,
            content_hash: content_hash.into(),
            grace,
        };
        p.validate()?;
        Ok(p)
    }

    /// Full validation.
    pub fn validate(&self) -> Result<()> {
        self.common.validate()?;
        self.target.validate()?;
        check_hash(&self.content_hash)?;
        match self.kind {
            AssertionKind::Action(ActionType::MessageSendGrace) => {
                return malformed(
                    "MESSAGE_SEND_GRACE is signed by a Grace Key, not as an Action Assertion",
                );
            }
            AssertionKind::Action(a) => {
                if !a.allowed_targets().contains(&self.target.kind) {
                    return malformed(format!(
                        "target type {} not allowed for {a}",
                        self.target.kind
                    ));
                }
            }
            AssertionKind::Mgmt(_) => {}
        }
        if self.grace.is_some() && self.kind != AssertionKind::Action(ActionType::MessageSend) {
            return malformed("a grace grant is only allowed on a single MESSAGE_SEND");
        }
        Ok(())
    }

    /// JSON value of the payload (input to JCS).
    pub fn to_value(&self) -> Value {
        let mut m = Map::new();
        self.common.write_into(&mut m);
        let (k, v) = match self.kind {
            AssertionKind::Action(a) => ("action_type", a.as_str()),
            AssertionKind::Mgmt(t) => ("mgmt_type", t.as_str()),
        };
        m.insert(k.into(), v.into());
        m.insert(
            "target".into(),
            serde_json::to_value(&self.target).expect("target serializes"),
        );
        m.insert("content_hash".into(), self.content_hash.clone().into());
        if let Some(g) = &self.grace {
            m.insert(
                "grace".into(),
                serde_json::to_value(g).expect("grant serializes"),
            );
        }
        Value::Object(m)
    }
}

/// One frozen item of a batch (§5.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchItem {
    pub action_type: ActionType,
    pub target: Target,
    pub content_hash: String,
    /// Per-item UUIDv7.
    pub nonce: String,
}

/// A batch assertion: 1–10 items, one signature (§5.4, D-6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchPayload {
    pub common: CommonFields,
    pub actions: Vec<BatchItem>,
}

impl BatchPayload {
    /// Construct and validate. Rejects 0 or more than 10 items, non-batchable
    /// types, mixed types (the challenge binds one action type, D-22),
    /// duplicate nonces and invalid targets or hashes.
    pub fn new(common: CommonFields, actions: Vec<BatchItem>) -> Result<Self> {
        let b = BatchPayload { common, actions };
        b.validate()?;
        Ok(b)
    }

    /// Full validation.
    pub fn validate(&self) -> Result<()> {
        self.common.validate()?;
        let n = self.actions.len();
        if n == 0 || n > MAX_BATCH_ITEMS {
            return Err(CoreError::InvalidBatch(format!(
                "{n} items; must be 1..={MAX_BATCH_ITEMS}"
            )));
        }
        let first = self.actions[0].action_type;
        let mut nonces = std::collections::HashSet::new();
        for (i, it) in self.actions.iter().enumerate() {
            if !it.action_type.batchable() {
                return Err(CoreError::InvalidBatch(format!(
                    "item {i}: {} is not batchable",
                    it.action_type
                )));
            }
            if it.action_type != first {
                return Err(CoreError::InvalidBatch(format!(
                    "item {i}: mixed action types"
                )));
            }
            if !it.action_type.allowed_targets().contains(&it.target.kind) {
                return Err(CoreError::InvalidBatch(format!(
                    "item {i}: target type {} not allowed",
                    it.target.kind
                )));
            }
            it.target.validate()?;
            check_hash(&it.content_hash)?;
            parse_client_action_id(&it.nonce)?;
            if !nonces.insert(it.nonce.as_str()) {
                return Err(CoreError::InvalidBatch(format!(
                    "item {i}: duplicate nonce"
                )));
            }
        }
        Ok(())
    }

    /// The single action type shared by every item.
    pub fn action_type(&self) -> ActionType {
        self.actions[0].action_type
    }

    /// JSON value of the payload.
    pub fn to_value(&self) -> Value {
        let mut m = Map::new();
        self.common.write_into(&mut m);
        m.insert(
            "actions".into(),
            serde_json::to_value(&self.actions).expect("items serialize"),
        );
        Value::Object(m)
    }
}

/// A Grace-Key-signed follow-up message (§5.6.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GracePayload {
    pub v: u32,
    pub action_type: ActionType,
    pub actor_id: String,
    pub credential_id: String,
    pub target: Target,
    pub content_hash: String,
    pub anchor_assertion_id: String,
    pub grace_index: u32,
    pub prev_digest: String,
    pub client_action_id: String,
    pub client_ts: i64,
}

impl GracePayload {
    /// Validate shape: type `MESSAGE_SEND_GRACE`, conversation target,
    /// `1 <= grace_index <= 10`, canonical ids and hashes.
    pub fn validate(&self) -> Result<()> {
        if self.v != PAYLOAD_VERSION {
            return malformed(format!("unsupported payload version {}", self.v));
        }
        if self.action_type != ActionType::MessageSendGrace {
            return malformed("grace payload must have action_type MESSAGE_SEND_GRACE");
        }
        PulseId::parse_kind(&self.actor_id, IdKind::User)?;
        PulseId::parse_kind(&self.credential_id, IdKind::Credential)?;
        PulseId::parse_kind(&self.anchor_assertion_id, IdKind::Assertion)?;
        if self.target.kind != TargetType::Conversation {
            return malformed("grace target must be a conversation");
        }
        self.target.validate()?;
        check_hash(&self.content_hash)?;
        check_hash(&self.prev_digest)?;
        if self.grace_index == 0 || self.grace_index > GRACE_Y_HARD_MAX {
            return malformed(format!(
                "grace_index {} outside 1..={GRACE_Y_HARD_MAX}",
                self.grace_index
            ));
        }
        parse_client_action_id(&self.client_action_id)?;
        check_ts(self.client_ts)
    }

    /// JSON value of the payload.
    pub fn to_value(&self) -> Value {
        serde_json::to_value(self).expect("grace payload serializes")
    }

    /// Parse and validate untrusted JSON (strict).
    pub fn parse_json(json: &str) -> Result<Self> {
        Self::from_value(&jcs::parse_strict(json)?)
    }

    /// Parse and validate a JSON value; its canonical form must be preserved.
    pub fn from_value(v: &Value) -> Result<Self> {
        let p: GracePayload =
            serde_json::from_value(v.clone()).map_err(|e| CoreError::Malformed(e.to_string()))?;
        p.validate()?;
        ensure_canonical_roundtrip(v, &p.to_value())?;
        Ok(p)
    }
}

/// A payload signed under `PULSE-AA-v1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignedPayload {
    Single(ActionPayload),
    Batch(BatchPayload),
}

impl SignedPayload {
    /// JSON value of the payload.
    pub fn to_value(&self) -> Value {
        match self {
            SignedPayload::Single(p) => p.to_value(),
            SignedPayload::Batch(b) => b.to_value(),
        }
    }

    /// Common fields.
    pub fn common(&self) -> &CommonFields {
        match self {
            SignedPayload::Single(p) => &p.common,
            SignedPayload::Batch(b) => &b.common,
        }
    }

    /// The action or management type the challenge must be bound to.
    pub fn bound_type(&self) -> &'static str {
        match self {
            SignedPayload::Single(p) => p.kind.as_str(),
            SignedPayload::Batch(b) => b.action_type().as_str(),
        }
    }

    /// Parse and validate untrusted JSON (strict).
    pub fn parse_json(json: &str) -> Result<Self> {
        Self::from_value(&jcs::parse_strict(json)?)
    }

    /// Parse and validate a JSON value as an Action Assertion payload.
    pub fn from_value(v: &Value) -> Result<Self> {
        let obj = v
            .as_object()
            .ok_or_else(|| CoreError::Malformed("payload must be an object".into()))?;
        if obj.contains_key("anchor_assertion_id")
            || obj.get("action_type").and_then(Value::as_str)
                == Some(ActionType::MessageSendGrace.as_str())
        {
            return malformed("a grace payload is not an Action Assertion payload");
        }
        let parsed = if obj.contains_key("actions") {
            if obj.contains_key("grace") {
                return Err(CoreError::InvalidBatch(
                    "a batch may not carry a grace object".into(),
                ));
            }
            let raw: RawBatch = serde_json::from_value(v.clone())
                .map_err(|e| CoreError::Malformed(e.to_string()))?;
            check_version(raw.v)?;
            SignedPayload::Batch(BatchPayload::new(raw.common(), raw.actions)?)
        } else {
            let raw: RawSingle = serde_json::from_value(v.clone())
                .map_err(|e| CoreError::Malformed(e.to_string()))?;
            check_version(raw.v)?;
            let kind = match (raw.action_type, raw.mgmt_type) {
                (Some(a), None) => AssertionKind::Action(a),
                (None, Some(m)) => AssertionKind::Mgmt(m),
                _ => return malformed("exactly one of action_type and mgmt_type is required"),
            };
            SignedPayload::Single(ActionPayload::new(
                kind,
                raw.common(),
                raw.target,
                raw.content_hash,
                raw.grace,
            )?)
        };
        ensure_canonical_roundtrip(v, &parsed.to_value())?;
        Ok(parsed)
    }
}

fn check_version(v: u32) -> Result<()> {
    if v != PAYLOAD_VERSION {
        return malformed(format!("unsupported payload version {v}"));
    }
    Ok(())
}

fn ensure_canonical_roundtrip(input: &Value, rebuilt: &Value) -> Result<()> {
    if jcs::canonicalize(input)? != jcs::canonicalize(rebuilt)? {
        return malformed(
            "payload is not in canonical typed form (explicit nulls or non-integer numbers?)",
        );
    }
    Ok(())
}

macro_rules! raw_struct {
    ($name:ident { $($extra:tt)* }) => {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct $name {
            v: u32,
            actor_id: String,
            credential_id: String,
            challenge_id: String,
            challenge: String,
            client_action_id: String,
            client_ts: i64,
            #[serde(default)]
            seq: Option<u64>,
            $($extra)*
        }
        impl $name {
            fn common(&self) -> CommonFields {
                CommonFields {
                    actor_id: self.actor_id.clone(),
                    credential_id: self.credential_id.clone(),
                    challenge_id: self.challenge_id.clone(),
                    challenge: self.challenge.clone(),
                    client_action_id: self.client_action_id.clone(),
                    client_ts: self.client_ts,
                    seq: self.seq,
                }
            }
        }
    };
}

raw_struct!(RawSingle {
    #[serde(default)]
    action_type: Option<ActionType>,
    #[serde(default)]
    mgmt_type: Option<MgmtType>,
    target: Target,
    content_hash: String,
    #[serde(default)]
    grace: Option<GraceGrant>,
});

raw_struct!(RawBatch {
    actions: Vec<BatchItem>,
});
