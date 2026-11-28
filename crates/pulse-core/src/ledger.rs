//! Device ledger (DESIGN §6.7, INV-20; entry hash D-21).
//!
//! A per-user, append-only, hash-chained log of credential changes. Every
//! entry is a JSON object (the *entry body*) hashed as
//!
//! ```text
//! entry_hash = SHA-256("PULSE-LEDGER-v1" ‖ 0x00 ‖ JCS(entry))
//! prev_hash(1) = sha256:00…00,  prev_hash(n) = entry_hash(n-1)
//! ```
//!
//! The hash chain never breaks (`RECOVERY_RESET` included); the *trust*
//! chain does: `ADD` and `PROMOTE` must be signed by a credential that is
//! live at that point of the ledger, except the genesis `ADD`, which is
//! self-signed through the enrollment binding (one biometric prompt, §6.8).
//! `RECOVERY_RESET` is the only entry that may introduce a credential no
//! existing credential vouched for; it ends every live credential and starts
//! a new chain segment. A server-initiated `REVOKE` may be unsigned, because
//! a revocation can only deny.
//!
//! An entry's signature covers `auth.digest`; `auth_doc` is the signed
//! document (the [`EnrollmentBinding`] or the management assertion payload),
//! so a verifier can check what the signer approved.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::digest::{domain_digest, DOMAIN_ACTION_ASSERTION};
use crate::encoding::{b64url_decode, Sha256Hash};
use crate::enrollment::EnrollmentBinding;
use crate::error::{CoreError, Result};
use crate::ids::{IdKind, PulseId};
use crate::{jcs, sig};

/// Domain separator of the ledger entry hash.
pub const DOMAIN_LEDGER: &[u8] = b"PULSE-LEDGER-v1\x00";
/// Entry format version.
pub const LEDGER_VERSION: u32 = 1;
/// `prev_hash` of the genesis entry.
pub const GENESIS_PREV_HASH: Sha256Hash = Sha256Hash([0u8; 32]);

fn invalid<T>(seq: u64, msg: impl Into<String>) -> Result<T> {
    Err(CoreError::LedgerInvalid(format!(
        "entry {seq}: {}",
        msg.into()
    )))
}

/// Ledger events (§6.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LedgerEvent {
    Add,
    Promote,
    Revoke,
    Invalidate,
    RecoveryReset,
}

/// Credential roles (§6.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Role {
    Primary,
    Linked,
}

/// What an entry signature covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AuthKind {
    /// The §6.8 enrollment binding of the entry's own credential.
    EnrollBinding,
    /// A management assertion (`PULSE-AA-v1` digest) by `signer_credential_id`.
    MgmtAssertion,
}

/// The signed authorization of an entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntryAuth {
    #[serde(rename = "type")]
    pub kind: AuthKind,
    /// `sha256:<hex>` the signature is computed over (prehash).
    pub digest: String,
}

/// The hashed entry body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerEntry {
    pub v: u32,
    pub user_id: String,
    pub seq: u64,
    pub event: LedgerEvent,
    pub credential_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<Role>,
    /// b64url P-256 SPKI of the credential (entries that introduce one).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    /// The device's E2EE identity key, `ed25519:…` (entries that introduce one).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_key: Option<String>,
    pub prev_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_credential_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<EntryAuth>,
    /// Server time of the append, ms since the epoch.
    pub ts: i64,
}

impl LedgerEntry {
    /// Canonical bytes.
    pub fn jcs(&self) -> Vec<u8> {
        let v = serde_json::to_value(self).expect("entry serializes");
        jcs::canonicalize(&v).expect("entry canonicalizes")
    }

    /// `SHA-256("PULSE-LEDGER-v1" ‖ 0x00 ‖ JCS(entry))`.
    pub fn entry_hash(&self) -> Sha256Hash {
        domain_digest(DOMAIN_LEDGER, &self.jcs())
    }
}

/// One served ledger item (`GET /v1/users/{id}/credentials`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerItem {
    pub entry: Value,
    pub entry_hash: String,
    /// b64url DER ECDSA over `entry.auth.digest`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_doc: Option<Value>,
}

/// A chain segment: from genesis or a `RECOVERY_RESET` to the next reset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Segment {
    pub index: u32,
    pub start_seq: u64,
    pub end_seq: u64,
}

/// A credential as derived from the ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerCredential {
    pub credential_id: String,
    pub device_id: Option<String>,
    pub role: Role,
    pub public_key: String,
    pub identity_key: Option<String>,
    pub segment: u32,
    pub added_seq: u64,
    pub added_ts: i64,
    /// Set once revoked, invalidated or ended by a recovery reset.
    pub ended_seq: Option<u64>,
    pub ended_ts: Option<i64>,
    pub ended_by: Option<LedgerEvent>,
}

impl LedgerCredential {
    /// Live (signing-capable per the ledger) at the end of the log.
    pub fn is_live(&self) -> bool {
        self.ended_seq.is_none()
    }
}

/// Result of a successful verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerView {
    pub user_id: String,
    pub length: u64,
    /// `entry_hash` of the last entry.
    pub head: String,
    pub segments: Vec<Segment>,
    pub credentials: Vec<LedgerCredential>,
}

impl LedgerView {
    pub fn credential(&self, id: &str) -> Option<&LedgerCredential> {
        self.credentials.iter().find(|c| c.credential_id == id)
    }
}

/// Management types that may authorize each event.
fn mgmt_allowed(event: LedgerEvent, mgmt: &str) -> bool {
    match event {
        LedgerEvent::Add => matches!(mgmt, "DEVICE_LINK" | "REENROLL_GRANT"),
        LedgerEvent::Promote => matches!(mgmt, "PRIMARY_TRANSFER" | "PRIMARY_SPONSOR"),
        LedgerEvent::Revoke => matches!(
            mgmt,
            "DEVICE_REVOKE" | "PRIMARY_TRANSFER" | "PRIMARY_SPONSOR" | "REENROLL_GRANT"
        ),
        LedgerEvent::Invalidate => matches!(mgmt, "DEVICE_REVOKE" | "REENROLL_GRANT"),
        LedgerEvent::RecoveryReset => false,
    }
}

fn check_id(seq: u64, s: &str, kind: IdKind, what: &str) -> Result<()> {
    PulseId::parse_kind(s, kind)
        .map(|_| ())
        .or_else(|_| invalid(seq, format!("bad {what}")))
}

fn strict_typed<T: serde::de::DeserializeOwned + Serialize>(
    seq: u64,
    raw: &Value,
    what: &str,
) -> Result<T> {
    let typed: T = match serde_json::from_value(raw.clone()) {
        Ok(t) => t,
        Err(e) => return invalid(seq, format!("{what} does not parse: {e}")),
    };
    // Re-serialization must be byte-identical to the served value so that
    // no field can hide from the hash (e.g. `null` vs. absent).
    let re = jcs::canonicalize(&serde_json::to_value(&typed).expect("serializes"))?;
    if re != jcs::canonicalize(raw)? {
        return invalid(seq, format!("{what} is not in canonical typed form"));
    }
    Ok(typed)
}

fn decode_sig(seq: u64, item: &LedgerItem) -> Result<Vec<u8>> {
    match &item.signature {
        Some(s) => b64url_decode(s).or_else(|_| invalid(seq, "signature is not base64url")),
        None => invalid(seq, "signature missing"),
    }
}

fn verify_with_key(seq: u64, public_key: &str, digest: &Sha256Hash, der: &[u8]) -> Result<()> {
    let spki = b64url_decode(public_key).or_else(|_| invalid(seq, "public key encoding"))?;
    let vk = sig::public_key_from_spki(&spki).or_else(|_| invalid(seq, "public key invalid"))?;
    sig::verify_prehash_low_s(&vk, digest.as_bytes(), der)
        .or_else(|_| invalid(seq, "signature does not verify"))
}

/// Verify the self-signed enrollment binding of an entry that introduces
/// its own credential (genesis `ADD`, optionally `RECOVERY_RESET`).
fn verify_enroll_binding(
    seq: u64,
    e: &LedgerEntry,
    item: &LedgerItem,
    auth: &EntryAuth,
) -> Result<()> {
    if e.signer_credential_id.as_deref() != Some(e.credential_id.as_str()) {
        return invalid(seq, "binding-authorized entry must be self-signed");
    }
    let doc = match &item.auth_doc {
        Some(d) => d,
        None => return invalid(seq, "auth_doc (enrollment binding) missing"),
    };
    let binding: EnrollmentBinding = strict_typed(seq, doc, "enrollment binding")?;
    if binding.validate().is_err() {
        return invalid(seq, "enrollment binding is malformed");
    }
    let digest = binding.digest();
    if digest.to_wire() != auth.digest {
        return invalid(seq, "auth.digest does not match the binding");
    }
    let pk = match &e.public_key {
        Some(p) => p,
        None => return invalid(seq, "public_key missing"),
    };
    if &binding.credential_public_key != pk {
        return invalid(seq, "binding is for another key");
    }
    if e.identity_key.as_deref() != Some(binding.e2ee.identity_key.as_str()) {
        return invalid(seq, "identity_key does not match the binding");
    }
    verify_with_key(seq, pk, &digest, &decode_sig(seq, item)?)
}

/// Verify a management-assertion authorization by a live credential.
fn verify_mgmt(
    seq: u64,
    e: &LedgerEntry,
    item: &LedgerItem,
    auth: &EntryAuth,
    creds: &[LedgerCredential],
    used: &mut Vec<(String, bool)>,
) -> Result<String> {
    let signer = match &e.signer_credential_id {
        Some(s) => s,
        None => return invalid(seq, "signer_credential_id missing"),
    };
    let doc = match &item.auth_doc {
        Some(d) => d,
        None => return invalid(seq, "auth_doc (management assertion) missing"),
    };
    let digest = domain_digest(DOMAIN_ACTION_ASSERTION, &jcs::canonicalize(doc)?);
    if digest.to_wire() != auth.digest {
        return invalid(seq, "auth.digest does not match the management assertion");
    }
    let field = |k: &str| doc.get(k).and_then(Value::as_str);
    let mgmt = match field("mgmt_type") {
        Some(m) => m.to_string(),
        None => return invalid(seq, "auth_doc has no mgmt_type"),
    };
    if !mgmt_allowed(e.event, &mgmt) {
        return invalid(seq, format!("{mgmt} cannot authorize {:?}", e.event));
    }
    if field("credential_id") != Some(signer.as_str()) {
        return invalid(seq, "assertion credential_id is not the signer");
    }
    if field("actor_id") != Some(e.user_id.as_str()) {
        return invalid(seq, "assertion actor is not the ledger owner");
    }
    let sc = match creds.iter().find(|c| &c.credential_id == signer) {
        Some(c) if c.is_live() => c,
        Some(_) => return invalid(seq, "signer is no longer live"),
        None => return invalid(seq, "signer is not in this ledger"),
    };
    verify_with_key(seq, &sc.public_key, &digest, &decode_sig(seq, item)?)?;
    bind_mgmt_to_entry(seq, e, doc, &mgmt, signer, creds)?;
    // One approval authorizes one introduction and at most one ending.
    let class = matches!(e.event, LedgerEvent::Add | LedgerEvent::Promote);
    let key = (auth.digest.clone(), class);
    if used.contains(&key) {
        return invalid(seq, "management assertion reused for another entry");
    }
    used.push(key);
    Ok(mgmt)
}

/// Tie the signed management assertion to the exact entry it authorizes
/// (INV-20): the approved key and role for ADD/PROMOTE, the device for a
/// DEVICE_REVOKE and the signer itself for a PRIMARY_TRANSFER revoke.
fn bind_mgmt_to_entry(
    seq: u64,
    e: &LedgerEntry,
    doc: &Value,
    mgmt: &str,
    signer: &str,
    creds: &[LedgerCredential],
) -> Result<()> {
    let target_id = doc
        .get("target")
        .and_then(|t| t.get("id"))
        .and_then(Value::as_str);
    let content_hash = doc.get("content_hash").and_then(Value::as_str);
    let hash_of =
        |v: Value| -> Result<String> { Ok(Sha256Hash::of(&jcs::canonicalize(&v)?).to_wire()) };
    match (e.event, mgmt) {
        (LedgerEvent::Add, "DEVICE_LINK") | (LedgerEvent::Promote, "PRIMARY_TRANSFER") => {
            let pk = match &e.public_key {
                Some(pk) => pk.clone(),
                None => match creds.iter().find(|c| c.credential_id == e.credential_id) {
                    Some(c) => c.public_key.clone(),
                    None => return invalid(seq, "entry key unknown"),
                },
            };
            let spki = match b64url_decode(&pk) {
                Ok(b) => b,
                Err(_) => return invalid(seq, "public_key encoding"),
            };
            let (Some(link), Some(role)) = (target_id, e.role) else {
                return invalid(seq, "approval has no link-session target");
            };
            let expected = hash_of(serde_json::json!({
                "link_session_id": link,
                "kind": "SIGNING",
                "role": serde_json::to_value(role).unwrap(),
                "key_hash": Sha256Hash::of(&spki).to_wire(),
            }))?;
            if content_hash != Some(expected.as_str()) {
                return invalid(seq, "approval does not cover this key and role");
            }
        }
        (LedgerEvent::Revoke | LedgerEvent::Invalidate, "DEVICE_REVOKE") => {
            let Some(dev) = &e.device_id else {
                return invalid(seq, "revoke entry has no device_id");
            };
            if target_id != Some(dev.as_str()) {
                return invalid(seq, "revocation targets another device");
            }
            let expected = hash_of(serde_json::json!({ "device_id": dev }))?;
            if content_hash != Some(expected.as_str()) {
                return invalid(seq, "revocation content_hash mismatch");
            }
        }
        (LedgerEvent::Revoke, "PRIMARY_TRANSFER") if e.credential_id != signer => {
            return invalid(seq, "a transfer may only revoke the outgoing primary");
        }
        _ => {}
    }
    Ok(())
}

fn require_unsigned(seq: u64, e: &LedgerEntry, item: &LedgerItem) -> Result<()> {
    if e.signer_credential_id.is_some() || item.signature.is_some() || item.auth_doc.is_some() {
        return invalid(seq, "unsigned entry carries signature material");
    }
    Ok(())
}

fn new_credential(
    seq: u64,
    e: &LedgerEntry,
    segment: u32,
    creds: &[LedgerCredential],
) -> Result<LedgerCredential> {
    if creds.iter().any(|c| c.credential_id == e.credential_id) {
        return invalid(seq, "credential introduced twice");
    }
    let (Some(pk), Some(role)) = (&e.public_key, e.role) else {
        return invalid(seq, "introducing entry needs public_key and role");
    };
    if let Some(d) = &e.device_id {
        check_id(seq, d, IdKind::Device, "device_id")?;
    }
    Ok(LedgerCredential {
        credential_id: e.credential_id.clone(),
        device_id: e.device_id.clone(),
        role,
        public_key: pk.clone(),
        identity_key: e.identity_key.clone(),
        segment,
        added_seq: e.seq,
        added_ts: e.ts,
        ended_seq: None,
        ended_ts: None,
        ended_by: None,
    })
}

fn end(c: &mut LedgerCredential, e: &LedgerEntry) {
    c.ended_seq = Some(e.seq);
    c.ended_ts = Some(e.ts);
    c.ended_by = Some(e.event);
}

/// Verify a complete ledger, in order, from the genesis entry (INV-20).
pub fn verify_ledger(user_id: &str, items: &[LedgerItem]) -> Result<LedgerView> {
    check_id(0, user_id, IdKind::User, "user_id")?;
    if items.is_empty() {
        return invalid(0, "ledger is empty");
    }
    let mut prev = GENESIS_PREV_HASH;
    let mut last_ts = i64::MIN;
    let mut creds: Vec<LedgerCredential> = Vec::new();
    let mut used: Vec<(String, bool)> = Vec::new();
    let mut segments = vec![Segment {
        index: 0,
        start_seq: 1,
        end_seq: 1,
    }];

    for (i, item) in items.iter().enumerate() {
        let seq = i as u64 + 1;
        let e: LedgerEntry = strict_typed(seq, &item.entry, "entry")?;
        if e.v != LEDGER_VERSION {
            return invalid(seq, "unsupported entry version");
        }
        if e.seq != seq {
            return invalid(seq, format!("sequence gap: found seq {}", e.seq));
        }
        if e.user_id != user_id {
            return invalid(seq, "entry belongs to another user");
        }
        check_id(seq, &e.credential_id, IdKind::Credential, "credential_id")?;
        let computed = e.entry_hash();
        match Sha256Hash::parse(&item.entry_hash) {
            Ok(h) if h == computed => {}
            _ => return invalid(seq, "entry_hash does not match the entry"),
        }
        match Sha256Hash::parse(&e.prev_hash) {
            Ok(h) if h == prev => {}
            _ => return invalid(seq, "prev_hash does not link to the previous entry"),
        }
        if e.ts < last_ts {
            return invalid(seq, "timestamp goes backwards");
        }
        if (e.signer_credential_id.is_some()) != e.auth.is_some() {
            return invalid(seq, "signer and auth must be present together");
        }

        let seg = segments.last().unwrap().index;
        match e.event {
            LedgerEvent::Add if seq == 1 => {
                if e.role != Some(Role::Primary) {
                    return invalid(seq, "genesis must add a PRIMARY");
                }
                match &e.auth {
                    Some(a) if a.kind == AuthKind::EnrollBinding => {
                        verify_enroll_binding(seq, &e, item, a)?
                    }
                    _ => {
                        return invalid(
                            seq,
                            "genesis must be self-signed by its enrollment binding",
                        )
                    }
                }
                creds.push(new_credential(seq, &e, seg, &creds)?);
            }
            LedgerEvent::Add => {
                let c = new_credential(seq, &e, seg, &creds)?;
                match &e.auth {
                    Some(a) if a.kind == AuthKind::MgmtAssertion => {
                        verify_mgmt(seq, &e, item, a, &creds, &mut used)?;
                    }
                    _ => return invalid(seq, "ADD must be signed by an existing credential"),
                }
                creds.push(c);
            }
            LedgerEvent::Promote => {
                if seq == 1 {
                    return invalid(seq, "ledger must start with ADD");
                }
                if e.role != Some(Role::Primary) {
                    return invalid(seq, "PROMOTE must carry role PRIMARY");
                }
                let mgmt = match &e.auth {
                    Some(a) if a.kind == AuthKind::MgmtAssertion => {
                        verify_mgmt(seq, &e, item, a, &creds, &mut used)?
                    }
                    _ => return invalid(seq, "PROMOTE must be signed by an existing credential"),
                };
                let signer = e.signer_credential_id.clone().unwrap();
                let signer_role = creds
                    .iter()
                    .find(|c| c.credential_id == signer)
                    .map(|c| c.role);
                let ok_role = match mgmt.as_str() {
                    "PRIMARY_TRANSFER" => signer_role == Some(Role::Primary),
                    _ => signer_role == Some(Role::Linked),
                };
                if !ok_role {
                    return invalid(
                        seq,
                        format!("{mgmt} signed by a credential of the wrong role"),
                    );
                }
                if signer == e.credential_id {
                    return invalid(seq, "a credential cannot promote itself");
                }
                for c in creds
                    .iter_mut()
                    .filter(|c| c.is_live() && c.role == Role::Primary)
                {
                    c.role = Role::Linked; // demoted; a REVOKE may follow
                }
                if let Some(c) = creds
                    .iter_mut()
                    .find(|c| c.credential_id == e.credential_id)
                {
                    if !c.is_live() {
                        return invalid(seq, "cannot promote an ended credential");
                    }
                    if e.public_key.as_ref().is_some_and(|pk| pk != &c.public_key) {
                        return invalid(seq, "PROMOTE changes the credential key");
                    }
                    c.role = Role::Primary;
                } else {
                    creds.push(new_credential(seq, &e, seg, &creds)?);
                }
            }
            LedgerEvent::Revoke | LedgerEvent::Invalidate => {
                if seq == 1 {
                    return invalid(seq, "ledger must start with ADD");
                }
                if e.public_key.is_some() || e.identity_key.is_some() {
                    return invalid(seq, "terminal entries carry no keys");
                }
                match &e.auth {
                    Some(a) if a.kind == AuthKind::MgmtAssertion => {
                        verify_mgmt(seq, &e, item, a, &creds, &mut used)?;
                    }
                    Some(_) => return invalid(seq, "terminal entry has the wrong auth kind"),
                    None if e.event == LedgerEvent::Revoke => require_unsigned(seq, &e, item)?,
                    None => return invalid(seq, "INVALIDATE must be signed"),
                }
                match creds
                    .iter_mut()
                    .find(|c| c.credential_id == e.credential_id)
                {
                    Some(c) if c.is_live() => end(c, &e),
                    Some(_) => return invalid(seq, "credential already ended"),
                    None => return invalid(seq, "unknown credential"),
                }
            }
            LedgerEvent::RecoveryReset => {
                if seq == 1 {
                    return invalid(seq, "ledger must start with ADD");
                }
                if e.role != Some(Role::Primary) {
                    return invalid(seq, "RECOVERY_RESET must introduce a PRIMARY");
                }
                match &e.auth {
                    Some(a) if a.kind == AuthKind::EnrollBinding => {
                        verify_enroll_binding(seq, &e, item, a)?
                    }
                    Some(_) => return invalid(seq, "RECOVERY_RESET has the wrong auth kind"),
                    None => require_unsigned(seq, &e, item)?,
                }
                for c in creds.iter_mut().filter(|c| c.is_live()) {
                    end(c, &e);
                }
                segments.last_mut().unwrap().end_seq = seq - 1;
                segments.push(Segment {
                    index: seg + 1,
                    start_seq: seq,
                    end_seq: seq,
                });
                let c = new_credential(seq, &e, seg + 1, &creds)?;
                creds.push(c);
            }
        }
        segments.last_mut().unwrap().end_seq = seq;
        prev = computed;
        last_ts = e.ts;
    }

    Ok(LedgerView {
        user_id: user_id.to_string(),
        length: items.len() as u64,
        head: prev.to_wire(),
        segments,
        credentials: creds,
    })
}

/// Verify a `GET /v1/users/{id}/credentials` response: the ledger verifies
/// end to end and every listed credential key and role agrees with it, and
/// no credential the ledger has ended is listed as live.
pub fn verify_credentials_response(resp: &Value) -> Result<LedgerView> {
    let bad = |m: &str| {
        Err(CoreError::LedgerInvalid(format!(
            "credentials response: {m}"
        )))
    };
    let Some(user_id) = resp.get("user_id").and_then(Value::as_str) else {
        return bad("user_id missing");
    };
    let items: Vec<LedgerItem> = match resp.get("ledger").cloned().map(serde_json::from_value) {
        Some(Ok(v)) => v,
        _ => return bad("ledger missing or malformed"),
    };
    let view = verify_ledger(user_id, &items)?;
    let listed = resp
        .get("credentials")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for c in &listed {
        let f = |k: &str| c.get(k).and_then(Value::as_str);
        let Some(id) = f("credential_id") else {
            return bad("credential without id");
        };
        let Some(lc) = view.credential(id) else {
            return bad(&format!("{id} is not in the ledger"));
        };
        if f("public_key") != Some(lc.public_key.as_str()) {
            return bad(&format!("{id} key differs from the ledger"));
        }
        // Roles are compared for live credentials only: an ended credential
        // keeps the role it had in the database (e.g. a revoked old primary).
        let role = serde_json::to_value(lc.role).unwrap();
        if lc.is_live() && c.get("role") != Some(&role) {
            return bad(&format!("{id} role differs from the ledger"));
        }
        let live_status = matches!(f("status"), Some("PROBATION" | "ACTIVE" | "FROZEN"));
        if live_status && !lc.is_live() {
            return bad(&format!("{id} is listed live but ended in the ledger"));
        }
    }
    Ok(view)
}

#[cfg(test)]
mod tests;

/// Pinning check: `new` must extend `pinned` (append-only, same history).
/// A server that shows a different key, identity key, device or start for
/// a credential it showed before, "un-revokes" a credential, or shortens
/// the log fails (`LEDGER_FORK`). Shared by the native client and WASM.
pub fn check_extends(pinned: &LedgerView, new: &LedgerView) -> std::result::Result<(), String> {
    if new.user_id != pinned.user_id {
        return Err("ledger is for another user".into());
    }
    if new.length < pinned.length {
        return Err(format!(
            "ledger shrank from {} to {} entries",
            pinned.length, new.length
        ));
    }
    if new.length == pinned.length && new.head != pinned.head {
        return Err("same length, different head".into());
    }
    for p in &pinned.credentials {
        let Some(n) = new.credential(&p.credential_id) else {
            return Err(format!("{} disappeared", p.credential_id));
        };
        if n.public_key != p.public_key
            || n.identity_key != p.identity_key
            || n.device_id != p.device_id
            || n.added_seq != p.added_seq
            || n.added_ts != p.added_ts
            || (n.role != p.role && p.ended_seq.is_some())
        {
            return Err(format!("{} was rewritten", p.credential_id));
        }
        if p.ended_seq.is_some() && (n.ended_seq != p.ended_seq || n.ended_ts != p.ended_ts) {
            return Err(format!("{} end was rewritten", p.credential_id));
        }
    }
    Ok(())
}
