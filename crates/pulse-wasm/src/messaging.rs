//! Web messaging (M24): the device's Double Ratchet store and the §7.3 /
//! §5.6.3 recipient checks, as pure functions over JSON state.
//!
//! The JS side owns persistence (IndexedDB) and transport; every security
//! decision is made here, in the same crate the BAV and the native client
//! use. Functions that change the ratchet store return the new store; on
//! any failure the caller keeps the old one (all-or-nothing).

use pulse_core::encoding::{b64url_decode, b64url_decode_fixed, b64url_encode, Sha256Hash};
use pulse_core::envelope::{Envelope, Format, GraceEnvelope, ParsedEnvelope};
use pulse_core::evidence::EvidenceTuple;
use pulse_core::ledger::{self, LedgerCredential, LedgerView};
use pulse_core::payload::{GraceGrant, SignedPayload};
use pulse_core::ratchet::{PeerIdentity, PrekeyBundle, RatchetMessage, SessionStore};
use pulse_core::sealed::{BodyKind, Capsule};
use pulse_core::types::{ActionType, TargetType};
use pulse_core::verify::{self, AnchorInfo, LiveWindow, RecipientPolicy};
use pulse_core::{jcs, sig};
use serde::Deserialize;
use serde_json::{json, Value};
use wasm_bindgen::prelude::*;

use crate::err;

fn js(m: impl std::fmt::Display) -> JsError {
    JsError::new(&m.to_string())
}

fn load_store(s: &str) -> Result<SessionStore, JsError> {
    serde_json::from_str(s).map_err(|e| js(format!("E2EE_STORE_INVALID: {e}")))
}

fn load_view(s: &str) -> Result<LedgerView, JsError> {
    serde_json::from_str(s).map_err(|e| js(format!("LEDGER_INVALID: {e}")))
}

fn dump<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_string(v).expect("serializable")
}

/// A fresh ratchet store for this web device (identity seed, credential,
/// signed prekey id and secret from enrollment).
#[wasm_bindgen(js_name = e2eeStoreNew)]
pub fn e2ee_store_new(
    identity_seed_b64: &str,
    credential_id: &str,
    spk_id: u32,
    spk_private_b64: &str,
) -> Result<String, JsError> {
    let id = b64url_decode_fixed::<32>(identity_seed_b64).map_err(err)?;
    let spk = b64url_decode_fixed::<32>(spk_private_b64).map_err(err)?;
    Ok(dump(&SessionStore::new(id, credential_id, spk_id, spk)))
}

/// Generate `n` one-time prekeys: `{store, prekeys}`.
#[wasm_bindgen(js_name = e2eeGenOneTimePrekeys)]
pub fn e2ee_gen_opks(store: &str, n: usize) -> Result<String, JsError> {
    let mut s = load_store(store)?;
    let opks = s.generate_one_time_prekeys(n).map_err(err)?;
    Ok(json!({"store": s, "prekeys": opks}).to_string())
}

/// Strictly parse and fully verify a `GET /v1/users/{id}/credentials`
/// response; returns the `LedgerView` JSON. `pinned` (optional) is the
/// previously accepted view, which the new one must extend.
#[wasm_bindgen(js_name = verifyLedger)]
pub fn verify_ledger(
    response_json: &str,
    user_id: &str,
    pinned: Option<String>,
) -> Result<String, JsError> {
    let v = jcs::parse_strict(response_json).map_err(|e| js(format!("LEDGER_INVALID: {e}")))?;
    let view =
        ledger::verify_credentials_response(&v).map_err(|e| js(format!("LEDGER_INVALID: {e}")))?;
    if view.user_id != user_id {
        return Err(js("LEDGER_INVALID: server returned another user's ledger"));
    }
    if let Some(p) = pinned {
        let p = load_view(&p)?;
        ledger::check_extends(&p, &view).map_err(|e| js(format!("LEDGER_FORK: {e}")))?;
    }
    Ok(dump(&view))
}

/// Whether the store has a session with `peer_credential_id`.
#[wasm_bindgen(js_name = e2eeHasSession)]
pub fn e2ee_has_session(store: &str, peer_credential_id: &str) -> Result<bool, JsError> {
    Ok(load_store(store)?.has_session(peer_credential_id))
}

/// Verify a prekey bundle against its owner's verified ledger view and
/// start a session; returns the new store.
#[wasm_bindgen(js_name = e2eeStartSession)]
pub fn e2ee_start_session(store: &str, bundle_json: &str, view: &str) -> Result<String, JsError> {
    let mut s = load_store(store)?;
    let b = PrekeyBundle::parse_json(bundle_json).map_err(err)?;
    s.start_session(&b, &load_view(view)?).map_err(err)?;
    Ok(dump(&s))
}

/// Encrypt the Key Capsule (from `seal`) for one peer, allowed only for an
/// assertion signed by this device's ASK (`own_spki_b64`, from its own
/// ledger) that covers the capsule. Returns `{store, message}`.
#[wasm_bindgen(js_name = e2eeEncryptCapsule)]
pub fn e2ee_encrypt_capsule(
    store: &str,
    peer_credential_id: &str,
    capsule_b64: &str,
    envelope_json: &str,
    own_spki_b64: &str,
) -> Result<String, JsError> {
    let mut s = load_store(store)?;
    let capsule = Capsule::from_bytes(&b64url_decode(capsule_b64).map_err(err)?).map_err(err)?;
    let env = Envelope::parse_json(envelope_json).map_err(err)?;
    let ask = sig::public_key_from_spki(&b64url_decode(own_spki_b64).map_err(err)?).map_err(err)?;
    let m = s
        .encrypt_capsule(peer_credential_id, &capsule, &env, &ask)
        .map_err(err)?;
    Ok(json!({"store": s, "message": m}).to_string())
}

/// A delivered `message.new` item (routing fields are untrusted hints).
#[derive(Deserialize)]
struct Item {
    message_id: String,
    conversation_id: String,
    sender_user_id: String,
    sender_device_id: String,
    sealed_content: String,
    assertion: Value,
    #[serde(default)]
    bav_receipt_sig: String,
    capsule: Value,
}

struct Drop(&'static str, String);

impl From<verify::VerifyError> for Drop {
    fn from(e: verify::VerifyError) -> Self {
        Drop(e.code(), e.to_string())
    }
}

fn dropped(d: Drop) -> String {
    json!({"ok": false, "code": d.0, "detail": d.1}).to_string()
}

fn live_window(c: &LedgerCredential) -> LiveWindow {
    LiveWindow {
        from_ms: c.added_ts,
        until_ms: c.ended_ts,
    }
}

/// The signing credential from the sender's verified ledger, bound to the
/// routed sender device, with its session identity.
fn sender_credential(
    view: &LedgerView,
    credential_id: &str,
    item: &Item,
) -> Result<(LedgerCredential, PeerIdentity), Drop> {
    if view.user_id != item.sender_user_id {
        return Err(Drop("LEDGER_INVALID", "ledger is not the sender's".into()));
    }
    let cred = view.credential(credential_id).cloned().ok_or_else(|| {
        Drop(
            "CREDENTIAL_NOT_LEDGERED",
            "signing credential is not in the sender's device ledger".into(),
        )
    })?;
    if cred.device_id.as_deref() != Some(item.sender_device_id.as_str()) {
        return Err(Drop(
            "SENDER_MISMATCH",
            "routed sender device is not the credential's device".into(),
        ));
    }
    let peer = PeerIdentity {
        user_id: view.user_id.clone(),
        device_id: cred.device_id.clone(),
        credential_id: cred.credential_id.clone(),
        identity_key: cred
            .identity_key
            .clone()
            .ok_or_else(|| Drop("CREDENTIAL_NOT_LEDGERED", "no ledgered identity key".into()))?,
    };
    Ok((cred, peer))
}

fn decrypt(store: &mut SessionStore, peer: &PeerIdentity, item: &Item) -> Result<Capsule, Drop> {
    let rm: RatchetMessage = serde_json::from_value(item.capsule.clone())
        .map_err(|e| Drop("CAPSULE_MALFORMED", e.to_string()))?;
    store.decrypt_capsule(peer, &rm).map_err(|e| {
        Drop(
            "CAPSULE_SESSION_MISMATCH",
            format!("capsule is not from the signing credential's session: {e}"),
        )
    })
}

fn sealed_bytes(item: &Item) -> Result<Vec<u8>, Drop> {
    b64url_decode(&item.sealed_content)
        .map_err(|_| Drop("SEALED_CONTENT_INVALID", "sealed content encoding".into()))
}

fn evidence(item: &Item, o: &pulse_core::sealed::Opened, k_c: &[u8]) -> EvidenceTuple {
    EvidenceTuple {
        v: 1,
        p: b64url_encode(&o.p),
        r: b64url_encode(&o.r),
        k_c: b64url_encode(k_c),
        ver: o.header.ver,
        commit: b64url_encode(&o.header.commit),
        iv: b64url_encode(&o.header.iv),
        assertion: item.assertion.clone(),
        batch_index: None,
        bav_receipt_sig: (!item.bav_receipt_sig.is_empty()).then(|| item.bav_receipt_sig.clone()),
    }
}

/// Whether a forwarded assertion is a grace envelope (from the signed
/// payload, never from routing hints).
#[wasm_bindgen(js_name = isGraceItem)]
pub fn is_grace_item(item_json: &str) -> bool {
    serde_json::from_str::<Value>(item_json)
        .ok()
        .and_then(|v| {
            v.pointer("/assertion/signed_payload/action_type")
                .and_then(Value::as_str)
                .map(|s| s == "MESSAGE_SEND_GRACE")
        })
        .unwrap_or(false)
}

/// The actor and credential an item claims (for fetching the right ledger
/// before verification). Untrusted until `receiveMessage` passes.
#[wasm_bindgen(js_name = itemSigner)]
pub fn item_signer(item_json: &str) -> Result<String, JsError> {
    let v: Value = serde_json::from_str(item_json).map_err(js)?;
    let p = v
        .pointer("/assertion/signed_payload")
        .cloned()
        .unwrap_or(Value::Null);
    Ok(
        json!({"actor_id": p.get("actor_id"), "credential_id": p.get("credential_id"),
              "anchor_assertion_id": p.get("anchor_assertion_id")})
        .to_string(),
    )
}

/// §7.3 checks 1–5 for one `MESSAGE_SEND` item against the sender's
/// verified ledger view. Returns either
/// `{ok:true, store, text, kind, digest, content_hash, credential_id,
///   client_ts, evidence, evidence_id, grant}` (grant only for a native
/// single assertion, i.e. a possible grace anchor) or
/// `{ok:false, code, detail}` (the item must be dropped and reported).
#[wasm_bindgen(js_name = receiveMessage)]
pub fn receive_message(store: &str, item_json: &str, view: &str) -> Result<String, JsError> {
    let mut s = load_store(store)?;
    let view = load_view(view)?;
    let item: Item = match serde_json::from_str(item_json) {
        Ok(i) => i,
        Err(e) => return Ok(dropped(Drop("ITEM_MALFORMED", e.to_string()))),
    };
    Ok(match verify_single(&mut s, &item, &view) {
        Ok(mut v) => {
            v["ok"] = json!(true);
            v["store"] = serde_json::to_value(&s).expect("store");
            v.to_string()
        }
        Err(d) => dropped(d),
    })
}

fn verify_single(s: &mut SessionStore, item: &Item, view: &LedgerView) -> Result<Value, Drop> {
    let env: ParsedEnvelope = Envelope::parse_json(&item.assertion.to_string())
        .map_err(|e| Drop("ASSERTION_MALFORMED", e.to_string()))?;
    // Check 4 first: it needs no keys.
    verify::check_target(&env.payload, ActionType::MessageSend, &item.conversation_id)?;
    let common = env.payload.common().clone();
    if common.actor_id != item.sender_user_id {
        return Err(Drop(
            "SENDER_MISMATCH",
            "assertion actor is not the routed sender".into(),
        ));
    }
    let (cred, peer) = sender_credential(view, &common.credential_id, item)?;
    // Check 5: the capsule decrypts only on the session bound to the credential.
    let capsule = decrypt(s, &peer, item)?;
    let c = sealed_bytes(item)?;
    let ask = b64url_decode(&cred.public_key)
        .ok()
        .and_then(|d| sig::public_key_from_spki(&d).ok())
        .ok_or_else(|| {
            Drop(
                "CREDENTIAL_NOT_LEDGERED",
                "ledgered public key invalid".into(),
            )
        })?;
    // Checks 1, 2, 3.
    let (opened, digest) = verify::verify_message(
        &c,
        &capsule,
        &env,
        &ask,
        &live_window(&cred),
        &item.conversation_id,
    )?;
    let text = match opened.kind {
        BodyKind::Text => String::from_utf8(opened.body.clone())
            .map_err(|_| Drop("SEALED_CONTENT_INVALID", "text is not UTF-8".into()))?,
        _ => "[attachment]".into(),
    };
    let grant: Option<GraceGrant> = match (&env.envelope.format, &env.payload) {
        (Format::Native, SignedPayload::Single(a)) => a.grace.clone(),
        _ => None,
    };
    Ok(json!({
        "kind": opened.kind.as_str(),
        "text": text,
        "message_id": item.message_id,
        "digest": digest.to_wire(),
        "content_hash": capsule.content_hash.to_wire(),
        "credential_id": cred.credential_id,
        "client_ts": common.client_ts,
        "evidence": evidence(item, &opened, &capsule.k_c),
        "evidence_id": EvidenceTuple::evidence_id(&digest, &capsule.content_hash).to_wire(),
        "grant": grant,
    }))
}

/// Local chain record of a verified anchor (kept by the JS store).
#[derive(Deserialize)]
struct Chain {
    anchor_assertion_id: String,
    conversation_id: String,
    sender_user_id: String,
    sender_credential_id: String,
    anchor_digest: String,
    anchor_client_ts: i64,
    grant: GraceGrant,
    next_index: u32,
    last_digest: String,
    #[serde(default)]
    ended_reason: Option<String>,
}

#[derive(Deserialize)]
struct Policy {
    x: u32,
    y: u32,
}

/// §5.6.3 checks for one `MESSAGE_SEND_GRACE` item. `chain` is the local
/// record of its verified anchor (or null), `policy` this device's own
/// effective incoming policy `{x, y}` for the chat. Returns
/// `{ok:true, store, text, digest, content_hash, grace_index, anchor_assertion_id,
///   client_ts, evidence, evidence_id}` or `{ok:false, code, detail}`.
#[wasm_bindgen(js_name = receiveGrace)]
pub fn receive_grace(
    store: &str,
    item_json: &str,
    view: &str,
    chain: Option<String>,
    policy: &str,
) -> Result<String, JsError> {
    let mut s = load_store(store)?;
    let view = load_view(view)?;
    let policy: Policy = serde_json::from_str(policy).map_err(js)?;
    let item: Item = match serde_json::from_str(item_json) {
        Ok(i) => i,
        Err(e) => return Ok(dropped(Drop("ITEM_MALFORMED", e.to_string()))),
    };
    let chain: Option<Chain> = match chain.as_deref().map(serde_json::from_str).transpose() {
        Ok(c) => c,
        Err(e) => return Err(js(format!("chain record: {e}"))),
    };
    Ok(match verify_grace(&mut s, &item, &view, chain, policy) {
        Ok(mut v) => {
            v["ok"] = json!(true);
            v["store"] = serde_json::to_value(&s).expect("store");
            v.to_string()
        }
        Err(d) => dropped(d),
    })
}

fn verify_grace(
    s: &mut SessionStore,
    item: &Item,
    view: &LedgerView,
    chain: Option<Chain>,
    own: Policy,
) -> Result<Value, Drop> {
    let (payload, gsig) = GraceEnvelope::parse_json(&item.assertion.to_string())
        .map_err(|e| Drop("ASSERTION_MALFORMED", e.to_string()))?;
    if payload.target.kind != TargetType::Conversation || payload.target.id != item.conversation_id
    {
        return Err(Drop(
            "TARGET_MISMATCH",
            "grace target is not this conversation".into(),
        ));
    }
    if payload.actor_id != item.sender_user_id {
        return Err(Drop(
            "SENDER_MISMATCH",
            "assertion actor is not the routed sender".into(),
        ));
    }
    let chain = chain.ok_or_else(|| {
        Drop(
            "GRACE_ANCHOR_MISSING",
            "no verified anchor for this grace message".into(),
        )
    })?;
    if chain.anchor_assertion_id != payload.anchor_assertion_id
        || chain.conversation_id != item.conversation_id
        || chain.sender_user_id != item.sender_user_id
    {
        return Err(Drop("GRACE_ANCHOR_MISSING", "anchor does not match".into()));
    }
    if let Some(r) = &chain.ended_reason {
        return Err(Drop(
            "GRACE_CHAIN_ENDED",
            format!("chain ended locally: {r}"),
        ));
    }
    if own.x == 0 || own.y == 0 {
        return Err(Drop(
            "GRACE_POLICY_EXCEEDED",
            "grace is off for this chat".into(),
        ));
    }
    let anchor = AnchorInfo {
        assertion_id: chain.anchor_assertion_id.clone(),
        digest: Sha256Hash::parse(&chain.anchor_digest)
            .map_err(|_| Drop("GRACE_CHAIN_INVALID", "anchor digest".into()))?,
        actor_id: chain.sender_user_id.clone(),
        credential_id: chain.sender_credential_id.clone(),
        conversation_id: chain.conversation_id.clone(),
        client_ts: chain.anchor_client_ts,
        grant: chain.grant.clone(),
    };
    let policy = RecipientPolicy {
        x_s: own.x,
        y_max: own.y,
    };
    if verify::check_grant(&anchor, &policy).is_err() {
        return Err(Drop(
            "GRACE_POLICY_EXCEEDED",
            "grant is looser than this device's policy".into(),
        ));
    }
    let prev = Sha256Hash::parse(&chain.last_digest)
        .map_err(|_| Drop("GRACE_CHAIN_INVALID", "last digest".into()))?;
    let digest =
        verify::check_grace_link(&anchor, &policy, chain.next_index, &prev, &payload, &gsig)?;
    let (cred, peer) = sender_credential(view, &payload.credential_id, item)?;
    let w = live_window(&cred);
    if payload.client_ts < w.from_ms || w.until_ms.is_some_and(|u| payload.client_ts >= u) {
        return Err(Drop(
            "CREDENTIAL_NOT_LIVE",
            "credential not live at grace client_ts".into(),
        ));
    }
    let capsule = decrypt(s, &peer, item)?;
    let c = sealed_bytes(item)?;
    let signed_hash = Sha256Hash::parse(&payload.content_hash)
        .map_err(|_| Drop("ASSERTION_MALFORMED", "content_hash".into()))?;
    verify::check_content_hash(&c, &capsule, &signed_hash)?;
    let opened = verify::check_open(&c, &capsule, &item.conversation_id, &payload.credential_id)?;
    verify::check_grace_content(&c, &opened)?;
    let text = String::from_utf8(opened.body.clone()).map_err(|_| {
        Drop(
            "GRACE_CHAIN_INVALID",
            "grace content must be UTF-8 text".into(),
        )
    })?;
    Ok(json!({
        "kind": "text",
        "text": text,
        "message_id": item.message_id,
        "digest": digest.to_wire(),
        "content_hash": signed_hash.to_wire(),
        "credential_id": cred.credential_id,
        "client_ts": payload.client_ts,
        "grace_index": payload.grace_index,
        "anchor_assertion_id": payload.anchor_assertion_id,
        "evidence": evidence(item, &opened, &capsule.k_c),
        "evidence_id": EvidenceTuple::evidence_id(&digest, &signed_hash).to_wire(),
    }))
}
