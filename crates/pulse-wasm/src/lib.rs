//! WASM bindings for `pulse-core` (web client, Node smoke test).
//!
//! All structured values cross the boundary as JSON strings and binary values
//! as base64url, so the JS side needs no extra glue. Errors are thrown as
//! `Error("<API_CODE>: <message>")`.

#![forbid(unsafe_code)]

use pulse_core::digest::{assertion_digest, grace_digest};
use pulse_core::encoding::{b64url_decode, b64url_decode_fixed, b64url_encode, Sha256Hash};
use pulse_core::evidence::EvidenceTuple;
use pulse_core::payload::{GracePayload, SignedPayload};
use pulse_core::sealed::{self, BodyKind, SealSecrets};
use pulse_core::{jcs, CoreError};
use serde_json::json;
use wasm_bindgen::prelude::*;

fn err(e: CoreError) -> JsError {
    JsError::new(&format!("{}: {e}", e.api_code()))
}

/// RFC 8785 canonical form of a JSON document.
#[wasm_bindgen(js_name = canonicalize)]
pub fn canonicalize(json: &str) -> Result<String, JsError> {
    let out = jcs::canonicalize_str(json).map_err(err)?;
    Ok(String::from_utf8(out).expect("JCS is UTF-8"))
}

/// `PULSE-AA-v1` digest (`sha256:<hex>`) of a validated signed payload.
#[wasm_bindgen(js_name = assertionDigest)]
pub fn assertion_digest_js(payload_json: &str) -> Result<String, JsError> {
    let p = SignedPayload::parse_json(payload_json).map_err(err)?;
    Ok(assertion_digest(&p).to_wire())
}

/// Raw 32-byte AA digest as base64url (the WebAuthn challenge).
#[wasm_bindgen(js_name = assertionChallenge)]
pub fn assertion_challenge(payload_json: &str) -> Result<String, JsError> {
    let p = SignedPayload::parse_json(payload_json).map_err(err)?;
    Ok(b64url_encode(assertion_digest(&p).as_bytes()))
}

/// `PULSE-GA-v1` digest of a grace payload.
#[wasm_bindgen(js_name = graceDigest)]
pub fn grace_digest_js(payload_json: &str) -> Result<String, JsError> {
    let p = GracePayload::parse_json(payload_json).map_err(err)?;
    Ok(grace_digest(&p).to_wire())
}

/// `sha256:<hex>` of raw bytes (message `content_hash`).
#[wasm_bindgen(js_name = contentHash)]
pub fn content_hash(bytes: &[u8]) -> String {
    Sha256Hash::of(bytes).to_wire()
}

/// Seal `body` (kind `text`|`media`|`control`). `secrets_json` (optional)
/// `{"k_c","r","iv"}` makes the seal deterministic. Returns JSON
/// `{c, content_hash, k_c, r, iv, p, capsule}` (base64url fields).
#[wasm_bindgen]
pub fn seal(
    kind: &str,
    body: &[u8],
    conversation_id: &str,
    sender_credential_id: &str,
    secrets_json: Option<String>,
) -> Result<String, JsError> {
    let p = sealed::pad(BodyKind::parse(kind).map_err(err)?, body).map_err(err)?;
    let secrets = match secrets_json {
        None => SealSecrets::random(),
        Some(j) => {
            let v = jcs::parse_strict(&j).map_err(err)?;
            let f = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
            SealSecrets {
                k_c: b64url_decode_fixed(&f("k_c")).map_err(err)?,
                r: b64url_decode_fixed(&f("r")).map_err(err)?,
                iv: b64url_decode_fixed(&f("iv")).map_err(err)?,
            }
        }
    };
    let s = sealed::seal_with(&p, &secrets, conversation_id, sender_credential_id).map_err(err)?;
    Ok(json!({
        "c": b64url_encode(&s.c),
        "content_hash": s.content_hash.to_wire(),
        "k_c": b64url_encode(&s.secrets.k_c),
        "r": b64url_encode(&s.secrets.r),
        "iv": b64url_encode(&s.secrets.iv),
        "p": b64url_encode(&p),
        "capsule": b64url_encode(&s.capsule().to_bytes()),
    })
    .to_string())
}

/// Open `C` (base64url). Returns JSON `{kind, body_b64, r, content_hash}`.
#[wasm_bindgen]
pub fn open(
    c_b64: &str,
    k_c_b64: &str,
    conversation_id: &str,
    sender_credential_id: &str,
) -> Result<String, JsError> {
    let c = b64url_decode(c_b64).map_err(err)?;
    let k = b64url_decode_fixed(k_c_b64).map_err(err)?;
    let o = sealed::open(&c, &k, conversation_id, sender_credential_id).map_err(err)?;
    Ok(json!({
        "kind": o.kind.as_str(),
        "body_b64": b64url_encode(&o.body),
        "r": b64url_encode(&o.r),
        "content_hash": Sha256Hash::of(&c).to_wire(),
    })
    .to_string())
}

/// Rebuild `C` from an evidence tuple JSON; returns `{c, content_hash}`.
#[wasm_bindgen(js_name = evidenceRebuild)]
pub fn evidence_rebuild(evidence_json: &str) -> Result<String, JsError> {
    let ev = EvidenceTuple::parse_json(evidence_json).map_err(err)?;
    let (c, b) = ev.rebuild().map_err(err)?;
    Ok(json!({"c": b64url_encode(&c), "content_hash": b.content_hash.to_wire()}).to_string())
}
