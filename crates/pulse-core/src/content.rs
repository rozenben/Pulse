//! `content_hash` builders for every action type (digest §3.3).
//!
//! The server recomputes these from the received request body; the client
//! computes the same values before signing. All structured inputs are hashed
//! as `SHA-256(JCS(object))`; E2EE messages hash the raw Sealed Content bytes.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::encoding::Sha256Hash;
use crate::error::{malformed, Result};
use crate::ids::{IdKind, PulseId};
use crate::jcs;

/// A media reference inside post/comment content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaRef {
    pub media_id: String,
    /// `sha256:<hex>` of the blob.
    pub sha256: String,
}

impl MediaRef {
    fn validate(&self) -> Result<()> {
        PulseId::parse_kind(&self.media_id, IdKind::Media)?;
        Sha256Hash::parse(&self.sha256).map(|_| ())
    }
}

/// Call media kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CallMedia {
    Audio,
    Video,
}

fn hash_value(v: &Value) -> Sha256Hash {
    Sha256Hash::of(&jcs::canonicalize(v).expect("built value canonicalizes"))
}

fn media_value(media: &[MediaRef]) -> Result<Value> {
    for m in media {
        m.validate()?;
    }
    Ok(serde_json::to_value(media).expect("media serializes"))
}

fn call_media(media: &[CallMedia]) -> Result<Value> {
    if media.is_empty() {
        return malformed("call media must be non-empty");
    }
    let mut seen = Vec::new();
    for m in media {
        if seen.contains(m) {
            return malformed("duplicate call media");
        }
        seen.push(*m);
    }
    Ok(serde_json::to_value(media).expect("media serializes"))
}

fn call_id(id: &str) -> Result<()> {
    PulseId::parse_kind(id, IdKind::Call).map(|_| ())
}

/// `MESSAGE_SEND` / `MESSAGE_SEND_GRACE`: SHA-256 of the raw Sealed Content.
pub fn message(sealed_content: &[u8]) -> Sha256Hash {
    Sha256Hash::of(sealed_content)
}

/// `POST_CREATE`: `JCS({text, media:[{media_id, sha256}], audience})`.
pub fn post_create(text: &str, media: &[MediaRef], audience: &str) -> Result<Sha256Hash> {
    if audience.is_empty() {
        return malformed("audience required");
    }
    Ok(hash_value(
        &json!({"text": text, "media": media_value(media)?, "audience": audience}),
    ))
}

/// `POST_EDIT`: as `POST_CREATE` plus `base_version`.
pub fn post_edit(
    text: &str,
    media: &[MediaRef],
    audience: &str,
    base_version: u64,
) -> Result<Sha256Hash> {
    if audience.is_empty() {
        return malformed("audience required");
    }
    if base_version == 0 {
        return malformed("base_version starts at 1");
    }
    Ok(hash_value(&json!({
        "text": text, "media": media_value(media)?, "audience": audience, "base_version": base_version
    })))
}

/// `COMMENT_CREATE`: `JCS({text, media})`.
pub fn comment_create(text: &str, media: &[MediaRef]) -> Result<Sha256Hash> {
    Ok(hash_value(
        &json!({"text": text, "media": media_value(media)?}),
    ))
}

/// `REACTION_SET`: `JCS({"reaction": "LIKE"})`, or `{"reaction": null}` to
/// remove (D-8). The storage sentinel `NONE` is not accepted on the wire.
pub fn reaction_set(reaction: Option<&str>) -> Result<Sha256Hash> {
    if let Some(r) = reaction {
        if r.is_empty() || r == "NONE" || !r.bytes().all(|b| b.is_ascii_uppercase() || b == b'_') {
            return malformed(format!("invalid reaction {r:?}"));
        }
    }
    Ok(hash_value(&json!({ "reaction": reaction })))
}

/// `CALL_PLACE` (1:1): `JCS({call_id, kind:"DIRECT", media, offer_hash})`.
pub fn call_place_direct(
    call: &str,
    media: &[CallMedia],
    offer_hash: &Sha256Hash,
) -> Result<Sha256Hash> {
    call_id(call)?;
    Ok(hash_value(&json!({
        "call_id": call, "kind": "DIRECT", "media": call_media(media)?, "offer_hash": offer_hash.to_wire()
    })))
}

/// `CALL_ANSWER` (1:1): `JCS({call_id, place_action_hash, media, answer_hash})`.
pub fn call_answer_direct(
    call: &str,
    place_action_hash: &Sha256Hash,
    media: &[CallMedia],
    answer_hash: &Sha256Hash,
) -> Result<Sha256Hash> {
    call_id(call)?;
    Ok(hash_value(&json!({
        "call_id": call, "place_action_hash": place_action_hash.to_wire(),
        "media": call_media(media)?, "answer_hash": answer_hash.to_wire()
    })))
}

/// `CALL_PLACE` (group): `JCS({call_id, kind:"GROUP", media, mls_epoch, key_fp, offer_hash})`.
pub fn call_place_group(
    call: &str,
    media: &[CallMedia],
    mls_epoch: u64,
    key_fp: &Sha256Hash,
    offer_hash: &Sha256Hash,
) -> Result<Sha256Hash> {
    call_id(call)?;
    Ok(hash_value(&json!({
        "call_id": call, "kind": "GROUP", "media": call_media(media)?, "mls_epoch": mls_epoch,
        "key_fp": key_fp.to_wire(), "offer_hash": offer_hash.to_wire()
    })))
}

/// `CALL_ANSWER` (group):
/// `JCS({call_id, place_action_hash, media, mls_epoch, key_fp, leaf_index, dtls_fingerprint})`.
#[allow(clippy::too_many_arguments)]
pub fn call_answer_group(
    call: &str,
    place_action_hash: &Sha256Hash,
    media: &[CallMedia],
    mls_epoch: u64,
    key_fp: &Sha256Hash,
    leaf_index: u32,
    dtls_fingerprint: &str,
) -> Result<Sha256Hash> {
    call_id(call)?;
    if dtls_fingerprint.is_empty() {
        return malformed("dtls_fingerprint required");
    }
    Ok(hash_value(&json!({
        "call_id": call, "place_action_hash": place_action_hash.to_wire(), "media": call_media(media)?,
        "mls_epoch": mls_epoch, "key_fp": key_fp.to_wire(), "leaf_index": leaf_index,
        "dtls_fingerprint": dtls_fingerprint
    })))
}

/// `CALL_MODIFY`: `JCS(modification)`, e.g. `{"type":"SCREEN_SHARE"}`,
/// `{"add_media":"video"}`, `{"ring":[user_id]}`.
pub fn call_modify(modification: &Value) -> Result<Sha256Hash> {
    if !modification.is_object() {
        return malformed("modification must be an object");
    }
    Ok(Sha256Hash::of(&jcs::canonicalize(modification)?))
}

/// `GRACE_POLICY_SET`: `JCS({conversation_id | "default", x, y, policy_version})`.
/// `conversation_id = None` means the account default.
pub fn grace_policy_set(
    conversation_id: Option<&str>,
    x: u32,
    y: u32,
    policy_version: u64,
) -> Result<Sha256Hash> {
    let cid = match conversation_id {
        Some(c) => {
            PulseId::parse_kind(c, IdKind::Conversation)?;
            c
        }
        None => "default",
    };
    Ok(hash_value(
        &json!({"conversation_id": cid, "x": x, "y": y, "policy_version": policy_version}),
    ))
}
