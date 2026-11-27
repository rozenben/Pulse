//! Stable digest/signature vectors for single, batch, management and grace
//! payloads (testvectors/assertions.json) and content-hash vectors
//! (testvectors/content_hashes.json).
//!
//! Regenerate (only when the format intentionally changes):
//! `PULSE_REGEN_VECTORS=1 cargo test -p pulse-core --test vectors`

mod common;

use common::*;
use pulse_core::content::{self, CallMedia, MediaRef};
use pulse_core::digest::{
    assertion_digest, assertion_jcs, domain_digest, grace_digest, grace_jcs, sign_assertion,
    sign_grace, verify_grace_assertion, verify_native_assertion, DOMAIN_ACTION_ASSERTION,
};
use pulse_core::encoding::{b64url_decode, b64url_encode, Sha256Hash};
use pulse_core::ids::IdKind;
use pulse_core::payload::{GracePayload, SignedPayload};
use pulse_core::sig::{
    flip_s, normalize_low_s, public_key_from_spki, public_key_to_spki, verify_prehash_low_s,
};
use serde_json::{json, Value};

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/testvectors");

fn regen() -> bool {
    std::env::var("PULSE_REGEN_VECTORS").is_ok_and(|v| v == "1")
}

fn check_or_write(name: &str, generated: &Value) {
    let path = format!("{DIR}/{name}");
    let text = serde_json::to_string_pretty(generated).unwrap() + "\n";
    if regen() {
        std::fs::write(&path, text).unwrap();
        return;
    }
    let on_disk =
        std::fs::read_to_string(&path).unwrap_or_else(|_| panic!("{path} missing; regenerate"));
    let disk: Value = serde_json::from_str(&on_disk).unwrap();
    assert_eq!(
        &disk, generated,
        "{name} drifted from the generated vectors"
    );
}

fn assertion_vector(name: &str, p: &SignedPayload) -> Value {
    let sk = ask();
    let sig = sign_assertion(&sk, p);
    json!({
        "name": name,
        "domain": "PULSE-AA-v1",
        "payload": p.to_value(),
        "jcs": String::from_utf8(assertion_jcs(p)).unwrap(),
        "digest": assertion_digest(p).to_wire(),
        "public_key_spki": b64url_encode(&public_key_to_spki(sk.verifying_key())),
        "signature": b64url_encode(&sig),
        "signature_high_s": b64url_encode(&flip_s(&sig).unwrap()),
    })
}

fn grace_vector(name: &str, p: &GracePayload) -> Value {
    let k = gk();
    let sig = sign_grace(&k, p);
    json!({
        "name": name,
        "domain": "PULSE-GA-v1",
        "payload": p.to_value(),
        "jcs": String::from_utf8(grace_jcs(p)).unwrap(),
        "digest": grace_digest(p).to_wire(),
        "public_key_spki": b64url_encode(&public_key_to_spki(k.verifying_key())),
        "signature": b64url_encode(&sig),
        "signature_high_s": b64url_encode(&flip_s(&sig).unwrap()),
    })
}

fn generate_assertions() -> Value {
    let anchor = message_anchor();
    let g1 = grace_message(1, &assertion_digest(&anchor));
    let g2 = grace_message(2, &grace_digest(&g1));
    json!({
        "description": "Pulse Action Assertion vectors. digest = SHA-256(domain || 0x00 || jcs). Signatures are deterministic (RFC 6979) low-S DER, base64url; signature_high_s is the (r, n-s) twin that native verification must reject.",
        "vectors": [
            assertion_vector("single-comment-native", &comment_single()),
            assertion_vector("single-message-anchor-with-grace", &anchor),
            assertion_vector("single-post-webauthn-shape-no-seq", &webauthn_post()),
            assertion_vector("mgmt-device-revoke", &mgmt_revoke()),
            assertion_vector("batch-reactions-3", &reaction_batch(3)),
            assertion_vector("batch-reactions-10", &reaction_batch(10)),
            grace_vector("grace-index-1", &g1),
            grace_vector("grace-index-2", &g2),
        ]
    })
}

fn generate_content_hashes() -> Value {
    let media = vec![MediaRef {
        media_id: id(IdKind::Media, 7),
        sha256: Sha256Hash::of(b"blob").to_wire(),
    }];
    let call = id(IdKind::Call, 8);
    let h = |s: &[u8]| Sha256Hash::of(s);
    let v = |name: &str, hash: Sha256Hash| json!({"name": name, "content_hash": hash.to_wire()});
    json!({
        "description": "content_hash builders (implementation digest section 3.3) over fixed inputs; see tests/vectors.rs for inputs.",
        "vectors": [
            v("message", content::message(&sealed())),
            v("post_create", content::post_create("hello world", &media, "PUBLIC").unwrap()),
            v("post_edit", content::post_edit("hello world!", &media, "PUBLIC", 1).unwrap()),
            v("comment_create", content::comment_create("Nice", &[]).unwrap()),
            v("reaction_like", content::reaction_set(Some("LIKE")).unwrap()),
            v("reaction_remove", content::reaction_set(None).unwrap()),
            v("call_place_direct", content::call_place_direct(&call, &[CallMedia::Audio], &h(b"offer")).unwrap()),
            v("call_answer_direct", content::call_answer_direct(&call, &h(b"place"), &[CallMedia::Audio], &h(b"answer")).unwrap()),
            v("call_place_group", content::call_place_group(&call, &[CallMedia::Audio, CallMedia::Video], 3, &h(b"fp"), &h(b"offer")).unwrap()),
            v("call_answer_group", content::call_answer_group(&call, &h(b"place"), &[CallMedia::Audio], 3, &h(b"fp"), 2, "sha-256 AA:BB").unwrap()),
            v("call_modify_screen_share", content::call_modify(&json!({"type": "SCREEN_SHARE"})).unwrap()),
            v("grace_policy_default", content::grace_policy_set(None, 60, 5, 7).unwrap()),
            v("grace_policy_chat", content::grace_policy_set(Some(&id(IdKind::Conversation, 4)), 30, 3, 8).unwrap()),
        ]
    })
}

#[test]
fn assertion_vectors_are_stable() {
    check_or_write("assertions.json", &generate_assertions());
}

#[test]
fn content_hash_vectors_are_stable() {
    check_or_write("content_hashes.json", &generate_content_hashes());
}

#[test]
fn known_content_hashes() {
    // Independently computable: SHA-256 of the literal canonical bytes.
    assert_eq!(
        content::reaction_set(Some("LIKE")).unwrap(),
        Sha256Hash::of(br#"{"reaction":"LIKE"}"#)
    );
    assert_eq!(
        content::reaction_set(None).unwrap(),
        Sha256Hash::of(br#"{"reaction":null}"#)
    );
    assert_eq!(
        content::comment_create("hi", &[]).unwrap(),
        Sha256Hash::of(br#"{"media":[],"text":"hi"}"#)
    );
    assert_eq!(
        content::grace_policy_set(None, 60, 5, 7).unwrap(),
        Sha256Hash::of(br#"{"conversation_id":"default","policy_version":7,"x":60,"y":5}"#)
    );
    assert!(content::reaction_set(Some("NONE")).is_err());
    assert!(content::post_create("x", &[], "").is_err());
}

/// Re-verify every vector from the file alone, as an independent consumer
/// (Go services, web client) would.
#[test]
fn vectors_verify_from_file() {
    let text = std::fs::read_to_string(format!("{DIR}/assertions.json")).unwrap();
    let file: Value = serde_json::from_str(&text).unwrap();
    for vec in file["vectors"].as_array().unwrap() {
        let name = vec["name"].as_str().unwrap();
        let payload_text = serde_json::to_string(&vec["payload"]).unwrap();
        let vk =
            public_key_from_spki(&b64url_decode(vec["public_key_spki"].as_str().unwrap()).unwrap())
                .unwrap();
        let sig = b64url_decode(vec["signature"].as_str().unwrap()).unwrap();
        let high = b64url_decode(vec["signature_high_s"].as_str().unwrap()).unwrap();
        let want = vec["digest"].as_str().unwrap();
        let jcs = vec["jcs"].as_str().unwrap();
        if vec["domain"] == "PULSE-GA-v1" {
            let p = GracePayload::parse_json(&payload_text).unwrap();
            assert_eq!(String::from_utf8(grace_jcs(&p)).unwrap(), jcs, "{name}");
            assert_eq!(
                verify_grace_assertion(&vk, &p, &sig).unwrap().to_wire(),
                want,
                "{name}"
            );
            assert!(
                verify_grace_assertion(&vk, &p, &high).is_err(),
                "{name}: high-S rejected"
            );
            assert!(verify_grace_assertion(&vk, &p, &normalize_low_s(&high).unwrap()).is_ok());
            // Domain separation: the GK signature never verifies as an AA digest.
            let aa = domain_digest(DOMAIN_ACTION_ASSERTION, jcs.as_bytes());
            assert!(
                verify_prehash_low_s(&vk, aa.as_bytes(), &sig).is_err(),
                "{name}: cross-domain"
            );
            assert!(
                SignedPayload::parse_json(&payload_text).is_err(),
                "{name}: not an AA payload"
            );
        } else {
            let p = SignedPayload::parse_json(&payload_text).unwrap();
            assert_eq!(String::from_utf8(assertion_jcs(&p)).unwrap(), jcs, "{name}");
            assert_eq!(
                verify_native_assertion(&vk, &p, &sig).unwrap().to_wire(),
                want,
                "{name}"
            );
            assert!(
                verify_native_assertion(&vk, &p, &high).is_err(),
                "{name}: high-S rejected"
            );
            assert!(verify_native_assertion(&vk, &p, &normalize_low_s(&high).unwrap()).is_ok());
        }
    }
}
