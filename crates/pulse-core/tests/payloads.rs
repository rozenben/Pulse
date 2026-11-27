//! Payload construction/parsing rules and negative security tests.

mod common;

use common::*;
use pulse_core::digest::{
    assertion_digest, domain_digest, grace_digest, grace_jcs, sign_assertion, sign_grace,
    verify_grace_assertion, verify_native_assertion, DOMAIN_ACTION_ASSERTION,
    DOMAIN_GRACE_ASSERTION,
};
use pulse_core::encoding::{b64url_encode, Sha256Hash};
use pulse_core::envelope::Envelope;
use pulse_core::ids::IdKind;
use pulse_core::payload::{
    ActionPayload, AssertionKind, BatchPayload, GracePayload, SignedPayload,
};
use pulse_core::sig::verify_prehash_low_s;
use pulse_core::types::{ActionType, MgmtType, Target, TargetType};
use pulse_core::CoreError;
use serde_json::{json, Value};

fn reparse(v: &Value) -> pulse_core::Result<SignedPayload> {
    SignedPayload::parse_json(&serde_json::to_string(v).unwrap())
}

#[test]
fn batch_size_limits_at_construction() {
    assert!(matches!(
        BatchPayload::new(common(5, Some(1)), vec![]),
        Err(CoreError::InvalidBatch(_))
    ));
    assert!(matches!(
        BatchPayload::new(common(5, Some(1)), batch_items(11)),
        Err(CoreError::InvalidBatch(_))
    ));
    assert!(BatchPayload::new(common(5, Some(1)), batch_items(1)).is_ok());
    assert!(BatchPayload::new(common(5, Some(1)), batch_items(10)).is_ok());
}

#[test]
fn batch_rejects_grace_object_and_bad_items() {
    let mut v = reparse_ok(&reaction_batch(2)).to_value();
    v["grace"] = json!({"gk_pub": "AA", "x_s": 60, "y_max": 5, "policy_version": 7});
    assert!(matches!(reparse(&v), Err(CoreError::InvalidBatch(_))));

    // 0 and 11 items via the wire too.
    let mut v0 = reaction_batch(1).to_value();
    v0["actions"] = json!([]);
    assert!(matches!(reparse(&v0), Err(CoreError::InvalidBatch(_))));
    let mut v11 = reaction_batch(10).to_value();
    let extra = batch_items(11)[10].clone();
    v11["actions"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::to_value(extra).unwrap());
    assert!(matches!(reparse(&v11), Err(CoreError::InvalidBatch(_))));

    // Non-batchable type, grace type, mixed types, duplicate nonce.
    let mut items = batch_items(2);
    items[0].action_type = ActionType::PostCreate;
    assert!(BatchPayload::new(common(5, Some(1)), items).is_err());
    let mut items = batch_items(2);
    items[1].action_type = ActionType::MessageSendGrace;
    assert!(BatchPayload::new(common(5, Some(1)), items).is_err());
    let mut items = batch_items(2);
    items[1].action_type = ActionType::MessageSend;
    items[1].target = Target::new(TargetType::Conversation, id(IdKind::Conversation, 4)).unwrap();
    assert!(
        BatchPayload::new(common(5, Some(1)), items).is_err(),
        "mixed types"
    );
    let mut items = batch_items(2);
    items[1].nonce = items[0].nonce.clone();
    assert!(
        BatchPayload::new(common(5, Some(1)), items).is_err(),
        "duplicate nonce"
    );
}

fn reparse_ok(p: &SignedPayload) -> SignedPayload {
    let q = reparse(&p.to_value()).unwrap();
    assert_eq!(&q, p);
    q
}

#[test]
fn all_shapes_roundtrip() {
    for p in [
        comment_single(),
        message_anchor(),
        webauthn_post(),
        mgmt_revoke(),
        reaction_batch(4),
    ] {
        reparse_ok(&p);
    }
    assert_eq!(mgmt_revoke().bound_type(), "DEVICE_REVOKE");
    assert_eq!(reaction_batch(2).bound_type(), "REACTION_SET");
}

/// Every top-level and nested field, when changed, changes the digest and
/// makes the original signature fail.
#[test]
fn any_field_change_breaks_digest_and_signature() {
    let sk = ask();
    let vk = *sk.verifying_key();
    let alt_hash = Sha256Hash::of(b"other").to_wire();
    let cases: Vec<(SignedPayload, Vec<(&str, Value)>)> = vec![
        (
            message_anchor(),
            vec![
                ("/actor_id", json!(id(IdKind::User, 9))),
                ("/credential_id", json!(id(IdKind::Credential, 9))),
                ("/target/id", json!(id(IdKind::Conversation, 9))),
                ("/content_hash", json!(alt_hash)),
                ("/challenge_id", json!(id(IdKind::Challenge, 99))),
                ("/challenge", json!(b64url_encode(&[9u8; 32]))),
                ("/client_action_id", json!(cai(99))),
                ("/client_ts", json!(T0 + 1)),
                ("/seq", json!(4814)),
                ("/grace/x_s", json!(61)),
                ("/grace/y_max", json!(4)),
                ("/grace/policy_version", json!(8)),
                (
                    "/grace/gk_pub",
                    json!(b64url_encode(&pulse_core::sig::public_key_to_spki(
                        ask().verifying_key()
                    ))),
                ),
            ],
        ),
        (
            comment_single(),
            vec![
                ("/action_type", json!("REACTION_SET")),
                ("/target/type", json!("comment")),
            ],
        ),
        (
            mgmt_revoke(),
            vec![
                ("/mgmt_type", json!("UNFREEZE")),
                ("/target/id", json!(id(IdKind::Credential, 9))),
            ],
        ),
        (
            reaction_batch(3),
            vec![
                ("/actions/1/content_hash", json!(alt_hash)),
                ("/actions/2/target/id", json!(id(IdKind::Post, 9))),
                ("/actions/0/nonce", json!(cai(98))),
                ("/actions/0/target/type", json!("comment")),
                ("/seq", json!(1)),
            ],
        ),
    ];
    for (orig, muts) in cases {
        let sig = sign_assertion(&sk, &orig);
        let d0 = assertion_digest(&orig);
        verify_native_assertion(&vk, &orig, &sig).unwrap();
        for (ptr, val) in muts {
            let mut v = orig.to_value();
            *v.pointer_mut(ptr).unwrap_or_else(|| panic!("no {ptr}")) = val;
            if let Some(prefix) = ptr.strip_suffix("/type") {
                // Keep the id prefix consistent with the new target type.
                *v.pointer_mut(&format!("{prefix}/id")).unwrap() = json!(id(IdKind::Comment, 1));
            }
            let m = reparse(&v).unwrap_or_else(|e| panic!("{ptr}: {e}"));
            assert_ne!(assertion_digest(&m), d0, "{ptr}");
            assert!(verify_native_assertion(&vk, &m, &sig).is_err(), "{ptr}");
        }
    }
    // Reordering batch items changes the digest.
    let b = reaction_batch(3);
    let mut v = b.to_value();
    v["actions"].as_array_mut().unwrap().swap(0, 1);
    assert_ne!(
        assertion_digest(&reparse(&v).unwrap()),
        assertion_digest(&b)
    );
}

#[test]
fn grace_field_change_and_domain_separation() {
    let anchor = message_anchor();
    let g = grace_message(1, &assertion_digest(&anchor));
    let k = gk();
    let vk = *k.verifying_key();
    let sig = sign_grace(&k, &g);
    verify_grace_assertion(&vk, &g, &sig).unwrap();

    // GK signature over the GA digest never verifies over the AA digest of
    // the same canonical payload.
    let aa = domain_digest(DOMAIN_ACTION_ASSERTION, &grace_jcs(&g));
    assert!(verify_prehash_low_s(&vk, aa.as_bytes(), &sig).is_err());
    assert_eq!(
        domain_digest(DOMAIN_GRACE_ASSERTION, &grace_jcs(&g)),
        grace_digest(&g)
    );
    // And a grace payload cannot be parsed as an Action Assertion at all.
    assert!(SignedPayload::from_value(&g.to_value()).is_err());
    // Nor can an ASK signature over an anchor be passed off as a GK message.
    let ask_sig = sign_assertion(&ask(), &anchor);
    assert!(verify_grace_assertion(ask().verifying_key(), &g, &ask_sig).is_err());

    for (ptr, val) in [
        ("/grace_index", json!(2)),
        ("/prev_digest", json!(Sha256Hash::of(b"x").to_wire())),
        ("/anchor_assertion_id", json!(id(IdKind::Assertion, 9))),
        ("/content_hash", json!(Sha256Hash::of(b"y").to_wire())),
        ("/client_ts", json!(T0)),
        ("/target/id", json!(id(IdKind::Conversation, 9))),
        ("/client_action_id", json!(cai(97))),
    ] {
        let mut v = g.to_value();
        *v.pointer_mut(ptr).unwrap() = val;
        let m = GracePayload::from_value(&v).unwrap();
        assert!(verify_grace_assertion(&vk, &m, &sig).is_err(), "{ptr}");
    }
}

#[test]
fn grace_payload_shape_rules() {
    let prev = Sha256Hash::of(b"anchor");
    let base = grace_message(1, &prev).to_value();
    let bad = |ptr: &str, val: Value| {
        let mut v = base.clone();
        *v.pointer_mut(ptr).unwrap() = val;
        assert!(GracePayload::from_value(&v).is_err(), "{ptr}");
    };
    bad("/grace_index", json!(0));
    bad("/grace_index", json!(11));
    bad("/action_type", json!("MESSAGE_SEND"));
    bad("/target/type", json!("post"));
    bad("/v", json!(2));
    let mut extra = base.clone();
    extra["challenge"] = json!(b64url_encode(&[1u8; 32]));
    assert!(
        GracePayload::from_value(&extra).is_err(),
        "no challenge in grace"
    );
}

#[test]
fn single_payload_negative_cases() {
    let base = comment_single().to_value();
    let bad = |label: &str, f: &dyn Fn(&mut Value)| {
        let mut v = base.clone();
        f(&mut v);
        assert!(reparse(&v).is_err(), "{label} should be rejected");
    };
    bad("version 2", &|v| v["v"] = json!(2));
    bad("explicit null seq", &|v| v["seq"] = Value::Null);
    bad("unknown field", &|v| v["extra"] = json!(1));
    bad("both action and mgmt", &|v| {
        v["mgmt_type"] = json!("UNFREEZE")
    });
    bad("neither action nor mgmt", &|v| {
        v.as_object_mut().unwrap().remove("action_type");
    });
    bad("grace action type", &|v| {
        v["action_type"] = json!("MESSAGE_SEND_GRACE")
    });
    bad("unknown action", &|v| {
        v["action_type"] = json!("POST_DELETE")
    });
    bad(
        "target type mismatch",
        &|v| v["target"] = json!({"type": "conversation", "id": id(IdKind::Conversation, 4)}),
    );
    bad("target prefix mismatch", &|v| {
        v["target"]["id"] = json!(id(IdKind::Comment, 3))
    });
    bad("actor prefix", &|v| {
        v["actor_id"] = json!(id(IdKind::Credential, 1))
    });
    bad("short challenge", &|v| {
        v["challenge"] = json!(b64url_encode(&[1u8; 31]))
    });
    bad("padded challenge", &|v| {
        v["challenge"] = json!(format!("{}=", b64url_encode(&[1u8; 32])))
    });
    bad("uppercase hash", &|v| {
        v["content_hash"] = json!(v["content_hash"].as_str().unwrap().to_uppercase())
    });
    bad("float ts", &|v| v["client_ts"] = json!(1.5));
    bad("negative ts", &|v| v["client_ts"] = json!(-1));
    bad("string ts", &|v| {
        v["client_ts"] = json!("2025-06-01T12:00:03.412Z")
    });
    bad("client_action_id v4", &|v| {
        v["client_action_id"] = json!("0190a6c2-7e1b-4c3a-9d2e-5b1f0c9a4e77")
    });
    bad("unsafe seq", &|v| v["seq"] = json!(1u64 << 60));
    bad("grace on comment", &|v| {
        v["grace"] = message_anchor().to_value()["grace"].clone();
    });
    // Duplicate keys in the raw text.
    let text = serde_json::to_string(&base)
        .unwrap()
        .replacen("{", r#"{"v":1,"#, 1);
    assert!(SignedPayload::parse_json(&text).is_err(), "duplicate key");
}

#[test]
fn grace_grant_structure() {
    let SignedPayload::Single(p) = message_anchor() else {
        panic!()
    };
    let g = p.grace.clone().unwrap();
    g.check_structure().unwrap();
    let mut bad = g.clone();
    bad.x_s = 121;
    assert!(bad.check_structure().is_err());
    let mut bad = g.clone();
    bad.y_max = 11;
    assert!(bad.check_structure().is_err());
    let mut bad = g.clone();
    bad.gk_pub = b64url_encode(b"not a key");
    assert!(bad.check_structure().is_err());
    // A structurally bad grant still parses (the BAV ignores it, INV-22).
    let mut v = message_anchor().to_value();
    v["grace"]["x_s"] = json!(500);
    assert!(reparse(&v).is_ok());
    // Grace on a management assertion is malformed.
    assert!(ActionPayload::new(
        AssertionKind::Mgmt(MgmtType::Unfreeze),
        common(9, Some(1)),
        Target::new(TargetType::User, id(IdKind::User, 1)).unwrap(),
        Sha256Hash::of(b"").to_wire(),
        Some(g),
    )
    .is_err());
}

fn envelope_for(p: &SignedPayload, format: &str) -> Value {
    let c = p.common();
    json!({
        "version": 1, "format": format, "credential_id": c.credential_id, "challenge_id": c.challenge_id,
        "signed_payload": p.to_value(), "signature": b64url_encode(&sign_assertion(&ask(), p)),
    })
}

#[test]
fn envelope_rules() {
    let env = envelope_for(&comment_single(), "pulse-native-v1");
    let parsed = Envelope::parse_json(&env.to_string()).unwrap();
    verify_native_assertion(ask().verifying_key(), &parsed.payload, &parsed.signature).unwrap();

    let mut e = env.clone();
    e["credential_id"] = json!(id(IdKind::Credential, 9));
    assert!(
        Envelope::parse_json(&e.to_string()).is_err(),
        "outer credential mismatch"
    );
    let mut e = env.clone();
    e["challenge_id"] = json!(id(IdKind::Challenge, 99));
    assert!(
        Envelope::parse_json(&e.to_string()).is_err(),
        "outer challenge mismatch"
    );
    let mut e = env.clone();
    e["version"] = json!(2);
    assert!(Envelope::parse_json(&e.to_string()).is_err());
    let mut e = env.clone();
    e["pin"] = json!("1234");
    assert!(
        Envelope::parse_json(&e.to_string()).is_err(),
        "no PIN/password field accepted"
    );

    // Native without seq; WebAuthn with seq or without its fields.
    let no_seq = envelope_for(&webauthn_post(), "pulse-native-v1");
    assert!(Envelope::parse_json(&no_seq.to_string()).is_err());
    let wa_seq = envelope_for(&comment_single(), "webauthn");
    assert!(Envelope::parse_json(&wa_seq.to_string()).is_err());
    let mut wa = envelope_for(&webauthn_post(), "webauthn");
    assert!(
        Envelope::parse_json(&wa.to_string()).is_err(),
        "missing authenticator_data"
    );
    wa["authenticator_data"] = json!(b64url_encode(&[0u8; 37]));
    wa["client_data_json"] = json!(b64url_encode(b"{}"));
    assert!(Envelope::parse_json(&wa.to_string()).is_ok());
}
