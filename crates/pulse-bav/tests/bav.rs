//! VerifyAndConsume acceptance and negative security tests (M06).

mod common;

use common::*;
use pulse_bav::error::Code;
use pulse_core::digest::{assertion_digest, sign_assertion};
use pulse_core::ids::IdKind;
use pulse_core::payload::{AssertionKind, SignedPayload};
use pulse_core::receipt::{verify_receipt, ReceiptInput};
use pulse_core::sig;
use pulse_core::types::{ActionType, MgmtType, Target, TargetType};
use pulse_core::Sha256Hash;

fn code_of<T: std::fmt::Debug>(r: Result<T, pulse_bav::error::BavError>) -> Code {
    r.expect_err("expected rejection").code
}

#[test]
fn valid_native_assertion_is_accepted_and_persisted() {
    let app = app();
    let mut d = enroll("ACTIVE", "PRIMARY");
    let (p, t, h) = call_place(&mut d, &app);
    let out = app
        .verify_and_consume(
            "test",
            &req(sign(&d, &p), expected_for(&d, "CALL_PLACE", &t, &h)),
        )
        .unwrap();
    assert!(!out.replayed);
    assert!(out.grace.is_null());
    let aid = out.result["assertion_id"].as_str().unwrap();
    assert!(aid.starts_with("aa_"));
    let digest = assertion_digest(&p);
    assert_eq!(out.result["digest"], digest.to_wire());
    // Token: 5 s, bound to digest and caller.
    let claims = pulse_bav::token::verify(&app.keys.vtoken_public(), &out.token, now_ms()).unwrap();
    assert_eq!(claims.digest, digest.to_wire());
    assert_eq!(claims.aud, "test");
    assert_eq!(claims.exp_ms - claims.iat_ms, 5_000);
    assert!(
        pulse_bav::token::verify(&app.keys.vtoken_public(), &out.token, claims.exp_ms).is_err()
    );
    // Receipt verifies against the BAV receipt key.
    let rc = &out.result["receipts"][0];
    let sig = pulse_core::encoding::b64url_decode(rc["bav_receipt_sig"].as_str().unwrap()).unwrap();
    let input = ReceiptInput {
        assertion_id: aid.into(),
        batch_index: 0,
        digest,
        content_hash: Sha256Hash::parse(&h).unwrap(),
        verified_at: out.result["verified_at"].as_i64().unwrap(),
    };
    verify_receipt(&app.keys.receipt_public(), &input, &sig).unwrap();
    // Row persisted with the same receipt.
    let row = db()
        .query_one(
            "SELECT action_type, target_id, content_hash, payload_hash, seq, bav_receipt_sig, uv_verified
               FROM action_assertions WHERE credential_id = $1",
            &[&d.cred],
        )
        .unwrap();
    assert_eq!(row.get::<_, String>(0), "CALL_PLACE");
    assert_eq!(row.get::<_, String>(1), t.id);
    assert_eq!(
        row.get::<_, Vec<u8>>(2),
        Sha256Hash::parse(&h).unwrap().0.to_vec()
    );
    assert_eq!(row.get::<_, Vec<u8>>(3), digest.0.to_vec());
    assert_eq!(row.get::<_, i64>(4), 1);
    assert_eq!(row.get::<_, Vec<u8>>(5), sig);
    assert!(row.get::<_, bool>(6));
    // Next challenge issued for the same action type.
    let next = out.next_challenge.unwrap();
    assert_eq!(next.action_type, "CALL_PLACE");
    // last_seq persisted durably.
    let ls: i64 = db()
        .query_one("SELECT last_seq FROM credentials WHERE id=$1", &[&d.cred])
        .unwrap()
        .get(0);
    assert_eq!(ls, 1);
}

#[test]
fn message_send_goes_to_message_assertions() {
    let app = app();
    let mut d = enroll("PROBATION", "PRIMARY");
    let ch = challenge(&app, &d, "MESSAGE_SEND");
    let t = Target {
        kind: TargetType::Conversation,
        id: wid(IdKind::Conversation, new_uuid()),
    };
    let h = content_hash(b"sealed-bytes");
    let p = build(
        &mut d,
        &ch,
        AssertionKind::Action(ActionType::MessageSend),
        t.clone(),
        &h,
    );
    app.verify_and_consume(
        "test",
        &req(sign(&d, &p), expected_for(&d, "MESSAGE_SEND", &t, &h)),
    )
    .unwrap();
    let n: i64 = db()
        .query_one(
            "SELECT count(*) FROM message_assertions WHERE credential_id=$1",
            &[&d.cred],
        )
        .unwrap()
        .get(0);
    assert_eq!(n, 1);
}

#[test]
fn replayed_challenge_rejected() {
    let app = app();
    let mut d = enroll("ACTIVE", "PRIMARY");
    let (p, t, h) = call_place(&mut d, &app);
    let env = sign(&d, &p);
    app.verify_and_consume(
        "test",
        &req(env.clone(), expected_for(&d, "CALL_PLACE", &t, &h)),
    )
    .unwrap();
    // Same challenge, different payload (new client_action_id, seq, content).
    let ch = pulse_bav::verify::ChallengeOut {
        challenge_id: p.common().challenge_id.clone(),
        challenge: p.common().challenge.clone(),
        action_type: "CALL_PLACE".into(),
        expires_at: 0,
    };
    let h2 = content_hash(b"other");
    let p2 = build(
        &mut d,
        &ch,
        AssertionKind::Action(ActionType::CallPlace),
        t.clone(),
        &h2,
    );
    let r = app.verify_and_consume(
        "test",
        &req(sign(&d, &p2), expected_for(&d, "CALL_PLACE", &t, &h2)),
    );
    assert_eq!(code_of(r), Code::ChallengeAlreadyUsed);
    assert_eq!(count_rows(&d), 1);
}

#[test]
fn identical_retry_returns_original_result() {
    let app = app();
    let mut d = enroll("ACTIVE", "PRIMARY");
    let (p, t, h) = call_place(&mut d, &app);
    let env = sign(&d, &p);
    let a = app
        .verify_and_consume(
            "test",
            &req(env.clone(), expected_for(&d, "CALL_PLACE", &t, &h)),
        )
        .unwrap();
    let b = app
        .verify_and_consume(
            "test",
            &req(env, expected_for(&d, "CALL_PLACE", &t, &h)),
        )
        .unwrap();
    assert!(b.replayed);
    assert_eq!(a.result, b.result);
    assert_eq!(count_rows(&d), 1);
}

#[test]
fn client_action_id_reuse_with_different_digest_rejected() {
    let app = app();
    let mut d = enroll("ACTIVE", "PRIMARY");
    let (p, t, h) = call_place(&mut d, &app);
    app.verify_and_consume(
        "test",
        &req(sign(&d, &p), expected_for(&d, "CALL_PLACE", &t, &h)),
    )
    .unwrap();
    // New challenge, same client_action_id.
    let ch = challenge(&app, &d, "CALL_PLACE");
    let mut p2 = build(
        &mut d,
        &ch,
        AssertionKind::Action(ActionType::CallPlace),
        t.clone(),
        &h,
    );
    if let SignedPayload::Single(sp) = &mut p2 {
        sp.common.client_action_id = p.common().client_action_id.clone();
    }
    let r = app.verify_and_consume(
        "test",
        &req(sign(&d, &p2), expected_for(&d, "CALL_PLACE", &t, &h)),
    );
    assert_eq!(code_of(r), Code::ClientActionIdReused);
    assert_eq!(count_rows(&d), 1);
}

#[test]
fn expired_challenge_rejected() {
    let app = app();
    let mut d = enroll("ACTIVE", "PRIMARY");
    let (p, t, h) = call_place(&mut d, &app);
    // BAV clock moves 121 s ahead; client_ts stays within skew of the new time.
    app.clock.set_offset_ms(121_000);
    let mut p = p;
    if let SignedPayload::Single(sp) = &mut p {
        sp.common.client_ts = now_ms() + 121_000;
    }
    let r = app.verify_and_consume(
        "test",
        &req(sign(&d, &p), expected_for(&d, "CALL_PLACE", &t, &h)),
    );
    assert_eq!(code_of(r), Code::ChallengeExpired);
    assert_eq!(count_rows(&d), 0);
}

#[test]
fn challenge_bound_to_other_user_credential_or_type_rejected() {
    let app = app();
    let mut d = enroll("ACTIVE", "PRIMARY");
    let mut other = enroll("ACTIVE", "PRIMARY");
    let t = conv_target();
    let h = content_hash(b"x");
    // Challenge issued to `other`, used by `d`.
    let ch = challenge(&app, &other, "CALL_PLACE");
    let p = build(
        &mut d,
        &ch,
        AssertionKind::Action(ActionType::CallPlace),
        t.clone(),
        &h,
    );
    let r = app.verify_and_consume(
        "test",
        &req(sign(&d, &p), expected_for(&d, "CALL_PLACE", &t, &h)),
    );
    assert_eq!(code_of(r), Code::ChallengeUnknown);
    // Challenge for CALL_ANSWER used for CALL_PLACE.
    let ch = challenge(&app, &d, "CALL_ANSWER");
    let p = build(
        &mut d,
        &ch,
        AssertionKind::Action(ActionType::CallPlace),
        t.clone(),
        &h,
    );
    let r = app.verify_and_consume(
        "test",
        &req(sign(&d, &p), expected_for(&d, "CALL_PLACE", &t, &h)),
    );
    assert_eq!(code_of(r), Code::AssertionActionMismatch);
    // Never-issued challenge.
    let fake = pulse_bav::verify::ChallengeOut {
        challenge_id: wid(IdKind::Challenge, new_uuid()),
        challenge: pulse_core::encoding::b64url_encode(&[7u8; 32]),
        action_type: "CALL_PLACE".into(),
        expires_at: 0,
    };
    let p = build(
        &mut other,
        &fake,
        AssertionKind::Action(ActionType::CallPlace),
        t.clone(),
        &h,
    );
    let r = app.verify_and_consume(
        "test",
        &req(
            sign(&other, &p),
            expected_for(&other, "CALL_PLACE", &t, &h),
        ),
    );
    assert_eq!(code_of(r), Code::ChallengeUnknown);
    // Wrong challenge bytes for a real id.
    let mut ch = challenge(&app, &d, "CALL_PLACE");
    ch.challenge = pulse_core::encoding::b64url_encode(&[9u8; 32]);
    let p = build(
        &mut d,
        &ch,
        AssertionKind::Action(ActionType::CallPlace),
        t.clone(),
        &h,
    );
    let r = app.verify_and_consume(
        "test",
        &req(sign(&d, &p), expected_for(&d, "CALL_PLACE", &t, &h)),
    );
    assert_eq!(code_of(r), Code::ChallengeUnknown);
    assert_eq!(count_rows(&d), 0);
}

#[test]
fn endpoint_action_type_mismatch_rejected() {
    let app = app();
    let mut d = enroll("ACTIVE", "PRIMARY");
    let (p, t, h) = call_place(&mut d, &app);
    let r = app.verify_and_consume(
        "test",
        &req(sign(&d, &p), expected_for(&d, "MESSAGE_SEND", &t, &h)),
    );
    assert_eq!(code_of(r), Code::AssertionActionMismatch);
}

#[test]
fn payload_mismatches_rejected() {
    let app = app();
    let mut d = enroll("ACTIVE", "PRIMARY");
    // content_hash differs from the received bytes.
    let (p, t, _h) = call_place(&mut d, &app);
    let r = app.verify_and_consume(
        "test",
        &req(
            sign(&d, &p),
            expected_for(&d, "CALL_PLACE", &t, &content_hash(b"tampered")),
        ),
    );
    assert_eq!(code_of(r), Code::AssertionPayloadMismatch);
    // Target differs.
    let (p, _t, h) = call_place(&mut d, &app);
    let r = app.verify_and_consume(
        "test",
        &req(
            sign(&d, &p),
            expected_for(&d, "CALL_PLACE", &conv_target(), &h),
        ),
    );
    assert_eq!(code_of(r), Code::AssertionPayloadMismatch);
    // Actor differs from the session user.
    let (p, t, h) = call_place(&mut d, &app);
    let other = enroll("ACTIVE", "PRIMARY");
    let mut e = expected_for(&d, "CALL_PLACE", &t, &h);
    e.user_id = other.user_id();
    e.device_id = None;
    let r = app.verify_and_consume("test", &req(sign(&d, &p), e));
    assert_eq!(code_of(r), Code::AssertionPayloadMismatch);
    assert_eq!(count_rows(&d), 0);
}

#[test]
fn any_signed_byte_change_breaks_signature() {
    let app = app();
    let mut d = enroll("ACTIVE", "PRIMARY");
    let (p, t, h) = call_place(&mut d, &app);
    let sigb = sign_assertion(&d.sk, &p);
    // Change a byte the server does not rebuild (client_ts) after signing.
    let mut p2 = p.clone();
    if let SignedPayload::Single(sp) = &mut p2 {
        sp.common.client_ts += 1;
    }
    let r = app.verify_and_consume(
        "test",
        &req(
            envelope(&p2, &sigb),
            expected_for(&d, "CALL_PLACE", &t, &h),
        ),
    );
    assert_eq!(code_of(r), Code::AssertionSignatureInvalid);
    assert_eq!(count_rows(&d), 0);
}

#[test]
fn bad_and_high_s_signatures_rejected() {
    let app = app();
    let mut d = enroll("ACTIVE", "PRIMARY");
    // High-S form of a valid signature.
    let (p, t, h) = call_place(&mut d, &app);
    let high = sig::flip_s(&sign_assertion(&d.sk, &p)).unwrap();
    let r = app.verify_and_consume(
        "test",
        &req(
            envelope(&p, &high),
            expected_for(&d, "CALL_PLACE", &t, &h),
        ),
    );
    assert_eq!(code_of(r), Code::AssertionSignatureInvalid);
    // Signed by another key.
    let (p, t, h) = call_place(&mut d, &app);
    let stranger = p256::ecdsa::SigningKey::random(&mut rand_core::OsRng);
    let r = app.verify_and_consume(
        "test",
        &req(
            envelope(&p, &sign_assertion(&stranger, &p)),
            expected_for(&d, "CALL_PLACE", &t, &h),
        ),
    );
    assert_eq!(code_of(r), Code::AssertionSignatureInvalid);
    assert_eq!(count_rows(&d), 0);
}

#[test]
fn clock_skew_rejected() {
    let app = app();
    let mut d = enroll("ACTIVE", "PRIMARY");
    for delta in [91_000i64, -91_000] {
        let (mut p, t, h) = call_place(&mut d, &app);
        if let SignedPayload::Single(sp) = &mut p {
            sp.common.client_ts = now_ms() + delta;
        }
        let r = app.verify_and_consume(
            "test",
            &req(sign(&d, &p), expected_for(&d, "CALL_PLACE", &t, &h)),
        );
        assert_eq!(code_of(r), Code::AssertionClockSkew);
    }
    assert_eq!(count_rows(&d), 0);
}

#[test]
fn seq_regression_rejected_and_flagged() {
    let app = app();
    let mut d = enroll("ACTIVE", "PRIMARY");
    d.seq = 10;
    let (p, t, h) = call_place(&mut d, &app);
    app.verify_and_consume(
        "test",
        &req(sign(&d, &p), expected_for(&d, "CALL_PLACE", &t, &h)),
    )
    .unwrap();
    // Equal (11 again) and lower (5) are both regressions.
    for s in [11u64, 5] {
        d.seq = s - 1; // build() increments
        let (p, t, h) = call_place(&mut d, &app);
        let r = app.verify_and_consume(
            "test",
            &req(sign(&d, &p), expected_for(&d, "CALL_PLACE", &t, &h)),
        );
        assert_eq!(code_of(r), Code::AssertionCounterRegression);
    }
    let flagged: bool = db()
        .query_one(
            "SELECT flagged_at IS NOT NULL FROM credentials WHERE id=$1",
            &[&d.cred],
        )
        .unwrap()
        .get(0);
    assert!(flagged);
    assert_eq!(count_rows(&d), 1);
}

#[test]
fn ineligible_credential_states_rejected() {
    let app = app();
    for (status, code) in [
        ("PENDING", Code::CredentialOnHold),
        ("HOLD", Code::CredentialOnHold),
        ("FROZEN", Code::CredentialRevoked),
        ("INVALIDATED", Code::CredentialRevoked),
        ("REVOKED", Code::CredentialRevoked),
    ] {
        let mut d = enroll("ACTIVE", "PRIMARY");
        let (p, t, h) = call_place(&mut d, &app);
        set_status(&d, status);
        let r = app.verify_and_consume(
            "test",
            &req(sign(&d, &p), expected_for(&d, "CALL_PLACE", &t, &h)),
        );
        assert_eq!(code_of(r), code, "status {status}");
        assert_eq!(count_rows(&d), 0, "status {status}");
        // Challenge issuance is refused too.
        let r = app.issue_challenges(&pulse_bav::verify::ChallengeRequest {
            user_id: d.user_id(),
            credential_id: d.cred_id(),
            device_id: None,
            session_id: None,
            action_type: "CALL_PLACE".into(),
            count: None,
        });
        assert_eq!(code_of(r), code, "issue for {status}");
    }
}

#[test]
fn management_role_and_probation_rules() {
    let app = app();
    // PROBATION cannot sign a granting management type.
    let mut d = enroll("PROBATION", "PRIMARY");
    let ch = challenge(&app, &d, "DEVICE_LINK");
    let t = Target {
        kind: TargetType::LinkSession,
        id: wid(IdKind::LinkSession, new_uuid()),
    };
    let h = content_hash(b"{}");
    let p = build(
        &mut d,
        &ch,
        AssertionKind::Mgmt(MgmtType::DeviceLink),
        t.clone(),
        &h,
    );
    let r = app.verify_and_consume(
        "test",
        &req(sign(&d, &p), expected_for(&d, "DEVICE_LINK", &t, &h)),
    );
    assert_eq!(code_of(r), Code::ProbationRestricted);
    // LINKED cannot link devices.
    let mut l = enroll("ACTIVE", "LINKED");
    let ch = challenge(&app, &l, "DEVICE_LINK");
    let p = build(
        &mut l,
        &ch,
        AssertionKind::Mgmt(MgmtType::DeviceLink),
        t.clone(),
        &h,
    );
    let r = app.verify_and_consume(
        "test",
        &req(sign(&l, &p), expected_for(&l, "DEVICE_LINK", &t, &h)),
    );
    assert_eq!(code_of(r), Code::RoleNotPermitted);
    // ACTIVE primary can.
    let mut a = enroll("ACTIVE", "PRIMARY");
    let ch = challenge(&app, &a, "DEVICE_LINK");
    let p = build(
        &mut a,
        &ch,
        AssertionKind::Mgmt(MgmtType::DeviceLink),
        t.clone(),
        &h,
    );
    let out = app
        .verify_and_consume(
            "test",
            &req(sign(&a, &p), expected_for(&a, "DEVICE_LINK", &t, &h)),
        )
        .unwrap();
    let is_mgmt: bool = db()
        .query_one(
            "SELECT is_mgmt FROM action_assertions WHERE credential_id=$1",
            &[&a.cred],
        )
        .unwrap()
        .get(0);
    assert!(is_mgmt);
    assert_eq!(out.result["action_type"], "DEVICE_LINK");
}

#[test]
fn frozen_account_blocks_gated_writes() {
    let app = app();
    let mut d = enroll("ACTIVE", "PRIMARY");
    let (p, t, h) = call_place(&mut d, &app);
    db().execute("UPDATE users SET frozen_at = now() WHERE id=$1", &[&d.user])
        .unwrap();
    let r = app.verify_and_consume(
        "test",
        &req(sign(&d, &p), expected_for(&d, "CALL_PLACE", &t, &h)),
    );
    assert_eq!(code_of(r), Code::AccountFrozen);
}

#[test]
fn unknown_or_foreign_credential_rejected() {
    let app = app();
    let mut d = enroll("ACTIVE", "PRIMARY");
    let other = enroll("ACTIVE", "PRIMARY");
    let (p, t, h) = call_place(&mut d, &app);
    let mut e = expected_for(&d, "CALL_PLACE", &t, &h);
    e.device_id = Some(other.device_id());
    let r = app.verify_and_consume("test", &req(sign(&d, &p), e));
    assert_eq!(code_of(r), Code::CredentialUnknown);
}

#[test]
fn malformed_envelopes_rejected() {
    let app = app();
    let mut d = enroll("ACTIVE", "PRIMARY");
    let (p, t, h) = call_place(&mut d, &app);
    for bad in ["", "{}", "not json", "{\"version\":2}"] {
        let r = app.verify_and_consume(
            "test",
            &req(bad.into(), expected_for(&d, "CALL_PLACE", &t, &h)),
        );
        assert_eq!(code_of(r), Code::AssertionMalformed);
    }
    // WebAuthn is not accepted by this build (M07): fails closed.
    let mut v: serde_json::Value = serde_json::from_str(&sign(&d, &p)).unwrap();
    v["format"] = "webauthn".into();
    let r = app.verify_and_consume(
        "test",
        &req(v.to_string(), expected_for(&d, "CALL_PLACE", &t, &h)),
    );
    assert_eq!(code_of(r), Code::AssertionMalformed);
}

#[test]
fn challenge_cap_and_grace_type_rules() {
    let app = app();
    let d = enroll("ACTIVE", "PRIMARY");
    let mk = |n: u32, a: &str| pulse_bav::verify::ChallengeRequest {
        user_id: d.user_id(),
        credential_id: d.cred_id(),
        device_id: None,
        session_id: None,
        action_type: a.into(),
        count: Some(n),
    };
    assert_eq!(
        code_of(app.issue_challenges(&mk(6, "CALL_PLACE"))),
        Code::AssertionMalformed
    );
    assert_eq!(
        code_of(app.issue_challenges(&mk(1, "MESSAGE_SEND_GRACE"))),
        Code::AssertionMalformed
    );
    let first = app.issue_challenges(&mk(5, "CALL_PLACE")).unwrap();
    assert_eq!(first.len(), 5);
    for c in &first {
        assert_eq!(
            pulse_core::encoding::b64url_decode(&c.challenge)
                .unwrap()
                .len(),
            32
        );
        assert!(c.expires_at - now_ms() <= 120_000);
    }
    // A sixth evicts the oldest: at most 5 outstanding.
    app.issue_challenges(&mk(1, "CALL_PLACE")).unwrap();
    let mut d = d;
    let p = build(
        &mut d,
        &first[0],
        AssertionKind::Action(ActionType::CallPlace),
        conv_target(),
        &content_hash(b"x"),
    );
    let t = match &p {
        SignedPayload::Single(s) => s.target.clone(),
        _ => unreachable!(),
    };
    let r = app.verify_and_consume(
        "test",
        &req(
            sign(&d, &p),
            expected_for(&d, "CALL_PLACE", &t, &content_hash(b"x")),
        ),
    );
    assert_eq!(code_of(r), Code::ChallengeUnknown);
}

#[test]
fn rejection_goes_to_audit_stream_only() {
    let app = app();
    let mut d = enroll("ACTIVE", "PRIMARY");
    let (p, t, h) = call_place(&mut d, &app);
    let high = sig::flip_s(&sign_assertion(&d.sk, &p)).unwrap();
    let r = app.verify_and_consume(
        "test",
        &req(
            envelope(&p, &high),
            expected_for(&d, "CALL_PLACE", &t, &h),
        ),
    );
    assert_eq!(code_of(r), Code::AssertionSignatureInvalid);
    assert_eq!(count_rows(&d), 0);
    let consumed: i64 = db()
        .query_one(
            "SELECT count(*) FROM consumed_challenges WHERE credential_id=$1",
            &[&d.cred],
        )
        .unwrap()
        .get(0);
    assert_eq!(consumed, 0);
    let client = redis::Client::open(infra().1.as_str()).unwrap();
    let mut c = client.get_connection().unwrap();
    let entries: Vec<(String, Vec<(String, String)>)> = redis::cmd("XREVRANGE")
        .arg("pulse.audit")
        .arg("+")
        .arg("-")
        .arg("COUNT")
        .arg(200)
        .query(&mut c)
        .unwrap();
    let found = entries.iter().flat_map(|(_, f)| f).any(|(_, v)| {
        let e: serde_json::Value = serde_json::from_str(v).unwrap();
        e["type"] == "assertion.rejected"
            && e["user_id"] == d.user_id()
            && e["data"]["code"] == "ASSERTION_SIGNATURE_INVALID"
    });
    assert!(found, "rejection audit event missing");
    // No signature or content in audit events (INV-43).
    for (_, f) in &entries {
        for (_, v) in f {
            assert!(
                !v.contains("signed_payload") && !v.contains("\"signature\""),
                "{v}"
            );
        }
    }
}

/// DESIGN Revision 3 removed the social feed: the BAV refuses the former
/// action types as unknown, whether they appear in the signed payload or as
/// the endpoint's expected type.
#[test]
fn removed_social_action_types_rejected() {
    let app = app();
    let mut d = enroll("ACTIVE", "PRIMARY");
    for removed in ["POST_CREATE", "POST_EDIT", "COMMENT_CREATE", "REACTION_SET"] {
        let (p, t, h) = call_place(&mut d, &app);
        let env = sign(&d, &p).replace("\"CALL_PLACE\"", &format!("\"{removed}\""));
        let r = app.verify_and_consume("test", &req(env, expected_for(&d, removed, &t, &h)));
        assert_eq!(code_of(r), Code::AssertionMalformed, "{removed} in payload");
        let (p, t, h) = call_place(&mut d, &app);
        let r = app.verify_and_consume("test", &req(sign(&d, &p), expected_for(&d, removed, &t, &h)));
        assert!(
            matches!(code_of(r), Code::AssertionMalformed | Code::AssertionActionMismatch),
            "{removed} as expected type"
        );
    }
}
