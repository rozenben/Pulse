//! Device simulator behaviour: biometric gate, seq, invalidation, Grace Key
//! lifecycle, batches, persistence, DPoP. Every assertion is re-verified
//! with pulse-core exactly as the BAV / a recipient would.

use pulse_core::digest::{verify_grace_assertion, verify_native_assertion};
use pulse_core::encoding::{b64url_decode, Sha256Hash};
use pulse_core::enrollment::{DeviceMetadata, Platform};
use pulse_core::envelope::{Envelope, GraceEnvelope};
use pulse_core::ids::{IdKind, PulseId};
use pulse_core::payload::SignedPayload;
use pulse_core::sig;
use pulse_core::types::{ActionType, MgmtType, Target, TargetType};
use pulse_sim::requests::*;
use pulse_sim::{AskStatus, Device, SimError};

const NOW: i64 = 1_767_225_600_000;

fn id(kind: IdKind, n: u8) -> String {
    PulseId::from_parts(kind, 1_767_225_600_000, [n; 10]).to_wire()
}

pub fn device(platform: Platform) -> Device {
    let mut d = Device::new(platform, Device::default_metadata(platform)).unwrap();
    d.bind(
        &id(IdKind::User, 1),
        &id(IdKind::Credential, 2),
        Some(&id(IdKind::Device, 3)),
    )
    .unwrap();
    d
}

fn conv() -> Target {
    Target::new(TargetType::Conversation, id(IdKind::Conversation, 9)).unwrap()
}

fn req(at: ActionType, target: Target, n: u8) -> SingleRequest {
    SingleRequest {
        action_type: Some(at),
        mgmt_type: None,
        target,
        content_hash: Sha256Hash::of(&[n]).to_wire(),
        challenge_id: id(IdKind::Challenge, n),
        challenge: pulse_core::encoding::b64url_encode(&[n; 32]),
        client_action_id: None,
        client_ts: None,
        grace: None,
        force_seq: None,
    }
}

fn verify(d: &Device, s: &SignedAssertion) -> SignedPayload {
    let json = serde_json::to_string(&s.envelope).unwrap();
    let parsed = Envelope::parse_json(&json).expect("envelope parses");
    let vk = sig::public_key_from_spki(&d.ask_public_key_spki().unwrap()).unwrap();
    let dg = verify_native_assertion(&vk, &parsed.payload, &parsed.signature).expect("verifies");
    assert_eq!(dg.to_wire(), s.digest);
    parsed.payload
}

#[test]
fn biometric_false_produces_no_signature_and_keeps_seq() {
    let mut d = device(Platform::AndroidKeystore);
    let r = req(ActionType::MessageSend, conv(), 1);
    let e = d.sign_action(&r, false, NOW).unwrap_err();
    assert!(matches!(e, SimError::BiometricFailed));
    assert_eq!(e.code(), "BIOMETRIC_FAILED");
    assert_eq!(d.seq(), 0);
    let s = d.sign_action(&r, true, NOW).unwrap();
    assert_eq!(s.seq, 1);
    assert_eq!(d.seq(), 1);
    verify(&d, &s);
}

#[test]
fn seq_strictly_increasing_and_assertions_verify() {
    for platform in [Platform::AndroidKeystore, Platform::IosSe] {
        let mut d = device(platform);
        let mut last = 0;
        for n in 1..=12u8 {
            let at = [ActionType::MessageSend, ActionType::CallPlace][n as usize % 2];
            let s = d.sign_action(&req(at, conv(), n), true, NOW).unwrap();
            let p = verify(&d, &s);
            let seq = p.common().seq.unwrap();
            assert!(seq > last, "seq must strictly increase");
            assert_eq!(seq, s.seq);
            last = seq;
            // A failed prompt in between never consumes a seq value.
            let _ = d.sign_action(&req(at, conv(), n), false, NOW);
        }
    }
}

#[test]
fn biometric_set_change_invalidates_forever() {
    let mut d = device(Platform::IosSe);
    d.sign_action(&req(ActionType::MessageSend, conv(), 1), true, NOW)
        .unwrap();
    d.biometric_set_changed();
    assert_eq!(d.ask_status(), AskStatus::Invalidated);
    assert_eq!(d.status().ask_status, "INVALIDATED");
    for _ in 0..3 {
        let e = d
            .sign_action(&req(ActionType::MessageSend, conv(), 2), true, NOW)
            .unwrap_err();
        assert!(matches!(e, SimError::KeyInvalidated));
        d.unlock();
    }
    // Management and batch signatures are refused too, and seq is frozen.
    let mut m = req(ActionType::MessageSend, conv(), 3);
    m.action_type = None;
    m.mgmt_type = Some(MgmtType::ReenrollGrant);
    assert!(matches!(
        d.sign_mgmt(&m, true, NOW),
        Err(SimError::KeyInvalidated)
    ));
    assert_eq!(d.seq(), 1);
    // Persisted state stays invalidated.
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("dev.json");
    d.save(&p).unwrap();
    let mut back = Device::load(&p).unwrap();
    assert_eq!(back.ask_status(), AskStatus::Invalidated);
    assert!(matches!(
        back.sign_action(&req(ActionType::MessageSend, conv(), 4), true, NOW),
        Err(SimError::KeyInvalidated)
    ));
    let text = std::fs::read_to_string(&p).unwrap();
    assert!(text.contains("\"ask\": null"), "the ASK must be destroyed");
}

#[test]
fn locked_device_and_lockout_refuse_ask() {
    let mut d = device(Platform::AndroidKeystore);
    d.lock();
    let r = req(
        ActionType::PostCreate,
        Target::new(TargetType::Timeline, id(IdKind::User, 1)).unwrap(),
        1,
    );
    assert!(matches!(
        d.sign_action(&r, true, NOW),
        Err(SimError::DeviceLocked)
    ));
    d.unlock();
    for _ in 0..5 {
        assert!(matches!(
            d.sign_action(&r, false, NOW),
            Err(SimError::BiometricFailed)
        ));
    }
    assert!(matches!(
        d.sign_action(&r, true, NOW),
        Err(SimError::BiometricLockout)
    ));
    assert_eq!(d.seq(), 0);
    d.unlock(); // passcode re-enables biometry but signs nothing
    assert_eq!(d.seq(), 0);
    assert_eq!(d.sign_action(&r, true, NOW).unwrap().seq, 1);
}

#[test]
fn unbound_device_cannot_sign() {
    let mut d = Device::new(
        Platform::AndroidKeystore,
        DeviceMetadata {
            model: "m".into(),
            os_version: "o".into(),
            app_version: "a".into(),
            name: "n".into(),
        },
    )
    .unwrap();
    assert!(matches!(
        d.sign_action(&req(ActionType::MessageSend, conv(), 1), true, NOW),
        Err(SimError::NotBound)
    ));
}

#[test]
fn invalid_requests_are_rejected_before_the_prompt() {
    let mut d = device(Platform::AndroidKeystore);
    // Wrong target type for the action.
    let r = req(
        ActionType::MessageSend,
        Target::new(TargetType::Post, id(IdKind::Post, 1)).unwrap(),
        1,
    );
    assert!(d.sign_action(&r, true, NOW).is_err());
    // Grace on a non-message action.
    let mut r = req(ActionType::CallPlace, conv(), 2);
    r.grace = Some(GraceAsk {
        x_s: 60,
        y_max: 5,
        policy_version: 1,
    });
    assert!(matches!(
        d.sign_action(&r, true, NOW),
        Err(SimError::GraceNotAllowed(_))
    ));
    // Grace beyond hard maximums.
    let mut r = req(ActionType::MessageSend, conv(), 3);
    r.grace = Some(GraceAsk {
        x_s: 121,
        y_max: 5,
        policy_version: 1,
    });
    assert!(d.sign_action(&r, true, NOW).is_err());
    // MESSAGE_SEND_GRACE is never ASK-signed.
    assert!(d
        .sign_action(&req(ActionType::MessageSendGrace, conv(), 4), true, NOW)
        .is_err());
    assert_eq!(d.seq(), 0);
    assert_eq!(d.status().failed_attempts, 0, "no prompt was shown");
}

#[test]
fn mgmt_and_batch_verify() {
    let mut d = device(Platform::AndroidKeystore);
    let mut m = req(
        ActionType::MessageSend,
        Target::new(TargetType::Credential, id(IdKind::Credential, 7)).unwrap(),
        1,
    );
    m.action_type = None;
    m.mgmt_type = Some(MgmtType::DeviceRevoke);
    let s = d.sign_mgmt(&m, true, NOW).unwrap();
    assert_eq!(s.envelope.signed_payload["mgmt_type"], "DEVICE_REVOKE");
    verify(&d, &s);

    let post = |n| Target::new(TargetType::Post, id(IdKind::Post, n)).unwrap();
    let b = BatchRequest {
        actions: (1..=10)
            .map(|n| BatchItemRequest {
                action_type: ActionType::ReactionSet,
                target: post(n),
                content_hash: Sha256Hash::of(b"{\"reaction\":\"LIKE\"}").to_wire(),
                nonce: None,
            })
            .collect(),
        challenge_id: id(IdKind::Challenge, 50),
        challenge: pulse_core::encoding::b64url_encode(&[50; 32]),
        client_action_id: None,
        client_ts: None,
        force_seq: None,
    };
    let s = d.sign_batch(&b, true, NOW).unwrap();
    assert_eq!(s.seq, 2);
    assert!(matches!(verify(&d, &s), SignedPayload::Batch(ref bp) if bp.actions.len() == 10));
    let mut big = b.clone();
    big.actions.push(big.actions[0].clone());
    assert!(d.sign_batch(&big, true, NOW).is_err(), "11 items refused");
}

#[test]
fn force_seq_models_counter_rollback() {
    let mut d = device(Platform::AndroidKeystore);
    for n in 1..=3 {
        d.sign_action(&req(ActionType::MessageSend, conv(), n), true, NOW)
            .unwrap();
    }
    let mut r = req(ActionType::MessageSend, conv(), 9);
    r.force_seq = Some(2);
    let s = d.sign_action(&r, true, NOW).unwrap();
    assert_eq!(verify(&d, &s).common().seq, Some(2));
}

#[test]
fn dpop_proof_verifies_with_its_jwk() {
    use p256::ecdsa::signature::Verifier;
    let d = device(Platform::AndroidKeystore);
    let jwt = pulse_sim::keys::dpop_proof(
        d.dpop_key(),
        "POST",
        "https://api.pulse.test/v1/x",
        NOW / 1000,
        None,
        None,
    )
    .unwrap();
    let parts: Vec<&str> = jwt.split('.').collect();
    assert_eq!(parts.len(), 3);
    let header: serde_json::Value =
        serde_json::from_slice(&b64url_decode(parts[0]).unwrap()).unwrap();
    assert_eq!(header["typ"], "dpop+jwt");
    let jwk = &header["jwk"];
    let mut sec1 = vec![4u8];
    sec1.extend(b64url_decode(jwk["x"].as_str().unwrap()).unwrap());
    sec1.extend(b64url_decode(jwk["y"].as_str().unwrap()).unwrap());
    let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1).unwrap();
    let sig = p256::ecdsa::Signature::from_slice(&b64url_decode(parts[2]).unwrap()).unwrap();
    vk.verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig)
        .unwrap();
}

#[allow(dead_code)]
fn grace_env_parse(s: &SignedGrace) -> (pulse_core::payload::GracePayload, Vec<u8>) {
    GraceEnvelope::parse_json(&serde_json::to_string(&s.envelope).unwrap()).unwrap()
}

#[test]
fn grace_signature_verifies_only_as_grace() {
    let mut d = device(Platform::AndroidKeystore);
    let mut r = req(ActionType::MessageSend, conv(), 1);
    r.grace = Some(GraceAsk {
        x_s: 60,
        y_max: 3,
        policy_version: 7,
    });
    let a = d.sign_action(&r, true, NOW).unwrap();
    let g = d
        .sign_grace(
            &GraceRequest {
                anchor_assertion_id: Some(id(IdKind::Assertion, 1)),
                content_hash: Sha256Hash::of(b"x").to_wire(),
                content_len: Some(100),
                client_action_id: None,
                client_ts: None,
            },
            NOW + 1000,
        )
        .unwrap();
    let (p, sigb) = grace_env_parse(&g);
    let gk = sig::public_key_from_spki(&b64url_decode(&a.grace.unwrap().gk_pub).unwrap()).unwrap();
    verify_grace_assertion(&gk, &p, &sigb).unwrap();
    // The GK signature over the GA digest never verifies as an AA assertion.
    let ask = sig::public_key_from_spki(&d.ask_public_key_spki().unwrap()).unwrap();
    assert!(verify_grace_assertion(&ask, &p, &sigb).is_err());
    let anchor = Envelope::parse_json(&serde_json::to_string(&a.envelope).unwrap()).unwrap();
    assert!(verify_native_assertion(&gk, &anchor.payload, &sigb).is_err());
}

#[test]
fn offline_outbox_flushes_as_one_message_send_batch() {
    use pulse_sim::outbox::{OutboxFlushRequest, OutboxItem};
    let mut d = device(Platform::IosSe);
    let item = |n: u8| OutboxItem {
        conversation_id: id(IdKind::Conversation, n),
        content_hash: Sha256Hash::of(&[n]).to_wire(),
        nonce: None,
    };
    // Nothing to flush yet.
    let flush = OutboxFlushRequest {
        challenge_id: id(IdKind::Challenge, 60),
        challenge: pulse_core::encoding::b64url_encode(&[60; 32]),
        client_action_id: None,
    };
    assert!(d.outbox_flush(&flush, true, NOW).is_err());
    for n in 1..=10 {
        assert_eq!(d.outbox_queue(item(n)).unwrap(), n as usize);
    }
    assert!(d.outbox_queue(item(11)).is_err(), "11th item refused");
    // Invalid items are refused at queue time.
    let mut bad = item(1);
    bad.content_hash = "md5:abc".into();
    assert!(d.outbox_queue(bad).is_err());

    // A failed prompt signs nothing and keeps the outbox.
    assert!(matches!(
        d.outbox_flush(&flush, false, NOW),
        Err(SimError::BiometricFailed)
    ));
    assert_eq!(d.outbox_items().len(), 10);

    let out = d.outbox_flush(&flush, true, NOW).unwrap();
    assert_eq!(out.items.len(), 10);
    assert!(d.outbox_items().is_empty());
    match verify(&d, &out.assertion) {
        SignedPayload::Batch(bp) => {
            assert_eq!(bp.actions.len(), 10);
            assert!(bp
                .actions
                .iter()
                .all(|a| a.action_type == ActionType::MessageSend));
            assert_eq!(bp.actions[3].content_hash, item(4).content_hash);
        }
        other => panic!("not a batch: {other:?}"),
    }
    assert!(out.assertion.envelope.signed_payload.get("grace").is_none());
}
