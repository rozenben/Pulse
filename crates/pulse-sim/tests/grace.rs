//! Grace Key lifecycle on the device (§5.6.3, §5.6.5).

use pulse_core::digest::verify_grace_assertion;
use pulse_core::encoding::{b64url_decode, b64url_encode, Sha256Hash};
use pulse_core::enrollment::Platform;
use pulse_core::envelope::GraceEnvelope;
use pulse_core::ids::{IdKind, PulseId};
use pulse_core::sig;
use pulse_core::types::{ActionType, Target, TargetType};
use pulse_sim::requests::*;
use pulse_sim::{Device, SimError};

const NOW: i64 = 1_767_225_600_000;

fn id(kind: IdKind, n: u8) -> String {
    PulseId::from_parts(kind, 1_767_225_600_000, [n; 10]).to_wire()
}

fn device() -> Device {
    let mut d = Device::new(Platform::IosSe, Device::default_metadata(Platform::IosSe)).unwrap();
    d.bind(&id(IdKind::User, 1), &id(IdKind::Credential, 2), None)
        .unwrap();
    d
}

fn anchor(d: &mut Device, n: u8, grace: Option<GraceAsk>) -> SignedAssertion {
    let r = SingleRequest {
        action_type: Some(ActionType::MessageSend),
        mgmt_type: None,
        target: Target::new(TargetType::Conversation, id(IdKind::Conversation, 9)).unwrap(),
        content_hash: Sha256Hash::of(&[n]).to_wire(),
        challenge_id: id(IdKind::Challenge, n),
        challenge: b64url_encode(&[n; 32]),
        client_action_id: None,
        client_ts: None,
        grace,
        force_seq: None,
    };
    d.sign_action(&r, true, NOW).unwrap()
}

fn ask(x_s: u32, y_max: u32) -> Option<GraceAsk> {
    Some(GraceAsk {
        x_s,
        y_max,
        policy_version: 7,
    })
}

fn greq(aid: Option<String>, n: u8) -> GraceRequest {
    GraceRequest {
        anchor_assertion_id: aid,
        content_hash: Sha256Hash::of(&[100 + n]).to_wire(),
        content_len: Some(200),
        client_action_id: None,
        client_ts: None,
    }
}

#[test]
fn gk_signs_without_biometric_chain_links_and_ends_at_y() {
    let mut d = device();
    let a = anchor(&mut d, 1, ask(60, 3));
    let offer = a.grace.clone().unwrap();
    assert_eq!(a.envelope.signed_payload["grace"]["gk_pub"], offer.gk_pub);
    let gk = sig::public_key_from_spki(&b64url_decode(&offer.gk_pub).unwrap()).unwrap();
    let aid = id(IdKind::Assertion, 1);
    let mut prev = a.digest.clone();
    for i in 1..=3u32 {
        let g = d
            .sign_grace(
                &greq((i == 1).then(|| aid.clone()), i as u8),
                NOW + i as i64 * 1000,
            )
            .unwrap();
        let (p, s) =
            GraceEnvelope::parse_json(&serde_json::to_string(&g.envelope).unwrap()).unwrap();
        assert_eq!(p.grace_index, i);
        assert_eq!(p.prev_digest, prev);
        assert_eq!(p.anchor_assertion_id, aid);
        assert!(p.client_ts - NOW <= 60_000);
        let dg = verify_grace_assertion(&gk, &p, &s).unwrap();
        assert_eq!(dg.to_wire(), g.digest);
        prev = g.digest.clone();
        assert_eq!(g.chain_ended, i == 3);
    }
    // Y used: the GK is gone.
    assert!(d.status().grace.is_none());
    assert!(matches!(
        d.sign_grace(&greq(None, 9), NOW + 5000),
        Err(SimError::GraceNotActive)
    ));
}

#[test]
fn gk_refuses_while_locked_and_resumes_after_unlock() {
    let mut d = device();
    anchor(&mut d, 1, ask(60, 5));
    d.lock();
    assert!(matches!(
        d.sign_grace(&greq(Some(id(IdKind::Assertion, 1)), 1), NOW + 1000),
        Err(SimError::DeviceLocked)
    ));
    d.unlock();
    let g = d
        .sign_grace(&greq(Some(id(IdKind::Assertion, 1)), 1), NOW + 2000)
        .unwrap();
    assert_eq!(g.grace_index, 1);
}

#[test]
fn chain_end_destroys_gk() {
    for ender in ["grace_end", "background", "biometric_change", "new_anchor"] {
        let mut d = device();
        let a = anchor(&mut d, 1, ask(60, 5));
        let aid = id(IdKind::Assertion, 1);
        d.sign_grace(&greq(Some(aid.clone()), 1), NOW + 1000)
            .unwrap();
        match ender {
            "grace_end" => d.end_grace(),
            "background" => d.background(),
            "biometric_change" => d.biometric_set_changed(),
            _ => {
                // A new MESSAGE_SEND (even without a grant) ends the chain.
                anchor(&mut d, 2, None);
            }
        }
        assert!(d.status().grace.is_none(), "{ender}");
        assert!(
            matches!(
                d.sign_grace(&greq(Some(aid.clone()), 2), NOW + 2000),
                Err(SimError::GraceNotActive)
            ),
            "{ender}"
        );
        let st = serde_json::to_string(&d).unwrap();
        // No trace of the old chain's key remains in device state.
        assert!(!st.contains(&a.grace.unwrap().gk_pub), "{ender}");
    }
}

#[test]
fn new_anchor_replaces_chain_with_fresh_gk() {
    let mut d = device();
    d.pregen_gk();
    assert!(d.status().pending_gk);
    let a1 = anchor(&mut d, 1, ask(60, 5));
    assert!(!d.status().pending_gk, "pre-generated GK consumed");
    let a2 = anchor(&mut d, 2, ask(60, 5));
    assert_ne!(a1.grace.unwrap().gk_pub, a2.grace.as_ref().unwrap().gk_pub);
    let st = d.status().grace.unwrap();
    assert_eq!(st.anchor_digest, a2.digest);
    assert_eq!(st.next_index, 1);
}

#[test]
fn client_stops_two_seconds_before_expiry() {
    let mut d = device();
    anchor(&mut d, 1, ask(15, 5));
    let aid = Some(id(IdKind::Assertion, 1));
    d.sign_grace(&greq(aid.clone(), 1), NOW + 12_000).unwrap();
    assert!(matches!(
        d.sign_grace(&greq(None, 2), NOW + 13_001),
        Err(SimError::GraceExpired)
    ));
    assert!(d.status().grace.is_none(), "expiry ends the chain");
}

#[test]
fn grace_refuses_mismatched_anchor_and_oversize_content() {
    let mut d = device();
    anchor(&mut d, 1, ask(60, 5));
    assert!(
        d.sign_grace(&greq(None, 1), NOW).is_err(),
        "first message needs the anchor id"
    );
    d.sign_grace(&greq(Some(id(IdKind::Assertion, 1)), 1), NOW)
        .unwrap();
    assert!(d
        .sign_grace(&greq(Some(id(IdKind::Assertion, 2)), 2), NOW)
        .is_err());
    let mut big = greq(None, 3);
    big.content_len = Some(4097);
    assert!(matches!(
        d.sign_grace(&big, NOW),
        Err(SimError::GraceNotAllowed(_))
    ));
}

#[test]
fn anchor_without_grant_opens_no_window() {
    let mut d = device();
    let a = anchor(&mut d, 1, None);
    assert!(a.grace.is_none());
    assert!(a.envelope.signed_payload.get("grace").is_none());
    assert!(matches!(
        d.sign_grace(&greq(Some(id(IdKind::Assertion, 1)), 1), NOW),
        Err(SimError::GraceNotActive)
    ));
}
