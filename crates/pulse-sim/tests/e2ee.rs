//! Simulator E2EE session layer: sessions from verified bundles, capsules
//! both ways with out-of-order delivery, capsule creation only after an ASK
//! signature, and a cancelled prompt consuming no ratchet state.

use pulse_core::encoding::{b64url_decode, Sha256Hash};
use pulse_core::enrollment::Platform;
use pulse_core::ids::{IdKind, PulseId};
use pulse_core::ledger::{LedgerCredential, LedgerView, Role};
use pulse_sim::e2ee::{SendMessageRequest, SentMessage};
use pulse_sim::requests::SingleRequest;
use pulse_sim::{Device, SimError};

const NOW: i64 = 1_767_225_600_000;

fn id(kind: IdKind, n: u8) -> String {
    PulseId::from_parts(kind, NOW as u64 - 5_000, [n; 10]).to_wire()
}

fn device(n: u8) -> Device {
    let p = if n.is_multiple_of(2) {
        Platform::IosSe
    } else {
        Platform::AndroidKeystore
    };
    let mut d = Device::new(p, Device::default_metadata(p)).unwrap();
    d.bind(
        &id(IdKind::User, n),
        &id(IdKind::Credential, n),
        Some(&id(IdKind::Device, n)),
    )
    .unwrap();
    d
}

fn cred(d: &Device) -> String {
    d.identity().unwrap().credential_id.clone()
}

/// The ledger view a peer would have verified for `d`.
fn view(d: &mut Device) -> LedgerView {
    let ids = d.identity().unwrap().clone();
    let ik = d.e2ee_store_mut().unwrap().identity_key();
    LedgerView {
        user_id: ids.user_id.clone(),
        length: 1,
        head: Sha256Hash([0; 32]).to_wire(),
        segments: vec![],
        credentials: vec![LedgerCredential {
            credential_id: ids.credential_id.clone(),
            device_id: ids.device_id.clone(),
            role: Role::Primary,
            public_key: d.status().ask_public_key,
            identity_key: Some(ik),
            segment: 0,
            added_seq: 1,
            added_ts: NOW - 60_000,
            ended_seq: None,
            ended_ts: None,
            ended_by: None,
        }],
    }
}

fn conv() -> String {
    id(IdKind::Conversation, 77)
}

fn send(
    d: &mut Device,
    to: &[String],
    text: &str,
    n: u8,
    bio: bool,
) -> Result<SentMessage, SimError> {
    let req = SendMessageRequest {
        conversation_id: conv(),
        text: text.into(),
        challenge_id: id(IdKind::Challenge, n),
        challenge: pulse_core::encoding::b64url_encode(&[n; 32]),
        recipients: to.to_vec(),
        client_action_id: None,
        client_ts: None,
        grace: None,
    };
    d.send_message(&req, bio, NOW + n as i64)
}

fn open(rx: &mut Device, sender_view: &LedgerView, from: &str, m: &SentMessage) -> String {
    let c = b64url_decode(&m.sealed_content).unwrap();
    let mine = cred(rx);
    let cap = m.capsules.iter().find(|c| c.credential_id == mine).unwrap();
    rx.open_message(sender_view, from, &conv(), &c, &cap.message)
        .unwrap()
        .text
}

fn pair() -> (Device, Device, LedgerView, LedgerView) {
    let (mut a, mut b) = (device(1), device(2));
    let (va, vb) = (view(&mut a), view(&mut b));
    let bundle = b.local_bundle(true).unwrap();
    a.session_init_with_view(&bundle, &vb).unwrap();
    (a, b, va, vb)
}

#[test]
fn capsules_both_directions_out_of_order() {
    let (mut a, mut b, va, vb) = pair();
    let (ca, cb) = (cred(&a), cred(&b));
    let m: Vec<_> = (1..=3)
        .map(|i| send(&mut a, std::slice::from_ref(&cb), &format!("a{i}"), i, true).unwrap())
        .collect();
    assert_eq!(open(&mut b, &va, &ca, &m[2]), "a3");
    assert_eq!(open(&mut b, &va, &ca, &m[0]), "a1");
    // B replies before reading a2.
    let r: Vec<_> = (11..=13)
        .map(|i| send(&mut b, std::slice::from_ref(&ca), &format!("b{i}"), i, true).unwrap())
        .collect();
    assert_eq!(open(&mut b, &va, &ca, &m[1]), "a2");
    assert_eq!(open(&mut a, &vb, &cb, &r[1]), "b12");
    assert_eq!(open(&mut a, &vb, &cb, &r[0]), "b11");
    let m4 = send(&mut a, std::slice::from_ref(&cb), "a4", 4, true).unwrap();
    assert!(
        m4.capsules[0].message.prekey.is_none(),
        "session confirmed by reply"
    );
    assert_eq!(open(&mut a, &vb, &cb, &r[2]), "b13");
    assert_eq!(open(&mut b, &va, &ca, &m4), "a4");
    // Replay of an already-delivered capsule is refused.
    let c = b64url_decode(&m4.sealed_content).unwrap();
    assert!(b
        .open_message(&va, &ca, &conv(), &c, &m4.capsules[0].message)
        .is_err());
}

#[test]
fn cancelled_biometric_prompt_consumes_no_ratchet_state() {
    let (mut a, mut b, va, _) = pair();
    let cb = cred(&b);
    let before = a.e2ee_store_ref().unwrap().clone();
    let seq = a.seq();
    let err = send(&mut a, std::slice::from_ref(&cb), "nope", 1, false).unwrap_err();
    assert!(matches!(err, SimError::BiometricFailed), "{err:?}");
    assert_eq!(a.e2ee_store_ref().unwrap(), &before, "ratchet untouched");
    assert_eq!(a.seq(), seq);
    // The next approved send still decrypts on the first try.
    let m = send(&mut a, &[cb], "yes", 2, true).unwrap();
    assert_eq!(open(&mut b, &va, &cred(&a), &m), "yes");
}

#[test]
fn send_without_session_fails_before_prompt() {
    let mut a = device(1);
    let seq = a.seq();
    let err = send(&mut a, &[id(IdKind::Credential, 9)], "x", 1, true).unwrap_err();
    assert_eq!(err.code(), "INVALID_REQUEST");
    assert_eq!(a.seq(), seq, "no signature was produced");
}

#[test]
fn capsule_needs_own_ask_signature_covering_it() {
    let (mut a, b, _, _) = pair();
    let mut other = device(3);
    let cb = cred(&b);
    let m = send(&mut a, std::slice::from_ref(&cb), "hello", 1, true).unwrap();
    let c = b64url_decode(&m.sealed_content).unwrap();
    let k_c = {
        // Recover the capsule from B's perspective is not possible here;
        // build a capsule for a different content hash instead.
        pulse_core::sealed::Capsule {
            k_c: [7; 32],
            content_hash: Sha256Hash::of(b"other"),
        }
    };
    let env = m.assertion.envelope.clone().validate().unwrap();
    // Assertion does not cover this capsule.
    assert!(a
        .encrypt_capsules(&env, &k_c, std::slice::from_ref(&cb))
        .is_err());
    // An assertion signed by another device is refused.
    let foreign = other
        .sign_action(
            &SingleRequest {
                action_type: Some(pulse_core::types::ActionType::MessageSend),
                mgmt_type: None,
                target: pulse_core::types::Target::new(
                    pulse_core::types::TargetType::Conversation,
                    conv(),
                )
                .unwrap(),
                content_hash: Sha256Hash::of(&c).to_wire(),
                challenge_id: id(IdKind::Challenge, 5),
                challenge: pulse_core::encoding::b64url_encode(&[5; 32]),
                client_action_id: None,
                client_ts: None,
                grace: None,
                force_seq: None,
            },
            true,
            NOW,
        )
        .unwrap();
    let fenv = foreign.envelope.validate().unwrap();
    let cap = pulse_core::sealed::Capsule {
        k_c: [1; 32],
        content_hash: Sha256Hash::of(&c),
    };
    let before = a.e2ee_store_ref().unwrap().clone();
    assert!(a
        .encrypt_capsules(&fenv, &cap, std::slice::from_ref(&cb))
        .is_err());
    // A tampered signature on our own envelope is refused.
    let mut bad = m.assertion.envelope.clone();
    let mut sig = b64url_decode(&bad.signature).unwrap();
    let last = sig.len() - 1;
    sig[last] ^= 1;
    bad.signature = pulse_core::encoding::b64url_encode(&sig);
    if let Ok(benv) = bad.validate() {
        assert!(a.encrypt_capsules(&benv, &cap, &[cb]).is_err());
    }
    assert_eq!(a.e2ee_store_ref().unwrap(), &before);
}

#[test]
fn bundle_not_cross_signed_by_ledgered_ask_rejected() {
    let (mut a, mut b) = (device(1), device(2));
    let mut mallory = device(4);
    let vb = view(&mut b);
    // Identity xsig over a different ASK (Mallory's) is not accepted.
    let mut bundle = b.local_bundle(true).unwrap();
    bundle.identity_xsig = mallory.identity_xsig().unwrap();
    assert!(a.session_init_with_view(&bundle, &vb).is_err());
    // Mallory's identity key substituted into Bob's bundle.
    let mut swapped = b.local_bundle(false).unwrap();
    let mb = mallory.local_bundle(false).unwrap();
    swapped.identity_key = mb.identity_key;
    swapped.signed_prekey = mb.signed_prekey;
    swapped.identity_xsig = mb.identity_xsig;
    assert!(a.session_init_with_view(&swapped, &vb).is_err());
    assert!(a.e2ee_store_ref().unwrap().session_peers().is_empty());
    // The genuine bundle works.
    let good = b.local_bundle(true).unwrap();
    a.session_init_with_view(&good, &vb).unwrap();
}

#[test]
fn wrong_sealed_content_consumes_no_state_and_sessions_persist() {
    let (mut a, mut b, va, _) = pair();
    let (ca, cb) = (cred(&a), cred(&b));
    let m = send(&mut a, std::slice::from_ref(&cb), "persist", 1, true).unwrap();
    let mut c = b64url_decode(&m.sealed_content).unwrap();
    let last = c.len() - 1;
    c[last] ^= 0x80;
    let before = b.e2ee_store_ref().cloned();
    assert!(b
        .open_message(&va, &ca, &conv(), &c, &m.capsules[0].message)
        .is_err());
    assert_eq!(b.e2ee_store_ref().cloned(), before);
    // Persist and reload both devices; the session survives.
    let dir = tempfile::tempdir().unwrap();
    let (pa, pb) = (dir.path().join("a.json"), dir.path().join("b.json"));
    a.save(&pa).unwrap();
    b.save(&pb).unwrap();
    let (mut a, mut b) = (Device::load(&pa).unwrap(), Device::load(&pb).unwrap());
    assert_eq!(open(&mut b, &va, &ca, &m), "persist");
    assert!(a.e2ee_store_ref().unwrap().has_session(&cb));
    let m2 = send(&mut a, &[cb], "again", 2, true).unwrap();
    assert_eq!(open(&mut b, &va, &ca, &m2), "again");
}
