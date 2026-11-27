//! M15 recipient chain verification against a hostile server and a
//! modified sender app: every malformed chain is dropped and reported and
//! never rendered (INV-27, §5.6.3).
//!
//! The "rogue" sender's ledgered ASK and its Grace Key are test-held keys,
//! so the tests can sign anchors and grace messages that an honest
//! simulator would refuse to produce (index beyond `y_max`, `client_ts`
//! beyond `x_s`, media content), while capsules still travel over the
//! sender device's real ratchet session.

mod common;

use common::*;
use p256::ecdsa::SigningKey;
use pulse_client::store_grace::LocalPolicy;
use pulse_client::{Client, InboxItem, ItemOutcome};
use pulse_core::digest::{assertion_digest, grace_digest, sign_assertion, sign_grace};
use pulse_core::encoding::{b64url_encode, Sha256Hash};
use pulse_core::enrollment::Platform;
use pulse_core::ids::{uuid_v7, IdKind};
use pulse_core::payload::{GracePayload, SignedPayload};
use pulse_core::ratchet::RatchetMessage;
use pulse_core::sealed::Capsule;
use pulse_core::sealed::{self, BodyKind};
use pulse_core::sig::public_key_to_spki;
use rand_core::OsRng;
use serde_json::{json, Value};

struct Rogue {
    ask: SigningKey,
    gk: SigningKey,
    conv: String,
    seq: i64,
    anchor_ts: i64,
    anchor_id: String,
    last: Sha256Hash,
}

fn dropped_code(o: &ItemOutcome) -> String {
    match o {
        ItemOutcome::Dropped { report } => report.code.clone(),
        other => panic!("expected a drop, got {other:?}"),
    }
}

fn setup() -> (Shared, Client<FakeApi>, Client<FakeApi>, Rogue) {
    let st = new_state();
    let mallory = user(&st, Platform::IosSe);
    let bob = user(&st, Platform::AndroidKeystore);
    let conv = conversation(&st, &[&mallory, &bob]);
    let ask = SigningKey::random(&mut OsRng);
    st.borrow_mut()
        .ledgers
        .get_mut(&mallory.api.user_id)
        .unwrap()
        .credentials[0]
        .public_key = b64url_encode(&public_key_to_spki(ask.verifying_key()));
    let r = Rogue {
        ask,
        gk: SigningKey::random(&mut OsRng),
        conv,
        seq: 0,
        anchor_ts: NOW,
        anchor_id: String::new(),
        last: Sha256Hash([0; 32]),
    };
    (st, mallory, bob, r)
}

fn ensure_session(st: &Shared, from: &mut Client<FakeApi>, to: &Client<FakeApi>) {
    if from.device.e2ee_store_mut().unwrap().has_session(&cred(to)) {
        return;
    }
    let (b, v) = {
        let s = st.borrow();
        (
            s.bundles[&to.api.user_id][0].clone(),
            s.ledgers[&to.api.user_id].clone(),
        )
    };
    from.device.session_init_with_view(&b, &v).unwrap();
}

fn item(
    from: &Client<FakeApi>,
    r: &mut Rogue,
    c: &[u8],
    assertion: Value,
    aid: &str,
    capsule: Value,
) -> InboxItem {
    r.seq += 1;
    InboxItem {
        item_id: id(IdKind::Message),
        message_id: id(IdKind::Message),
        conversation_id: r.conv.clone(),
        conversation_seq: r.seq,
        sender_user_id: from.api.user_id.clone(),
        sender_device_id: from.api.device_id.clone(),
        server_ts: NOW,
        sealed_content: b64url_encode(c),
        content_hash: Sha256Hash::of(c).to_wire(),
        assertion,
        assertion_id: aid.into(),
        bav_receipt_sig: String::new(),
        capsule,
        action_type: None,
        anchor_assertion_id: None,
        grace_index: None,
    }
}

/// An ASK-signed MESSAGE_SEND anchor carrying a grant for the rogue GK.
fn anchor(
    st: &Shared,
    m: &mut Client<FakeApi>,
    bob: &Client<FakeApi>,
    r: &mut Rogue,
    x_s: u32,
    y_max: u32,
) -> InboxItem {
    ensure_session(st, m, bob);
    let ids = m.device.identity().unwrap().clone();
    let s = sealed::seal(
        &sealed::pad(BodyKind::Text, b"anchor").unwrap(),
        &r.conv,
        &ids.credential_id,
    )
    .unwrap();
    let p = SignedPayload::from_value(&json!({
        "v": 1, "action_type": "MESSAGE_SEND", "actor_id": ids.user_id,
        "credential_id": ids.credential_id, "target": {"type": "conversation", "id": r.conv},
        "content_hash": s.content_hash.to_wire(), "challenge_id": id(IdKind::Challenge),
        "challenge": b64url_encode(&[9; 32]), "client_action_id": uuid_v7(NOW as u64, [1; 10]).to_string(),
        "client_ts": r.anchor_ts, "seq": 1,
        "grace": {"gk_pub": b64url_encode(&public_key_to_spki(r.gk.verifying_key())),
                  "x_s": x_s, "y_max": y_max, "policy_version": 1},
    }))
    .unwrap();
    let env = json!({
        "version": 1, "format": "pulse-native-v1", "credential_id": ids.credential_id,
        "challenge_id": p.common().challenge_id, "signed_payload": p.to_value(),
        "signature": b64url_encode(&sign_assertion(&r.ask, &p)),
    });
    // The sender device refuses to encrypt a capsule for an ASK assertion
    // its own key did not sign, so the rogue app moves the capsule over the
    // real session through the grace path with a throwaway GK.
    let cap = capsule_on_session(m, &cred(bob), &r.conv, &s.capsule());
    r.anchor_id = id(IdKind::Assertion);
    r.last = assertion_digest(&p);
    let aid = r.anchor_id.clone();
    item(m, r, &s.c, env, &aid, serde_json::to_value(&cap).unwrap())
}

/// A GK-signed grace message; `index`/`prev`/`ts` default to the honest values.
fn grace(
    m: &mut Client<FakeApi>,
    bob: &Client<FakeApi>,
    r: &mut Rogue,
    kind: BodyKind,
    index: u32,
    ts: i64,
    prev: Option<Sha256Hash>,
) -> InboxItem {
    let ids = m.device.identity().unwrap().clone();
    let body: &[u8] = if kind == BodyKind::Media {
        br#"{"media":[]}"#
    } else {
        b"grace"
    };
    let s = sealed::seal(
        &sealed::pad(kind, body).unwrap(),
        &r.conv,
        &ids.credential_id,
    )
    .unwrap();
    let g = GracePayload::from_value(&json!({
        "v": 1, "action_type": "MESSAGE_SEND_GRACE", "actor_id": ids.user_id,
        "credential_id": ids.credential_id, "target": {"type": "conversation", "id": r.conv},
        "content_hash": s.content_hash.to_wire(), "anchor_assertion_id": r.anchor_id,
        "grace_index": index, "prev_digest": prev.unwrap_or(r.last).to_wire(),
        "client_action_id": uuid_v7(ts as u64, [index as u8; 10]).to_string(), "client_ts": ts,
    }))
    .unwrap();
    let sig = sign_grace(&r.gk, &g);
    r.last = grace_digest(&g);
    let cap = m
        .device
        .e2ee_store_mut()
        .unwrap()
        .encrypt_capsule_grace(&cred(bob), &s.capsule(), &g, &sig, r.gk.verifying_key())
        .unwrap();
    let env =
        json!({"version": 1, "signed_payload": g.to_value(), "signature": b64url_encode(&sig)});
    let aid = id(IdKind::Assertion);
    item(m, r, &s.c, env, &aid, serde_json::to_value(&cap).unwrap())
}

fn capsule_on_session(
    from: &mut Client<FakeApi>,
    to: &str,
    conv: &str,
    capsule: &Capsule,
) -> RatchetMessage {
    let ids = from.device.identity().unwrap().clone();
    let gk = SigningKey::random(&mut OsRng);
    let g = GracePayload::from_value(&json!({
        "v": 1, "action_type": "MESSAGE_SEND_GRACE", "actor_id": ids.user_id,
        "credential_id": ids.credential_id, "target": {"type": "conversation", "id": conv},
        "content_hash": capsule.content_hash.to_wire(), "anchor_assertion_id": id(IdKind::Assertion),
        "grace_index": 1, "prev_digest": Sha256Hash([1; 32]).to_wire(),
        "client_action_id": uuid_v7(NOW as u64, [7; 10]).to_string(), "client_ts": NOW,
    }))
    .unwrap();
    let sig = sign_grace(&gk, &g);
    from.device
        .e2ee_store_mut()
        .unwrap()
        .encrypt_capsule_grace(to, capsule, &g, &sig, gk.verifying_key())
        .unwrap()
}

fn rendered(bob: &Client<FakeApi>, conv: &str) -> usize {
    bob.timeline(conv).unwrap().len()
}

#[test]
fn well_formed_rogue_chain_is_accepted_as_a_baseline() {
    let (st, mut m, mut bob, mut r) = setup();
    let a = anchor(&st, &mut m, &bob, &mut r, 60, 5);
    let g = grace(&mut m, &bob, &mut r, BodyKind::Text, 1, NOW + 1_000, None);
    assert!(matches!(
        bob.process_message(&a).unwrap(),
        ItemOutcome::Accepted { .. }
    ));
    assert!(matches!(
        bob.process_message(&g).unwrap(),
        ItemOutcome::Accepted { .. }
    ));
    assert_eq!(rendered(&bob, &r.conv), 2);
}

#[test]
fn grace_without_its_anchor_is_dropped_and_reported() {
    let (st, mut m, mut bob, mut r) = setup();
    let _withheld = anchor(&st, &mut m, &bob, &mut r, 60, 5);
    let g = grace(&mut m, &bob, &mut r, BodyKind::Text, 1, NOW + 1_000, None);
    assert_eq!(
        dropped_code(&bob.process_message(&g).unwrap()),
        "GRACE_ANCHOR_MISSING"
    );
    assert_eq!(rendered(&bob, &r.conv), 0);
    assert_eq!(bob.store.reports().unwrap().len(), 1);
    assert!(!acked(&st, &bob, &g.message_id));
}

#[test]
fn broken_link_is_dropped() {
    let (st, mut m, mut bob, mut r) = setup();
    let a = anchor(&st, &mut m, &bob, &mut r, 60, 5);
    bob.process_message(&a).unwrap();
    // Wrong prev_digest at the right index.
    let g = grace(
        &mut m,
        &bob,
        &mut r,
        BodyKind::Text,
        1,
        NOW + 1_000,
        Some(Sha256Hash([7; 32])),
    );
    assert_eq!(
        dropped_code(&bob.process_message(&g).unwrap()),
        "GRACE_CHAIN_INVALID"
    );
    // Server withholds #1 and delivers #2 (genuinely linked to #1).
    let (st2, mut m2, mut bob2, mut r2) = setup();
    let a2 = anchor(&st2, &mut m2, &bob2, &mut r2, 60, 5);
    bob2.process_message(&a2).unwrap();
    let _g1 = grace(
        &mut m2,
        &bob2,
        &mut r2,
        BodyKind::Text,
        1,
        NOW + 1_000,
        None,
    );
    let g2 = grace(
        &mut m2,
        &bob2,
        &mut r2,
        BodyKind::Text,
        2,
        NOW + 2_000,
        None,
    );
    assert_eq!(
        dropped_code(&bob2.process_message(&g2).unwrap()),
        "GRACE_CHAIN_INVALID"
    );
    assert_eq!(rendered(&bob, &r.conv), 1);
    assert_eq!(rendered(&bob2, &r2.conv), 1);
    let _ = st;
}

#[test]
fn index_beyond_y_max_is_dropped() {
    let (st, mut m, mut bob, mut r) = setup();
    let a = anchor(&st, &mut m, &bob, &mut r, 60, 1);
    let g1 = grace(&mut m, &bob, &mut r, BodyKind::Text, 1, NOW + 1_000, None);
    let g2 = grace(&mut m, &bob, &mut r, BodyKind::Text, 2, NOW + 2_000, None);
    bob.process_message(&a).unwrap();
    assert!(matches!(
        bob.process_message(&g1).unwrap(),
        ItemOutcome::Accepted { .. }
    ));
    assert_eq!(
        dropped_code(&bob.process_message(&g2).unwrap()),
        "GRACE_CHAIN_INVALID"
    );
    assert_eq!(rendered(&bob, &r.conv), 2);
}

#[test]
fn client_ts_beyond_x_s_is_dropped() {
    let (st, mut m, mut bob, mut r) = setup();
    let a = anchor(&st, &mut m, &bob, &mut r, 15, 5);
    let g = grace(&mut m, &bob, &mut r, BodyKind::Text, 1, NOW + 15_001, None);
    bob.process_message(&a).unwrap();
    assert_eq!(
        dropped_code(&bob.process_message(&g).unwrap()),
        "GRACE_CHAIN_INVALID"
    );
    assert_eq!(rendered(&bob, &r.conv), 1);
    assert!(bob.store.reports().unwrap()[0].detail.contains("x_s"));
}

#[test]
fn non_text_grace_content_is_dropped() {
    let (st, mut m, mut bob, mut r) = setup();
    let a = anchor(&st, &mut m, &bob, &mut r, 60, 5);
    let g = grace(&mut m, &bob, &mut r, BodyKind::Media, 1, NOW + 1_000, None);
    bob.process_message(&a).unwrap();
    assert_eq!(
        dropped_code(&bob.process_message(&g).unwrap()),
        "GRACE_CHAIN_INVALID"
    );
    assert_eq!(rendered(&bob, &r.conv), 1);
}

#[test]
fn grant_looser_than_local_policy_is_not_rendered() {
    // Compromised server: it granted 60 s / 5 although bob's own signed
    // policy is 15 s / 1. The server forwards the grace message anyway.
    let (st, mut m, mut bob, mut r) = setup();
    bob.store
        .set_policy(
            "default",
            &LocalPolicy {
                x: 15,
                y: 1,
                policy_version: 2,
            },
        )
        .unwrap();
    let a = anchor(&st, &mut m, &bob, &mut r, 60, 5);
    let g = grace(&mut m, &bob, &mut r, BodyKind::Text, 1, NOW + 1_000, None);
    // The anchor itself is a valid biometric message.
    assert!(matches!(
        bob.process_message(&a).unwrap(),
        ItemOutcome::Accepted { .. }
    ));
    assert_eq!(
        dropped_code(&bob.process_message(&g).unwrap()),
        "GRACE_POLICY_EXCEEDED"
    );
    assert_eq!(rendered(&bob, &r.conv), 1);
}

#[test]
fn honest_sender_against_compromised_server_grant_is_not_rendered() {
    // Same, end to end: the fake server grants beyond the recipient policy.
    let st = new_state();
    st.borrow_mut().grant = Some((60, 5, 1));
    let mut alice = user(&st, Platform::IosSe);
    let mut bob = user(&st, Platform::AndroidKeystore);
    let conv = conversation(&st, &[&alice, &bob]);
    bob.store
        .set_policy(
            &conv,
            &LocalPolicy {
                x: 30,
                y: 2,
                policy_version: 3,
            },
        )
        .unwrap();
    alice.quick_send(&conv, "anchor", true).unwrap();
    alice.quick_send(&conv, "grace", false).unwrap();
    let out = bob.sync().unwrap();
    assert!(matches!(out[0], ItemOutcome::Accepted { .. }));
    assert_eq!(dropped_code(&out[1]), "GRACE_POLICY_EXCEEDED");
    assert_eq!(rendered(&bob, &conv), 1);
}

#[test]
fn grace_signature_never_verifies_as_an_ask_assertion() {
    // A GK-signed payload relabelled as MESSAGE_SEND fails check 3.
    let (st, mut m, mut bob, mut r) = setup();
    let a = anchor(&st, &mut m, &bob, &mut r, 60, 5);
    bob.process_message(&a).unwrap();
    let mut g = grace(&mut m, &bob, &mut r, BodyKind::Text, 1, NOW + 1_000, None);
    g.assertion["signed_payload"]["action_type"] = json!("MESSAGE_SEND");
    assert!(matches!(
        bob.process_message(&g).unwrap(),
        ItemOutcome::Dropped { .. }
    ));
    assert_eq!(rendered(&bob, &r.conv), 1);
}
