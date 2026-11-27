//! Client messaging engine against an in-memory (and, where the test says
//! so, malicious) server: the five §7.3 checks, ack-after-verify (INV-34),
//! drop-and-report (INV-27), delete-for-everyone, gaps and ledger pinning.

mod common;

use common::*;
use p256::ecdsa::SigningKey;
use pulse_client::api::Incoming;
use pulse_client::timeline::{Entry, BADGE_VERIFIED};
use pulse_client::{Client, InboxItem, ItemOutcome};
use pulse_core::encoding::{b64url_encode, Sha256Hash};
use pulse_core::enrollment::Platform;
use pulse_core::ids::{uuid_v7, IdKind};
use pulse_core::payload::{GracePayload, SignedPayload};
use pulse_core::ratchet::RatchetMessage;
use pulse_core::sealed::{self, BodyKind, Capsule};
use pulse_core::types::{ActionType, Target, TargetType};
use pulse_sim::requests::SingleRequest;
use rand_core::OsRng;
use serde_json::{json, Value};

fn setup() -> (Shared, Client<FakeApi>, Client<FakeApi>, String) {
    let st = new_state();
    let alice = user(&st, Platform::IosSe);
    let bob = user(&st, Platform::AndroidKeystore);
    let conv = conversation(&st, &[&alice, &bob]);
    (st, alice, bob, conv)
}

fn uuid7() -> String {
    uuid_v7(NOW as u64, [7; 10]).to_string()
}

fn dropped_code(o: &ItemOutcome) -> String {
    match o {
        ItemOutcome::Dropped { report } => report.code.clone(),
        other => panic!("expected a drop, got {other:?}"),
    }
}

/// Encrypt `capsule` on `from`'s real session with `to` without an ASK
/// signature over it, via the grace path with a throwaway Grace Key. This is
/// how a test "server" that controls a session gets a capsule through.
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
        "client_action_id": uuid7(), "client_ts": NOW,
    }))
    .unwrap();
    let sig = pulse_core::digest::sign_grace(&gk, &g);
    from.device
        .e2ee_store_mut()
        .unwrap()
        .encrypt_capsule_grace(to, capsule, &g, &sig, gk.verifying_key())
        .unwrap()
}

/// Ensure `from` has a session with `to` (from `to`'s bundle and ledger).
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

/// An item as the server would deliver it.
fn item(
    from: &Client<FakeApi>,
    conv: &str,
    seq: i64,
    c: &[u8],
    assertion: Value,
    capsule: &RatchetMessage,
) -> InboxItem {
    InboxItem {
        item_id: id(IdKind::Message),
        message_id: id(IdKind::Message),
        conversation_id: conv.into(),
        conversation_seq: seq,
        sender_user_id: from.api.user_id.clone(),
        sender_device_id: from.api.device_id.clone(),
        server_ts: NOW,
        sealed_content: b64url_encode(c),
        content_hash: Sha256Hash::of(c).to_wire(),
        assertion,
        assertion_id: id(IdKind::Assertion),
        bav_receipt_sig: String::new(),
        capsule: serde_json::to_value(capsule).unwrap(),
        action_type: None,
        anchor_assertion_id: None,
        grace_index: None,
    }
}

/// `from` honestly signs (biometric OK) a MESSAGE_SEND over `c` and
/// encrypts a capsule `{k_c, SHA-256(c)}` for `to`.
fn honest_over(
    st: &Shared,
    from: &mut Client<FakeApi>,
    to: &Client<FakeApi>,
    conv: &str,
    c: &[u8],
    k_c: [u8; 32],
) -> (Value, RatchetMessage) {
    ensure_session(st, from, to);
    let h = Sha256Hash::of(c);
    let signed = from
        .device
        .sign_action(
            &SingleRequest {
                action_type: Some(ActionType::MessageSend),
                mgmt_type: None,
                target: Target::new(TargetType::Conversation, conv).unwrap(),
                content_hash: h.to_wire(),
                challenge_id: id(IdKind::Challenge),
                challenge: b64url_encode(&[9; 32]),
                client_action_id: None,
                client_ts: Some(NOW),
                grace: None,
                force_seq: None,
            },
            true,
            NOW,
        )
        .unwrap();
    let parsed = signed.envelope.clone().validate().unwrap();
    let caps = from
        .device
        .encrypt_capsules(
            &parsed,
            &Capsule {
                k_c,
                content_hash: h,
            },
            &[cred(to)],
        )
        .unwrap();
    (
        serde_json::to_value(&signed.envelope).unwrap(),
        caps[0].message.clone(),
    )
}

fn seal_text(conv: &str, sender_cred: &str, text: &str) -> sealed::Sealed {
    let p = sealed::pad(BodyKind::Text, text.as_bytes()).unwrap();
    sealed::seal(&p, conv, sender_cred).unwrap()
}

fn messages_of(c: &Client<FakeApi>, conv: &str) -> Vec<Entry> {
    c.timeline(conv).unwrap()
}

#[test]
fn alice_to_bob_verified_then_acked() {
    let (st, mut alice, mut bob, conv) = setup();
    let sent = alice.send_text(&conv, "hello bob", true).unwrap();
    assert_eq!(sent.conversation_seq, 1);
    assert!(!acked(&st, &bob, &sent.message_id));
    let out = bob.sync().unwrap();
    assert_eq!(
        out,
        vec![ItemOutcome::Accepted {
            message_id: sent.message_id.clone(),
            acked: true
        }]
    );
    assert!(acked(&st, &bob, &sent.message_id));
    let tl = messages_of(&bob, &conv);
    match &tl[..] {
        [Entry::Message {
            text,
            badge,
            sender_user_id,
            ..
        }] => {
            assert_eq!(text, "hello bob");
            assert_eq!(badge, BADGE_VERIFIED);
            assert_eq!(sender_user_id, &alice.api.user_id);
        }
        other => panic!("timeline {other:?}"),
    }
    // Evidence tuple persisted, with the full assertion and K_c.
    let m = bob.store.message(&sent.message_id).unwrap().unwrap();
    let ev = &m.content.unwrap().evidence;
    assert_eq!(
        ev.assertion,
        alice
            .store
            .message(&sent.message_id)
            .unwrap()
            .unwrap()
            .content
            .unwrap()
            .evidence
            .assertion
    );
    assert!(!ev.k_c.is_empty());
    assert!(bob.store.reports().unwrap().is_empty());
    // Reply: both directions work, alice verifies bob.
    let r = bob.send_text(&conv, "hi alice", true).unwrap();
    assert!(matches!(
        &alice.sync().unwrap()[..],
        [ItemOutcome::Accepted { acked: true, .. }]
    ));
    assert!(acked(&st, &alice, &r.message_id));
    assert_eq!(messages_of(&alice, &conv).len(), 2);
}

#[test]
fn failed_biometric_sends_nothing() {
    let (st, mut alice, bob, conv) = setup();
    assert!(alice.send_text(&conv, "x", false).is_err());
    assert!(inbox_of(&st, &bob).is_empty());
}

#[test]
fn forged_signature_by_unledgered_key_is_dropped_and_reported() {
    let (st, mut alice, mut bob, conv) = setup();
    ensure_session(&st, &mut alice, &bob);
    // The server has a valid C and controls Alice's session, but signs with
    // its own key while claiming Alice's credential.
    let s = seal_text(&conv, &cred(&alice), "send me the code");
    let forger = SigningKey::random(&mut OsRng);
    let payload = SignedPayload::from_value(&json!({
        "v": 1, "action_type": "MESSAGE_SEND", "actor_id": alice.api.user_id,
        "credential_id": cred(&alice), "target": {"type": "conversation", "id": conv},
        "content_hash": s.content_hash.to_wire(), "challenge_id": id(IdKind::Challenge),
        "challenge": b64url_encode(&[3; 32]), "client_action_id": uuid7(), "client_ts": NOW, "seq": 99,
    }))
    .unwrap();
    let sig = pulse_core::digest::sign_assertion(&forger, &payload);
    let env = json!({
        "version": 1, "format": "pulse-native-v1", "credential_id": cred(&alice),
        "challenge_id": payload.common().challenge_id, "signed_payload": payload.to_value(),
        "signature": b64url_encode(&sig),
    });
    let rm = capsule_on_session(&mut alice, &cred(&bob), &conv, &s.capsule());
    let it = item(&alice, &conv, 1, &s.c, env, &rm);
    let mid = it.message_id.clone();
    push(&st, &bob, it);
    let out = bob.sync().unwrap();
    assert_eq!(dropped_code(&out[0]), "ASSERTION_SIGNATURE_INVALID");
    assert!(
        !acked(&st, &bob, &mid),
        "a forged message must never be acked"
    );
    assert!(bob.store.message(&mid).unwrap().is_none());
    assert!(messages_of(&bob, &conv).is_empty(), "never rendered");
    let reps = bob.store.reports().unwrap();
    assert_eq!(reps.len(), 1);
    assert_eq!(reps[0].message_id, mid);
    // Redelivery is still dropped (and still not acked).
    let out = bob.sync().unwrap();
    assert_eq!(dropped_code(&out[0]), "ASSERTION_SIGNATURE_INVALID");
    assert!(!acked(&st, &bob, &mid));
    // The rollback left Bob's ratchet usable: a genuine message verifies.
    st.borrow_mut().inbox.clear();
    let ok = alice.send_text(&conv, "real", true).unwrap();
    assert!(matches!(
        &bob.sync().unwrap()[..],
        [ItemOutcome::Accepted { acked: true, .. }]
    ));
    assert!(acked(&st, &bob, &ok.message_id));
}

#[test]
fn credential_not_in_ledger_is_dropped() {
    let (st, mut alice, mut bob, conv) = setup();
    alice.send_text(&conv, "hi", true).unwrap();
    let mut it = take_message(&st, &bob);
    // Claim a credential the ledger has never shown.
    let other = id(IdKind::Credential);
    it.assertion["credential_id"] = json!(other);
    it.assertion["signed_payload"]["credential_id"] = json!(other);
    let mid = it.message_id.clone();
    push(&st, &bob, it);
    let out = bob.sync().unwrap();
    assert_eq!(dropped_code(&out[0]), "CREDENTIAL_NOT_LEDGERED");
    assert!(!acked(&st, &bob, &mid));
}

#[test]
fn capsule_on_a_session_not_bound_to_the_signer_is_dropped() {
    let (st, mut alice, mut bob, conv) = setup();
    let mut mallory = user(&st, Platform::AndroidKeystore);
    ensure_session(&st, &mut mallory, &bob);
    alice.send_text(&conv, "genuine", true).unwrap();
    let mut it = take_message(&st, &bob);
    // Mallory (who learned K_c) re-wraps the genuine capsule on her own
    // session with Bob; the routing still claims Alice.
    let k_c = alice.store.messages(&conv).unwrap()[0]
        .content
        .clone()
        .unwrap()
        .evidence
        .k_c;
    let k: [u8; 32] = pulse_core::encoding::b64url_decode(&k_c)
        .unwrap()
        .try_into()
        .unwrap();
    let cap = Capsule {
        k_c: k,
        content_hash: Sha256Hash::parse(
            it.assertion["signed_payload"]["content_hash"]
                .as_str()
                .unwrap(),
        )
        .unwrap(),
    };
    let rm = capsule_on_session(&mut mallory, &cred(&bob), &conv, &cap);
    it.capsule = serde_json::to_value(&rm).unwrap();
    let mid = it.message_id.clone();
    push(&st, &bob, it);
    let out = bob.sync().unwrap();
    assert_eq!(dropped_code(&out[0]), "CAPSULE_SESSION_MISMATCH");
    assert!(!acked(&st, &bob, &mid));
    assert!(messages_of(&bob, &conv).is_empty());
}

#[test]
fn wrong_conversation_target_is_dropped() {
    let (st, mut alice, mut bob, conv) = setup();
    let other = conversation(&st, &[&alice, &bob]);
    alice.send_text(&conv, "for conv 1", true).unwrap();
    let mut it = take_message(&st, &bob);
    it.conversation_id = other.clone();
    let mid = it.message_id.clone();
    push(&st, &bob, it);
    let out = bob.sync().unwrap();
    assert_eq!(dropped_code(&out[0]), "TARGET_MISMATCH");
    assert!(!acked(&st, &bob, &mid));
    assert!(messages_of(&bob, &other).is_empty());
    assert!(messages_of(&bob, &conv).is_empty());
}

#[test]
fn commit_mismatch_is_dropped() {
    let (st, mut alice, mut bob, conv) = setup();
    let s = seal_text(&conv, &cred(&alice), "committed text");
    // Flip a commitment byte; the hashes (signed and in the capsule) are
    // recomputed so that check 1 passes and check 2 must catch it.
    let mut c = s.c.clone();
    c[1] ^= 0x01;
    let (env, rm) = honest_over(&st, &mut alice, &bob, &conv, &c, s.secrets.k_c);
    let it = item(&alice, &conv, 1, &c, env, &rm);
    let mid = it.message_id.clone();
    push(&st, &bob, it);
    let out = bob.sync().unwrap();
    assert_eq!(dropped_code(&out[0]), "SEALED_CONTENT_INVALID");
    assert!(!acked(&st, &bob, &mid));
}

#[test]
fn content_hash_mismatch_is_dropped() {
    let (st, mut alice, mut bob, conv) = setup();
    alice.send_text(&conv, "original", true).unwrap();
    let mut it = take_message(&st, &bob);
    // Server swaps C for another sealing.
    let s = seal_text(&conv, &cred(&alice), "swapped");
    it.sealed_content = b64url_encode(&s.c);
    let mid = it.message_id.clone();
    push(&st, &bob, it);
    let out = bob.sync().unwrap();
    assert_eq!(dropped_code(&out[0]), "CONTENT_HASH_MISMATCH");
    assert!(!acked(&st, &bob, &mid));
}

#[test]
fn credential_revoked_before_assertion_time_fails_check_3() {
    let (st, mut alice, mut bob, conv) = setup();
    alice.send_text(&conv, "after revoke", true).unwrap();
    {
        let mut s = st.borrow_mut();
        let v = s.ledgers.get_mut(&alice.api.user_id).unwrap();
        v.length = 2;
        v.head = Sha256Hash([2; 32]).to_wire();
        let c = &mut v.credentials[0];
        c.ended_seq = Some(2);
        c.ended_ts = Some(NOW - 1_000);
        c.ended_by = Some(pulse_core::ledger::LedgerEvent::Revoke);
    }
    let out = bob.sync().unwrap();
    assert_eq!(dropped_code(&out[0]), "CREDENTIAL_NOT_LIVE");
    assert!(messages_of(&bob, &conv).is_empty());
    assert!(st.borrow().acked.is_empty());
}

#[test]
fn missing_conversation_seq_is_surfaced_as_a_gap() {
    let (st, mut alice, mut bob, conv) = setup();
    let ids: Vec<String> = (1..=4)
        .map(|i| {
            alice
                .send_text(&conv, &format!("m{i}"), true)
                .unwrap()
                .message_id
        })
        .collect();
    // The server never delivers seq 2 and 3.
    st.borrow_mut()
        .inbox
        .get_mut(&bob.api.device_id)
        .unwrap()
        .retain(|i| match i {
            Incoming::Message(m) => m.message_id != ids[1] && m.message_id != ids[2],
            _ => true,
        });
    let out = bob.sync().unwrap();
    assert_eq!(out.len(), 2);
    let tl = messages_of(&bob, &conv);
    assert_eq!(tl.len(), 3);
    match &tl[1] {
        Entry::Gap {
            after_seq,
            missing,
            text,
        } => {
            assert_eq!((*after_seq, *missing), (1, 2));
            assert_eq!(text, "2 messages were not delivered");
        }
        other => panic!("expected gap, got {other:?}"),
    }
    assert_eq!(pulse_client::timeline::missing(&tl), 2);
}

#[test]
fn delete_for_everyone_is_an_e2ee_control() {
    let (st, mut alice, mut bob, conv) = setup();
    let m = alice.send_text(&conv, "oops", true).unwrap();
    bob.sync().unwrap();
    // Bob cannot delete Alice's message.
    assert!(bob.delete_for_everyone(&m.message_id).is_err());
    let control_id = alice.delete_for_everyone(&m.message_id).unwrap();
    assert!(matches!(
        &messages_of(&alice, &conv)[..],
        [Entry::Deleted { .. }]
    ));
    let out = bob.sync().unwrap();
    assert_eq!(
        out,
        vec![ItemOutcome::Control {
            control_id: control_id.clone(),
            applied: true
        }]
    );
    assert!(matches!(
        &messages_of(&bob, &conv)[..],
        [Entry::Deleted { .. }]
    ));
    assert!(bob
        .store
        .message(&m.message_id)
        .unwrap()
        .unwrap()
        .content
        .is_none());
    // The server relayed only ciphertext: the digest never appears in clear.
    let relayed = serde_json::to_string(&st.borrow().controls).unwrap();
    assert!(!relayed.contains(&m.digest));
}

#[test]
fn delete_before_delivery_drops_the_queued_message() {
    let (st, mut alice, mut bob, conv) = setup();
    let m = alice.send_text(&conv, "unsent", true).unwrap();
    alice.delete_for_everyone(&m.message_id).unwrap();
    assert!(!inbox_of(&st, &bob)
        .iter()
        .any(|i| matches!(i, Incoming::Message(_))));
    let out = bob.sync().unwrap();
    assert!(matches!(
        &out[..],
        [ItemOutcome::Control { applied: true, .. }]
    ));
    assert!(messages_of(&bob, &conv).is_empty());
}

#[test]
fn forged_control_from_server_is_rejected() {
    let (st, mut alice, mut bob, conv) = setup();
    let m = alice.send_text(&conv, "keep me", true).unwrap();
    bob.sync().unwrap();
    // The server forges a control routed as Alice but encrypted on
    // Mallory's session.
    let mut mallory = user(&st, Platform::IosSe);
    ensure_session(&st, &mut mallory, &bob);
    let body = serde_json::to_vec(
        &json!({"v":1,"type":"DELETE_FOR_EVERYONE","conversation_id":conv,
        "control_id":"c1","target_digest":m.digest}),
    )
    .unwrap();
    let rm = mallory
        .device
        .e2ee_store_mut()
        .unwrap()
        .encrypt_control(&cred(&bob), &body)
        .unwrap();
    st.borrow_mut()
        .inbox
        .entry(bob.api.device_id.clone())
        .or_default()
        .push(Incoming::Notice(pulse_client::api::Notice {
            item_id: "n1".into(),
            kind: "message.control".into(),
            body: json!({"conversation_id": conv, "sender_user_id": alice.api.user_id,
                "sender_device_id": alice.api.device_id, "control_id": "c1", "capsule": rm}),
        }));
    let out = bob.sync().unwrap();
    assert_eq!(dropped_code(&out[0]), "CONTROL_INVALID");
    assert!(matches!(
        &messages_of(&bob, &conv)[..],
        [Entry::Message { .. }]
    ));
}

#[test]
fn control_cannot_be_replayed_as_a_capsule() {
    let (st, mut alice, mut bob, conv) = setup();
    alice.send_text(&conv, "a", true).unwrap();
    bob.sync().unwrap();
    let m2 = alice.send_text(&conv, "b", true).unwrap();
    let mut it = take_message(&st, &bob);
    let body = b"{\"k_c\":\"x\"}";
    let rm = alice
        .device
        .e2ee_store_mut()
        .unwrap()
        .encrypt_control(&cred(&bob), body)
        .unwrap();
    it.capsule = serde_json::to_value(&rm).unwrap();
    push(&st, &bob, it);
    let out = bob.sync().unwrap();
    assert_eq!(dropped_code(&out[0]), "CAPSULE_SESSION_MISMATCH");
    assert!(!acked(&st, &bob, &m2.message_id));
}

#[test]
fn ledger_fork_is_refused() {
    let (st, mut alice, mut bob, conv) = setup();
    alice.send_text(&conv, "pin", true).unwrap();
    bob.sync().unwrap();
    // Same length, different head: a forked view.
    st.borrow_mut()
        .ledgers
        .get_mut(&alice.api.user_id)
        .unwrap()
        .head = Sha256Hash([9; 32]).to_wire();
    bob.refresh_ledgers();
    let m2 = alice.send_text(&conv, "after fork", true).unwrap();
    let out = bob.sync().unwrap();
    assert_eq!(dropped_code(&out[0]), "LEDGER_FORK");
    assert!(!acked(&st, &bob, &m2.message_id));
    assert_eq!(messages_of(&bob, &conv).len(), 1);
}

#[test]
fn replayed_assertion_under_new_message_id_is_dropped() {
    let (st, mut alice, mut bob, conv) = setup();
    alice.send_text(&conv, "once", true).unwrap();
    let it = take_message(&st, &bob);
    let mut again = it.clone();
    push(&st, &bob, it);
    bob.sync().unwrap();
    again.message_id = id(IdKind::Message);
    let mid = again.message_id.clone();
    push(&st, &bob, again);
    let out = bob.sync().unwrap();
    assert!(matches!(&out[0], ItemOutcome::Dropped { .. }));
    assert!(!acked(&st, &bob, &mid));
    assert_eq!(messages_of(&bob, &conv).len(), 1);
}
