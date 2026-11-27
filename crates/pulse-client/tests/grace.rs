//! M15 sender-side grace: quick-send state machine, fallback to a strict
//! send, client chain-breakers, and the recipient's rendering of an honest
//! chain (grace badge linked to the anchor, never the verified shield).

mod common;

use common::*;
use pulse_client::api::ServerEvent;
use pulse_client::grace::SendMode;
use pulse_client::store_grace::LocalPolicy;
use pulse_client::timeline::{Entry, BADGE_GRACE, BADGE_VERIFIED};
use pulse_client::{Api, Client, Composer, ItemOutcome};
use pulse_core::enrollment::Platform;
use pulse_sim::requests::GraceRequest;
use serde_json::json;

fn setup() -> (Shared, Client<FakeApi>, Client<FakeApi>, String) {
    let st = new_state();
    st.borrow_mut().grant = Some((60, 5, 1));
    let mut alice = user(&st, Platform::IosSe);
    let bob = user(&st, Platform::AndroidKeystore);
    let conv = conversation(&st, &[&alice, &bob]);
    alice.open_chat(&conv).unwrap();
    (st, alice, bob, conv)
}

fn dropped_code(o: &ItemOutcome) -> String {
    match o {
        ItemOutcome::Dropped { report } => report.code.clone(),
        other => panic!("expected a drop, got {other:?}"),
    }
}

fn is_grace_composer(c: &Composer) -> bool {
    matches!(c, Composer::Grace { .. })
}

#[test]
fn grace_messages_render_linked_to_anchor_and_never_with_the_shield() {
    let (st, mut alice, mut bob, conv) = setup();
    assert_eq!(alice.composer(&conv), Composer::Strict);
    assert!(
        alice.device.status().pending_gk,
        "GK pre-generated on chat open"
    );
    let a = alice.quick_send(&conv, "anchor", true).unwrap();
    assert_eq!(a.mode, SendMode::Verified);
    assert!(a.anchored);
    match alice.composer(&conv) {
        Composer::Grace {
            remaining,
            anchor_assertion_id,
            ..
        } => {
            assert_eq!(remaining, 5);
            assert_eq!(anchor_assertion_id, a.sent.assertion_id);
        }
        other => panic!("composer {other:?}"),
    }
    advance(&st, 3_000);
    // No biometric for grace sends.
    let g1 = alice.quick_send(&conv, "quick one", false).unwrap();
    advance(&st, 2_000);
    let g2 = alice.quick_send(&conv, "quick two", false).unwrap();
    assert_eq!((g1.mode, g1.grace_index), (SendMode::Grace, Some(1)));
    assert_eq!((g2.mode, g2.grace_index), (SendMode::Grace, Some(2)));

    let out = bob.sync().unwrap();
    assert_eq!(out.len(), 3);
    assert!(out
        .iter()
        .all(|o| matches!(o, ItemOutcome::Accepted { acked: true, .. })));
    assert!(bob.store.reports().unwrap().is_empty());
    let tl = bob.timeline(&conv).unwrap();
    assert_eq!(tl.len(), 3);
    let mut graces = 0;
    for e in &tl {
        let Entry::Message {
            message_id,
            badge,
            grace,
            text,
            ..
        } = e
        else {
            panic!("{e:?}")
        };
        if *message_id == a.sent.message_id {
            assert_eq!(badge, BADGE_VERIFIED);
            assert!(grace.is_none());
            assert_eq!(text, "anchor");
        } else {
            graces += 1;
            assert_ne!(
                badge, BADGE_VERIFIED,
                "grace message must never show the shield"
            );
            assert!(badge.starts_with(BADGE_GRACE), "badge {badge}");
            let g = grace.as_ref().expect("grace link");
            assert_eq!(g.anchor_message_id, a.sent.message_id);
            assert_eq!(g.anchor_assertion_id, a.sent.assertion_id);
            assert_eq!(g.y_max, 5);
            assert!(g.detail.contains("without a new biometric"), "{}", g.detail);
        }
    }
    assert_eq!(graces, 2);
    // Grace evidence tuple: the anchor assertion and the chain so far.
    let m = bob.store.message(&g2.sent.message_id).unwrap().unwrap();
    let ge = m.content.unwrap().grace.expect("grace evidence");
    assert_eq!(ge.anchor_assertion_id, a.sent.assertion_id);
    assert_eq!(ge.chain.len(), 1, "evidence of #2 carries #1");
    let am = alice.store.message(&g2.sent.message_id).unwrap().unwrap();
    assert!(
        am.content.unwrap().grace.is_some(),
        "sender keeps grace evidence too"
    );
}

#[test]
fn any_grace_error_falls_back_to_the_same_c_as_a_new_anchor() {
    for code in [
        "GRACE_POLICY_CHANGED",
        "GRACE_EXPIRED",
        "GRACE_CHAIN_BROKEN",
        "GRACE_LIMIT_REACHED",
        "GRACE_NOT_ACTIVE",
    ] {
        let (st, mut alice, mut bob, conv) = setup();
        alice.quick_send(&conv, "anchor", true).unwrap();
        st.borrow_mut().force_grace_error = Some(code.into());
        let q = alice.quick_send(&conv, "retry me", true).unwrap();
        assert_eq!(q.mode, SendMode::Verified, "{code}");
        assert_eq!(q.fallback_from.as_deref(), Some(code));
        assert!(q.anchored, "the fallback send becomes the next anchor");
        assert!(is_grace_composer(&q.composer));
        // Same sealed content went out as MESSAGE_SEND.
        let items = inbox_of(&st, &bob);
        let last = match items.last().unwrap() {
            pulse_client::Incoming::Message(m) => m.clone(),
            _ => unreachable!(),
        };
        assert_eq!(
            last.assertion["signed_payload"]["action_type"],
            "MESSAGE_SEND"
        );
        assert_eq!(
            last.assertion["signed_payload"]["content_hash"],
            json!(q.content_hash)
        );
        assert_eq!(st.borrow().grace_submissions, 1);
        let out = bob.sync().unwrap();
        assert!(
            out.iter()
                .all(|o| matches!(o, ItemOutcome::Accepted { .. })),
            "{out:?}"
        );
        // The new chain works.
        let g = alice.quick_send(&conv, "after", false).unwrap();
        assert_eq!(g.mode, SendMode::Grace);
        assert_eq!(bob.sync().unwrap().len(), 1);
        assert!(bob.store.reports().unwrap().is_empty());
    }
}

#[test]
fn fallback_needs_the_biometric() {
    let (st, mut alice, bob, conv) = setup();
    alice.quick_send(&conv, "anchor", true).unwrap();
    st.borrow_mut().force_grace_error = Some("GRACE_EXPIRED".into());
    assert!(alice.quick_send(&conv, "retry", false).is_err());
    assert_eq!(inbox_of(&st, &bob).len(), 1, "only the anchor was sent");
    assert_eq!(alice.composer(&conv), Composer::Strict);
}

#[test]
fn lock_makes_the_gk_unusable() {
    let (st, mut alice, _bob, conv) = setup();
    let a = alice.quick_send(&conv, "anchor", true).unwrap();
    assert!(alice.device.status().grace.is_some());
    alice.lock();
    assert!(alice.device.status().grace.is_none(), "GK destroyed");
    assert!(st.borrow().grace_ends.contains(&alice.api.device_id));
    let r = alice.device.sign_grace(
        &GraceRequest {
            anchor_assertion_id: Some(a.sent.assertion_id.clone()),
            content_hash: a.content_hash.clone(),
            content_len: None,
            client_action_id: None,
            client_ts: None,
        },
        st.borrow().now,
    );
    assert!(r.is_err(), "no grace signature while locked");
    assert!(
        alice.quick_send(&conv, "x", true).is_err(),
        "locked device cannot sign"
    );
    alice.device.unlock();
    let q = alice.quick_send(&conv, "x", true).unwrap();
    assert_eq!(q.mode, SendMode::Verified);
}

#[test]
fn leaving_the_chat_sends_grace_end_and_destroys_the_gk() {
    let (st, mut alice, _bob, conv) = setup();
    alice.quick_send(&conv, "anchor", true).unwrap();
    assert!(st.borrow().chains.contains_key(&alice.api.device_id));
    alice.leave_chat(&conv);
    assert!(st.borrow().grace_ends.contains(&alice.api.device_id));
    assert!(!st.borrow().chains.contains_key(&alice.api.device_id));
    assert!(alice.device.status().grace.is_none());
    assert_eq!(alice.last_grace_end_reason(), Some("left_chat"));
    assert_eq!(alice.composer(&conv), Composer::Strict);
    assert!(
        alice.quick_send(&conv, "back", false).is_err(),
        "next send prompts"
    );
}

#[test]
fn background_end_now_and_other_chat_break_the_chain() {
    let (st, mut alice, bob, conv) = setup();
    alice.quick_send(&conv, "anchor", true).unwrap();
    alice.background();
    assert_eq!(alice.composer(&conv), Composer::Strict);
    alice.quick_send(&conv, "anchor 2", true).unwrap();
    alice.end_grace_now();
    assert_eq!(alice.last_grace_end_reason(), Some("end_now"));
    assert_eq!(st.borrow().grace_ends.len(), 2);
    alice.quick_send(&conv, "anchor 3", true).unwrap();
    let other = conversation(&st, &[&alice, &bob]);
    assert_eq!(alice.composer(&other), Composer::Strict);
    assert_eq!(
        alice.composer(&conv),
        Composer::Strict,
        "composing elsewhere ended it"
    );
}

#[test]
fn clock_jump_over_5s_ends_the_chain() {
    let (st, mut alice, _bob, conv) = setup();
    alice.quick_send(&conv, "anchor", true).unwrap();
    st.borrow_mut().now += 6_000; // wall clock only
    assert_eq!(alice.composer(&conv), Composer::Strict);
    assert_eq!(alice.last_grace_end_reason(), Some("clock_jump"));
    assert!(st.borrow().grace_ends.contains(&alice.api.device_id));
}

#[test]
fn client_stops_offering_grace_2s_before_expiry() {
    let (st, mut alice, _bob, conv) = setup();
    alice.quick_send(&conv, "anchor", true).unwrap();
    advance(&st, 57_500);
    assert!(is_grace_composer(&alice.composer(&conv)));
    advance(&st, 1_000); // 58.5 s: inside the 2 s margin
    assert_eq!(alice.composer(&conv), Composer::Strict);
    assert_eq!(alice.last_grace_end_reason(), Some("expired"));
    assert!(
        alice.quick_send(&conv, "late", false).is_err(),
        "prompts again"
    );
}

#[test]
fn y_used_ends_the_chain_and_big_content_never_goes_grace() {
    let st = new_state();
    st.borrow_mut().grant = Some((60, 2, 1));
    let mut alice = user(&st, Platform::IosSe);
    let bob = user(&st, Platform::AndroidKeystore);
    let conv = conversation(&st, &[&alice, &bob]);
    alice.quick_send(&conv, "anchor", true).unwrap();
    assert_eq!(
        alice.quick_send(&conv, "1", false).unwrap().grace_index,
        Some(1)
    );
    let q = alice.quick_send(&conv, "2", false).unwrap();
    assert_eq!(q.grace_index, Some(2));
    assert_eq!(q.composer, Composer::Strict);
    let a = alice.quick_send(&conv, "anchor b", true).unwrap();
    assert!(a.anchored);
    let big = "x".repeat(5_000);
    let q = alice.quick_send(&conv, &big, true).unwrap();
    assert_eq!(q.mode, SendMode::Verified);
    assert!(!q.anchored, "content over 4 KB cannot anchor");
    assert_eq!(alice.last_grace_end_reason(), Some("content_too_large"));
}

#[test]
fn server_grace_events_end_the_local_chain() {
    let (st, mut alice, _bob, conv) = setup();
    alice.quick_send(&conv, "anchor", true).unwrap();
    st.borrow_mut()
        .events
        .entry(alice.api.device_id.clone())
        .or_default()
        .push(ServerEvent {
            op: "grace.policy".into(),
            d: json!({"conversation_id": conv}),
        });
    assert_eq!(alice.composer(&conv), Composer::Strict);
    let a = alice.quick_send(&conv, "anchor 2", true).unwrap();
    st.borrow_mut()
        .events
        .entry(alice.api.device_id.clone())
        .or_default()
        .push(ServerEvent {
            op: "grace.ended".into(),
            d: json!({"anchor_assertion_id": a.sent.assertion_id, "reason": "blocked"}),
        });
    assert_eq!(alice.composer(&conv), Composer::Strict);
    assert_eq!(alice.last_grace_end_reason(), Some("blocked"));
    assert!(alice.device.status().grace.is_none());
}

#[test]
fn always_verify_never_asks_for_a_grant() {
    let (st, mut alice, _bob, conv) = setup();
    alice.set_always_verify(true).unwrap();
    let q = alice.quick_send(&conv, "hi", true).unwrap();
    assert!(!q.anchored);
    assert!(inbox_of(&st, &_bob).iter().all(|i| match i {
        pulse_client::Incoming::Message(m) => m.assertion["signed_payload"].get("grace").is_none(),
        _ => true,
    }));
}

#[test]
fn stolen_session_on_another_connection_cannot_produce_grace() {
    let (st, mut alice, bob, conv) = setup();
    alice.quick_send(&conv, "anchor", true).unwrap();
    alice.quick_send(&conv, "g1", false).unwrap();
    // The thief replays alice's genuine grace frame with her token, but on
    // its own WebSocket connection.
    let genuine = match inbox_of(&st, &bob).last().unwrap() {
        pulse_client::Incoming::Message(m) => m.clone(),
        _ => unreachable!(),
    };
    let mut thief = FakeApi {
        st: st.clone(),
        user_id: alice.api.user_id.clone(),
        device_id: alice.api.device_id.clone(),
        connection: rand_conn(),
    };
    let body = json!({
        "conversation_id": conv, "ciphertext": genuine.sealed_content,
        "recipient_envelopes": [], "grace_assertion": genuine.assertion,
    });
    let before = inbox_of(&st, &bob).len();
    match thief.submit_grace(&body) {
        Err(pulse_client::ClientError::Api { code, .. }) => assert_eq!(code, "GRACE_NOT_ACTIVE"),
        other => panic!("thief got {other:?}"),
    }
    assert_eq!(inbox_of(&st, &bob).len(), before, "nothing enqueued");
    // The failed attempt killed the server chain; alice falls back to a prompt.
    let q = alice.quick_send(&conv, "g2", true).unwrap();
    assert_eq!(q.fallback_from.as_deref(), Some("GRACE_NOT_ACTIVE"));
}

#[test]
fn require_verification_ends_incoming_chains_at_once() {
    let (st, mut alice, mut bob, conv) = setup();
    alice.quick_send(&conv, "anchor", true).unwrap();
    bob.sync().unwrap();
    bob.require_verification(&conv, true).unwrap();
    let set = st.borrow().policy_sets.last().cloned().unwrap();
    assert_eq!((set["x"].clone(), set["y"].clone()), (json!(0), json!(0)));
    assert_eq!(
        set["action_assertion"]["signed_payload"]["mgmt_type"],
        "GRACE_POLICY_SET"
    );
    assert_eq!(
        bob.store.effective_policy(&conv).unwrap(),
        LocalPolicy {
            x: 0,
            y: 0,
            policy_version: 2
        }
    );
    // A grace message already in flight is not rendered.
    alice.quick_send(&conv, "in flight", false).unwrap();
    let out = bob.sync().unwrap();
    assert_eq!(dropped_code(&out[0]), "GRACE_CHAIN_ENDED");
    assert_eq!(bob.timeline(&conv).unwrap().len(), 1);
    // Policy-set needs the biometric.
    assert!(bob.require_verification(&conv, false).is_err());
}
