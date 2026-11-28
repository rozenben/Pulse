//! The recipient's own policy copy: values signed on this device are the
//! base, and what the server reports can only tighten it (INV-27, §5.6.3).
//! The fake server here acknowledges `GRACE_POLICY_SET` without applying
//! it and keeps granting 60 s / 5, which models a compromised server.

mod common;

use common::*;
use pulse_client::api::{OwnPolicy, PolicySource};
use pulse_client::{Client, ItemOutcome};
use pulse_core::enrollment::Platform;

fn setup() -> (Shared, Client<FakeApi>, Client<FakeApi>, String) {
    let st = new_state();
    st.borrow_mut().grant = Some((60, 5, 1));
    let mut alice = user(&st, Platform::IosSe);
    let bob = user(&st, Platform::AndroidKeystore);
    let conv = conversation(&st, &[&alice, &bob]);
    alice.open_chat(&conv).unwrap();
    (st, alice, bob, conv)
}

fn report(st: &Shared, x: u32, y: u32, policy_version: u64, scope: PolicySource) {
    st.borrow_mut().own_policy = Some(OwnPolicy {
        x,
        y,
        policy_version,
        scope,
    });
}

fn xy(c: &Client<FakeApi>, conv: &str) -> (u32, u32) {
    let p = c.store.effective_policy(conv).unwrap();
    (p.x, p.y)
}

#[test]
fn a_synced_value_never_overrides_a_default_signed_later() {
    let (st, mut alice, mut bob, conv) = setup();
    // The server reports a tighter value for this chat; bob's device takes
    // it as an overlay when he opens the chat.
    report(&st, 30, 2, 2, PolicySource::Chat);
    bob.open_chat(&conv).unwrap();
    assert_eq!(xy(&bob, &conv), (30, 2));
    assert!(
        bob.store.policy(&conv).unwrap().is_none(),
        "a server report is never stored as a per-chat signed policy"
    );
    // Bob signs Off for all chats. The overlay must not stand in for a
    // per-chat policy and keep 30 s / 2 alive in this chat.
    bob.set_incoming_policy(None, 0, 0, true).unwrap();
    assert_eq!(xy(&bob, &conv), (0, 0));
    // Reading the server's (unchanged, looser) view again changes nothing.
    report(&st, 60, 5, 1_000, PolicySource::Chat);
    bob.open_chat(&conv).unwrap();
    assert_eq!(xy(&bob, &conv), (0, 0));

    // The server ignores the Off: it grants a chain and forwards grace.
    alice.quick_send(&conv, "anchor", true).unwrap();
    alice.quick_send(&conv, "grace", false).unwrap();
    let out = bob.sync().unwrap();
    assert_eq!(out.len(), 2);
    assert!(
        matches!(out[0], ItemOutcome::Accepted { .. }),
        "{:?}",
        out[0]
    );
    match &out[1] {
        ItemOutcome::Dropped { report } => assert_eq!(report.code, "GRACE_POLICY_EXCEEDED"),
        other => panic!("grace rendered after Off for all chats: {other:?}"),
    }
    let tl = bob.timeline(&conv).unwrap();
    assert_eq!(tl.len(), 1, "only the verified anchor is rendered");
}

#[test]
fn server_reports_tighten_only_and_stale_reports_are_ignored() {
    let (st, _alice, mut bob, conv) = setup();
    // Looser than the built-in default: ignored at any version.
    report(&st, 120, 10, 50, PolicySource::Chat);
    assert_eq!(bob.sync_policy(&conv).map(|p| (p.x, p.y)).unwrap(), (60, 5));
    // Invalid values: ignored.
    report(&st, 7, 99, 51, PolicySource::Chat);
    bob.sync_policy(&conv).unwrap();
    assert_eq!(xy(&bob, &conv), (60, 5));

    bob.set_incoming_policy(Some(&conv), 30, 3, true).unwrap();
    let signed = bob.store.policy(&conv).unwrap().unwrap().policy_version;
    // Older than bob's own signature for this chat: ignored even if tighter.
    report(&st, 0, 0, signed - 1, PolicySource::Chat);
    bob.sync_policy(&conv).unwrap();
    assert_eq!(xy(&bob, &conv), (30, 3));
    // Newer and tighter in one dimension only: the stricter of each.
    report(&st, 15, 10, signed + 1, PolicySource::Chat);
    bob.sync_policy(&conv).unwrap();
    assert_eq!(xy(&bob, &conv), (15, 3));
    // The signed record itself is untouched by any report.
    let s = bob.store.policy(&conv).unwrap().unwrap();
    assert_eq!((s.x, s.y, s.policy_version), (30, 3, signed));
}

#[test]
fn a_signature_supersedes_only_the_overlays_in_its_scope() {
    let (st, mut alice, mut bob, conv) = setup();
    let other = conversation(&st, &[&alice, &bob]);
    alice.open_chat(&other).unwrap();
    // Another device set the default Off (seen in `conv`) and `other` Off.
    report(&st, 0, 0, 3, PolicySource::Default);
    bob.sync_policy(&conv).unwrap();
    report(&st, 0, 0, 3, PolicySource::Chat);
    bob.sync_policy(&other).unwrap();
    assert_eq!((xy(&bob, &conv), xy(&bob, &other)), ((0, 0), (0, 0)));

    // A new default signed here replaces the old default, but not the
    // per-chat Off that still governs `other`.
    st.borrow_mut().own_policy = None;
    bob.set_incoming_policy(None, 60, 5, true).unwrap();
    assert_eq!(xy(&bob, &conv), (60, 5));
    assert_eq!(xy(&bob, &other), (0, 0));
    // Only a per-chat signature for `other` on this device loosens it.
    bob.set_incoming_policy(Some(&other), 60, 5, true).unwrap();
    assert_eq!(xy(&bob, &other), (60, 5));
    assert!(bob.store.synced_policy(&other).unwrap().is_none());
    // Versions keep increasing across signed and synced records.
    assert!(bob.store.policy(&other).unwrap().unwrap().policy_version > 4);
}
