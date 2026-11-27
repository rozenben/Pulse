//! X3DH + Double Ratchet session layer for Key Capsules (§7.1, §7.2, §7.4),
//! including negative tests: bundles not cross-signed by the ledgered ASK,
//! replays, tampering, one-time prekey reuse and capsule encryption without
//! an ASK signature.

mod common;

use common::{cai, T0};
use pulse_core::digest::sign_assertion;
use pulse_core::encoding::{b64url_encode, sha256, Sha256Hash};
use pulse_core::enrollment::{identity_xsig_message, tagged_key};
use pulse_core::envelope::{Envelope, ParsedEnvelope};
use pulse_core::ids::{IdKind, PulseId};
use pulse_core::ledger::{LedgerCredential, LedgerView, Role};
use pulse_core::payload::{ActionPayload, AssertionKind, CommonFields, SignedPayload};
use pulse_core::ratchet::{PeerIdentity, PrekeyBundle, RatchetMessage, SessionStore};
use pulse_core::sealed::Capsule;
use pulse_core::sig::public_key_to_spki;
use pulse_core::types::{ActionType, Target, TargetType};
use pulse_core::{SigningKey, VerifyingKey};
use serde_json::json;

use ed25519_dalek::Signer as _;

struct Dev {
    user: String,
    dev: String,
    cred: String,
    ask: SigningKey,
    ik_seed: [u8; 32],
    store: SessionStore,
}

fn wid(kind: IdKind, n: u8) -> String {
    PulseId::from_parts(kind, T0 - 1000 + n as u64, [n; 10]).to_wire()
}

fn dev(n: u8) -> Dev {
    let ik_seed = sha256(&[b'i', n]);
    let cred = wid(IdKind::Credential, n);
    Dev {
        user: wid(IdKind::User, n),
        dev: wid(IdKind::Device, n),
        ask: SigningKey::from_bytes(&sha256(&[b'a', n]).into()).unwrap(),
        store: SessionStore::new(ik_seed, &cred, 1, sha256(&[b's', n])),
        cred,
        ik_seed,
    }
}

impl Dev {
    fn ik_pub(&self) -> String {
        let k = ed25519_dalek::SigningKey::from_bytes(&self.ik_seed);
        tagged_key("ed25519", &k.verifying_key().to_bytes())
    }
    fn spki(&self) -> Vec<u8> {
        public_key_to_spki(self.ask.verifying_key())
    }
    fn xsig_over(&self, spki: &[u8]) -> String {
        let k = ed25519_dalek::SigningKey::from_bytes(&self.ik_seed);
        b64url_encode(&k.sign(&identity_xsig_message(spki)).to_bytes())
    }
    fn view(&self) -> LedgerView {
        LedgerView {
            user_id: self.user.clone(),
            length: 1,
            head: Sha256Hash([0; 32]).to_wire(),
            segments: vec![],
            credentials: vec![LedgerCredential {
                credential_id: self.cred.clone(),
                device_id: Some(self.dev.clone()),
                role: Role::Primary,
                public_key: b64url_encode(&self.spki()),
                identity_key: Some(self.ik_pub()),
                segment: 0,
                added_seq: 1,
                added_ts: T0 as i64 - 10_000,
                ended_seq: None,
                ended_ts: None,
                ended_by: None,
            }],
        }
    }
    fn peer(&self) -> PeerIdentity {
        PeerIdentity::from_ledger(&self.view(), &self.cred).unwrap()
    }
    fn bundle(&mut self, with_opk: bool) -> PrekeyBundle {
        let opk = with_opk.then(|| self.store.generate_one_time_prekeys(1).unwrap().remove(0));
        PrekeyBundle {
            user_id: self.user.clone(),
            device_id: self.dev.clone(),
            credential_id: self.cred.clone(),
            identity_key: self.store.identity_key(),
            identity_xsig: self.xsig_over(&self.spki()),
            signed_prekey: self.store.signed_prekey(),
            one_time_prekey: opk,
        }
    }
    fn vk(&self) -> VerifyingKey {
        *self.ask.verifying_key()
    }
    /// A MESSAGE_SEND assertion signed by this device's ASK over `capsule`.
    fn signed(&self, capsule: &Capsule, n: u8) -> ParsedEnvelope {
        self.signed_by(&self.ask, capsule, n)
    }
    fn signed_by(&self, key: &SigningKey, capsule: &Capsule, n: u8) -> ParsedEnvelope {
        let p = SignedPayload::Single(
            ActionPayload::new(
                AssertionKind::Action(ActionType::MessageSend),
                CommonFields {
                    actor_id: self.user.clone(),
                    credential_id: self.cred.clone(),
                    challenge_id: wid(IdKind::Challenge, n),
                    challenge: b64url_encode(&sha256(&[b'c', n])),
                    client_action_id: cai(n),
                    client_ts: T0 as i64 + n as i64,
                    seq: Some(n as u64 + 1),
                },
                Target::new(TargetType::Conversation, wid(IdKind::Conversation, 9)).unwrap(),
                capsule.content_hash.to_wire(),
                None,
            )
            .unwrap(),
        );
        let env = json!({
            "version": 1, "format": "pulse-native-v1",
            "credential_id": self.cred, "challenge_id": p.common().challenge_id,
            "signed_payload": p.to_value(),
            "signature": b64url_encode(&sign_assertion(key, &p)),
        });
        Envelope::parse_json(&env.to_string()).unwrap()
    }
    fn send(&mut self, to: &str, capsule: &Capsule, n: u8) -> RatchetMessage {
        let a = self.signed(capsule, n);
        let vk = self.vk();
        self.store.encrypt_capsule(to, capsule, &a, &vk).unwrap()
    }
}

fn capsule(n: u8) -> Capsule {
    Capsule {
        k_c: sha256(&[b'k', n]),
        content_hash: Sha256Hash(sha256(&[b'h', n])),
    }
}

fn pair() -> (Dev, Dev) {
    let (mut a, mut b) = (dev(1), dev(2));
    let bundle = b.bundle(true);
    let peer = a.store.start_session(&bundle, &b.view()).unwrap();
    assert_eq!(peer.credential_id, b.cred);
    (a, b)
}

#[test]
fn both_directions_with_out_of_order_delivery() {
    let (mut a, mut b) = pair();
    let (ap, bp) = (a.peer(), b.peer());
    let m: Vec<_> = (0..3)
        .map(|i| a.send(&b.cred.clone(), &capsule(i), i))
        .collect();
    assert!(
        m.iter().all(|x| x.prekey.is_some()),
        "prekey header until a reply"
    );
    // Out of order: 2, 0, 1 (the session is built from message 2).
    for i in [2usize, 0, 1] {
        assert_eq!(
            b.store.decrypt_capsule(&ap, &m[i]).unwrap(),
            capsule(i as u8)
        );
    }
    assert_eq!(b.store.one_time_prekey_count(), 0, "OPK consumed");
    // Reply b -> a, two messages delivered reversed.
    let r: Vec<_> = (10..12)
        .map(|i| b.send(&a.cred.clone(), &capsule(i), i))
        .collect();
    assert!(r[0].prekey.is_none());
    assert_eq!(a.store.decrypt_capsule(&bp, &r[1]).unwrap(), capsule(11));
    assert_eq!(a.store.decrypt_capsule(&bp, &r[0]).unwrap(), capsule(10));
    assert!(!a.store.session(&b.cred).unwrap().awaiting_reply());
    // Several ratchet turns, holding back one message across a DH step.
    let held = a.send(&b.cred.clone(), &capsule(20), 20);
    let next = a.send(&b.cred.clone(), &capsule(21), 21);
    assert!(next.prekey.is_none());
    assert_eq!(b.store.decrypt_capsule(&ap, &next).unwrap(), capsule(21));
    let back = b.send(&a.cred.clone(), &capsule(22), 22);
    assert_eq!(a.store.decrypt_capsule(&bp, &back).unwrap(), capsule(22));
    let again = a.send(&b.cred.clone(), &capsule(23), 23);
    assert_eq!(b.store.decrypt_capsule(&ap, &again).unwrap(), capsule(23));
    assert_eq!(b.store.decrypt_capsule(&ap, &held).unwrap(), capsule(20));
    // Wire round trip and store persistence.
    let w = a.send(&b.cred.clone(), &capsule(24), 24);
    let w2 = RatchetMessage::from_bytes(&w.to_bytes()).unwrap();
    let mut restored: SessionStore =
        serde_json::from_str(&serde_json::to_string(&b.store).unwrap()).unwrap();
    assert_eq!(restored.decrypt_capsule(&ap, &w2).unwrap(), capsule(24));
}

#[test]
fn session_without_one_time_prekey() {
    let (mut a, mut b) = (dev(1), dev(2));
    let bundle = b.bundle(false);
    a.store.start_session(&bundle, &b.view()).unwrap();
    let m = a.send(&b.cred.clone(), &capsule(1), 1);
    assert_eq!(b.store.decrypt_capsule(&a.peer(), &m).unwrap(), capsule(1));
}

#[test]
fn bundle_not_cross_signed_by_ledgered_ask_is_rejected() {
    let (mut a, mut b) = (dev(1), dev(2));
    let other = dev(3);
    let before = a.store.clone();
    // Identity key valid and self-consistent but the xsig covers another ASK.
    let mut bad = b.bundle(true);
    bad.identity_xsig = b.xsig_over(&other.spki());
    let e = a.store.start_session(&bad, &b.view()).unwrap_err();
    assert_eq!(e.api_code(), "PREKEY_BUNDLE_INVALID");
    // A substituted identity key (server-chosen) that cross-signs the ASK.
    let mut sub = other.bundle_for(&b);
    sub.signed_prekey = b.store.signed_prekey();
    assert!(a.store.start_session(&sub, &b.view()).is_err());
    // Signed prekey signature broken.
    let mut spk = b.bundle(false);
    spk.signed_prekey.key_id += 1;
    assert!(a.store.start_session(&spk, &b.view()).is_err());
    // Credential not live in the ledger.
    let mut view = b.view();
    view.credentials[0].ended_seq = Some(2);
    assert!(a.store.start_session(&b.bundle(false), &view).is_err());
    // Bundle for a credential the ledger does not have.
    let mut foreign = b.bundle(false);
    foreign.credential_id = other.cred.clone();
    assert!(a.store.start_session(&foreign, &b.view()).is_err());
    assert_eq!(a.store, before, "a rejected bundle changes nothing");
}

impl Dev {
    /// A bundle with this device's identity key claiming to be `victim`'s.
    fn bundle_for(&self, victim: &Dev) -> PrekeyBundle {
        PrekeyBundle {
            user_id: victim.user.clone(),
            device_id: victim.dev.clone(),
            credential_id: victim.cred.clone(),
            identity_key: self.ik_pub(),
            identity_xsig: self.xsig_over(&victim.spki()),
            signed_prekey: self.store.signed_prekey(),
            one_time_prekey: None,
        }
    }
}

#[test]
fn replay_and_tampering_consume_no_state() {
    let (mut a, mut b) = pair();
    let ap = a.peer();
    let m0 = a.send(&b.cred.clone(), &capsule(0), 0);
    b.store.decrypt_capsule(&ap, &m0).unwrap();
    let snapshot = b.store.clone();
    assert!(b.store.decrypt_capsule(&ap, &m0).is_err(), "replay");
    let mut t = a.send(&b.cred.clone(), &capsule(1), 1);
    let good = t.clone();
    t.ct.replace_range(0..2, if t.ct.starts_with("AA") { "BB" } else { "AA" });
    assert!(
        b.store.decrypt_capsule(&ap, &t).is_err(),
        "tampered ciphertext"
    );
    let mut h = good.clone();
    h.header.n += 5;
    assert!(b.store.decrypt_capsule(&ap, &h).is_err(), "tampered header");
    assert_eq!(
        b.store, snapshot,
        "failed decrypts leave the store unchanged"
    );
    assert_eq!(b.store.decrypt_capsule(&ap, &good).unwrap(), capsule(1));
    // A message from a different identity on that session is refused.
    let mut wrong = ap.clone();
    wrong.identity_key = dev(3).ik_pub();
    let m2 = a.send(&b.cred.clone(), &capsule(2), 2);
    assert!(b.store.decrypt_capsule(&wrong, &m2).is_err());
}

#[test]
fn one_time_prekey_is_single_use() {
    let mut b = dev(2);
    let bundle = b.bundle(true);
    let (mut a1, mut a3) = (dev(1), dev(3));
    a1.store.start_session(&bundle, &b.view()).unwrap();
    a3.store.start_session(&bundle, &b.view()).unwrap();
    let m1 = a1.send(&b.cred.clone(), &capsule(1), 1);
    let m3 = a3.send(&b.cred.clone(), &capsule(3), 3);
    b.store.decrypt_capsule(&a1.peer(), &m1).unwrap();
    let e = b.store.decrypt_capsule(&a3.peer(), &m3).unwrap_err();
    assert!(e.to_string().contains("one-time prekey"), "{e}");
}

#[test]
fn prekey_message_from_unledgered_identity_rejected() {
    let (mut a, mut b) = pair();
    let m = a.send(&b.cred.clone(), &capsule(1), 1);
    let before = b.store.clone();
    let mut imposter = a.peer();
    imposter.identity_key = dev(3).ik_pub();
    assert!(b.store.decrypt_capsule(&imposter, &m).is_err());
    assert_eq!(b.store, before, "OPK not consumed by a rejected message");
}

#[test]
fn capsule_requires_an_existing_ask_signature() {
    let (mut a, b) = pair();
    let before = a.store.clone();
    let c = capsule(1);
    let vk = a.vk();
    // No signature over this capsule's content (assertion for another one).
    let other = a.signed(&capsule(2), 1);
    assert!(a.store.encrypt_capsule(&b.cred, &c, &other, &vk).is_err());
    // Signed by a key that is not this device's ASK.
    let forged = a.signed_by(
        &SigningKey::from_bytes(&sha256(b"x").into()).unwrap(),
        &c,
        1,
    );
    assert!(a.store.encrypt_capsule(&b.cred, &c, &forged, &vk).is_err());
    // Assertion of another credential.
    let theirs = b.signed(&c, 1);
    assert!(a
        .store
        .encrypt_capsule(&b.cred, &c, &theirs, &b.vk())
        .is_err());
    assert_eq!(a.store, before, "no ratchet state consumed");
    let ok = a.signed(&c, 1);
    a.store.encrypt_capsule(&b.cred, &c, &ok, &vk).unwrap();
    assert_ne!(a.store, before);
}

#[test]
fn opk_batch_limits() {
    let mut d = dev(1);
    assert!(d.store.generate_one_time_prekeys(0).is_err());
    assert!(d.store.generate_one_time_prekeys(101).is_err());
    let k = d.store.generate_one_time_prekeys(100).unwrap();
    assert_eq!(k.len(), 100);
    assert_eq!(k[99].key_id, 100);
    let spk = d.store.rotate_signed_prekey();
    assert_eq!(spk.key_id, 2);
}

#[test]
fn control_messages_are_domain_separated_from_capsules() {
    let (mut a, mut b) = pair();
    let (ap, bp) = (a.peer(), b.peer());
    let m0 = a.send(&b.cred.clone(), &capsule(1), 1);
    assert_eq!(b.store.decrypt_capsule(&ap, &m0).unwrap(), capsule(1));
    let c = a
        .store
        .encrypt_control(&b.cred, b"{\"type\":\"DELETE\"}")
        .unwrap();
    // A control can never be accepted as a capsule, and consumes no state.
    assert!(b.store.decrypt_capsule(&ap, &c).is_err());
    assert_eq!(
        b.store.decrypt_control(&ap, &c).unwrap(),
        b"{\"type\":\"DELETE\"}"
    );
    // A capsule can never be accepted as a control.
    let m1 = a.send(&b.cred.clone(), &capsule(2), 2);
    assert!(b.store.decrypt_control(&ap, &m1).is_err());
    assert_eq!(b.store.decrypt_capsule(&ap, &m1).unwrap(), capsule(2));
    // Reply direction works too.
    let r = b.store.encrypt_control(&a.cred, b"x").unwrap();
    assert_eq!(a.store.decrypt_control(&bp, &r).unwrap(), b"x");
    assert!(a.store.encrypt_control("cred_unknown", b"x").is_err());
}
