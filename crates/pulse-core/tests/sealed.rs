//! Sealed Content, Key Capsule, evidence tuple and recipient verification
//! (§7.2, §7.3, §17.9, §5.6.3), including negative tests.
//!
//! Vector file: testvectors/sealed.json (regenerate with PULSE_REGEN_VECTORS=1).

mod common;

use common::*;
use pulse_core::digest::{assertion_digest, sign_assertion, sign_grace};
use pulse_core::encoding::{b64url_encode, sha256, Sha256Hash};
use pulse_core::envelope::Envelope;
use pulse_core::evidence::EvidenceTuple;
use pulse_core::ids::IdKind;
use pulse_core::payload::{ActionPayload, AssertionKind, GraceGrant, GracePayload, SignedPayload};
use pulse_core::sealed::{self, BodyKind, Capsule, SealSecrets, Sealed};
use pulse_core::sig::public_key_to_spki;
use pulse_core::types::{ActionType, Target, TargetType};
use pulse_core::verify::*;
use serde_json::{json, Value};

fn conv() -> String {
    id(IdKind::Conversation, 4)
}
fn cred() -> String {
    id(IdKind::Credential, 2)
}
fn secrets() -> SealSecrets {
    SealSecrets {
        k_c: sha256(b"vector k_c"),
        r: sha256(b"vector r"),
        iv: sha256(b"vector iv")[..24].try_into().unwrap(),
    }
}
fn padded(text: &str) -> Vec<u8> {
    sealed::pad(BodyKind::Text, text.as_bytes()).unwrap()
}
fn seal_text(text: &str) -> Sealed {
    sealed::seal_with(&padded(text), &secrets(), &conv(), &cred()).unwrap()
}

fn anchor_for(s: &Sealed, grant: Option<GraceGrant>) -> (SignedPayload, Value) {
    let p = SignedPayload::Single(
        ActionPayload::new(
            AssertionKind::Action(ActionType::MessageSend),
            common(2, Some(4813)),
            Target::new(TargetType::Conversation, conv()).unwrap(),
            s.content_hash.to_wire(),
            grant,
        )
        .unwrap(),
    );
    let env = json!({
        "version": 1, "format": "pulse-native-v1",
        "credential_id": cred(), "challenge_id": p.common().challenge_id,
        "signed_payload": p.to_value(),
        "signature": b64url_encode(&sign_assertion(&ask(), &p)),
    });
    (p, env)
}

fn window() -> LiveWindow {
    LiveWindow {
        from_ms: T0 as i64 - 1000,
        until_ms: None,
    }
}

#[test]
fn seal_open_round_trip_and_content_hash() {
    let s = seal_text("hello, pulse");
    assert_eq!(s.content_hash, Sha256Hash::of(&s.c));
    let o = sealed::open(&s.c, &s.secrets.k_c, &conv(), &cred()).unwrap();
    assert_eq!(o.body, b"hello, pulse");
    assert_eq!(o.kind, BodyKind::Text);
    assert_eq!(o.r, s.secrets.r);
    // random seal also round-trips and differs
    let s2 = sealed::seal(&padded("hello, pulse"), &conv(), &cred()).unwrap();
    assert_ne!(s2.c, s.c);
    assert_eq!(
        sealed::open(&s2.c, &s2.secrets.k_c, &conv(), &cred())
            .unwrap()
            .body,
        b"hello, pulse"
    );
}

#[test]
fn padding_is_deterministic_and_bucketed() {
    assert_eq!(padded("abc"), padded("abc"));
    assert_eq!(padded("abc").len(), 256);
    assert_eq!(padded("abcd").len(), padded("abc").len());
    assert_eq!(padded(&"x".repeat(300)).len(), 512);
    assert_eq!(sealed::bucket_len(16_385), 32_768);
    assert_eq!(sealed::bucket_len(40_000), 49_152);
    assert_eq!(sealed::unpad(&padded("abc")).unwrap().1, b"abc");
    let mut bad = padded("abc");
    bad[100] = 1;
    assert!(sealed::unpad(&bad).is_err(), "non-zero padding");
    let mut short = padded("abc");
    short.pop();
    assert!(sealed::unpad(&short).is_err(), "wrong bucket");
    assert!(
        sealed::pad(BodyKind::Text, &[0xff]).is_err(),
        "text must be UTF-8"
    );
}

#[test]
fn tampering_fails_open() {
    let s = seal_text("tamper me");
    for i in [0usize, 1, 20, 40, 60, s.c.len() - 40, s.c.len() - 1] {
        let mut c = s.c.clone();
        c[i] ^= 0x01;
        assert!(
            sealed::open(&c, &s.secrets.k_c, &conv(), &cred()).is_err(),
            "bit {i}"
        );
    }
    // Wrong AAD ids
    assert!(sealed::open(&s.c, &s.secrets.k_c, &id(IdKind::Conversation, 5), &cred()).is_err());
    assert!(sealed::open(&s.c, &s.secrets.k_c, &conv(), &id(IdKind::Credential, 3)).is_err());
    // Wrong key
    let mut k = s.secrets.k_c;
    k[0] ^= 1;
    assert!(sealed::open(&s.c, &k, &conv(), &cred()).is_err());
}

#[test]
fn commitment_binds_plaintext_even_with_valid_aead() {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};
    use pulse_core::error::CoreError;

    // Build a C whose AEAD is valid but whose commit != HMAC(r, P).
    let sec = secrets();
    let p = padded("forged plaintext");
    let mut r2 = sec.r;
    r2[0] ^= 0x55;
    let wrong_commit = sealed::commitment(&r2, &p);
    assert!(!sealed::commitment_matches(&sec.r, &p, &wrong_commit));
    let aad = sealed::aad(&wrong_commit, &conv(), &cred()).unwrap();
    let mut pt = p.clone();
    pt.extend_from_slice(&sec.r);
    let ct = XChaCha20Poly1305::new((&sec.k_c).into())
        .encrypt(
            &XNonce::from(sec.iv),
            Payload {
                msg: &pt,
                aad: &aad,
            },
        )
        .unwrap();
    let mut c = vec![0x01u8];
    c.extend_from_slice(&wrong_commit);
    c.extend_from_slice(&sec.iv);
    c.extend_from_slice(&ct);

    match sealed::open(&c, &sec.k_c, &conv(), &cred()) {
        Err(CoreError::SealedInvalid(m)) => assert_eq!(m, "commitment mismatch"),
        other => panic!("expected commitment mismatch, got {other:?}"),
    }

    // Same C through verify_message with a consistent capsule and assertion.
    let forged = Sealed {
        c: c.clone(),
        header: sealed::Header::parse(&c).unwrap(),
        content_hash: Sha256Hash::of(&c),
        secrets: sec,
    };
    let (_, env) = anchor_for(&forged, None);
    let parsed = Envelope::parse_json(&env.to_string()).unwrap();
    let vk = *ask().verifying_key();
    match verify_message(&c, &forged.capsule(), &parsed, &vk, &window(), &conv()) {
        Err(VerifyError::Open(m)) => assert!(m.contains("commitment mismatch"), "{m}"),
        other => panic!("expected Open error, got {other:?}"),
    }
}

#[test]
fn capsule_round_trip_strict() {
    let cap = seal_text("x").capsule();
    assert_eq!(Capsule::from_bytes(&cap.to_bytes()).unwrap(), cap);
    assert!(Capsule::from_bytes(br#"{"v":1,"k_c":"AA","content_hash":"x","extra":1}"#).is_err());
}

#[test]
fn evidence_rebuilds_identical_c_and_detects_tampering() {
    let s = seal_text("evidence");
    let p = padded("evidence");
    let (_, env) = anchor_for(&s, None);
    let ev = EvidenceTuple::from_sealed(&s, &p, env, None, Some("receipt".into()));
    let json = serde_json::to_string(&ev).unwrap();
    let ev = EvidenceTuple::parse_json(&json).unwrap();
    let (c, b) = ev.rebuild().unwrap();
    assert_eq!(c, s.c);
    assert_eq!(b.conversation_id, conv());

    let mut bad = ev.clone();
    let mut r = s.secrets.r;
    r[3] ^= 0x80;
    bad.r = b64url_encode(&r);
    assert!(bad.rebuild().is_err(), "flipped r");
    let mut bad = ev.clone();
    let mut pp = p.clone();
    pp[6] ^= 1;
    bad.p = b64url_encode(&pp);
    assert!(bad.rebuild().is_err(), "flipped P");
    let mut bad = ev.clone();
    let mut k = s.secrets.k_c;
    k[0] ^= 1;
    bad.k_c = b64url_encode(&k);
    assert!(
        bad.rebuild().is_err(),
        "flipped K_c changes C so content_hash differs"
    );
    let mut bad = ev.clone();
    bad.assertion["signed_payload"]["target"]["id"] = json!(id(IdKind::Conversation, 9));
    assert!(bad.rebuild().is_err(), "AAD conversation changed");
}

#[test]
fn recipient_checks_1_to_4() {
    let s = seal_text("verify me");
    let (_, env) = anchor_for(&s, None);
    let parsed = Envelope::parse_json(&env.to_string()).unwrap();
    let vk = *ask().verifying_key();
    let cap = s.capsule();
    let (o, d) = verify_message(&s.c, &cap, &parsed, &vk, &window(), &conv()).unwrap();
    assert_eq!(o.body, b"verify me");
    assert_eq!(d, assertion_digest(&parsed.payload));

    // check 1: capsule hash or C mismatch
    let mut c = s.c.clone();
    c[70] ^= 1;
    assert_eq!(
        verify_message(&c, &cap, &parsed, &vk, &window(), &conv())
            .unwrap_err()
            .code(),
        "CONTENT_HASH_MISMATCH"
    );
    // check 2: wrong K_c in an otherwise consistent capsule
    let mut bad_cap = cap.clone();
    bad_cap.k_c[0] ^= 1;
    assert!(matches!(
        verify_message(&s.c, &bad_cap, &parsed, &vk, &window(), &conv()),
        Err(VerifyError::Open(_))
    ));
    // check 3: wrong key; credential not live
    let other = *key("someone else").verifying_key();
    assert!(matches!(
        verify_message(&s.c, &cap, &parsed, &other, &window(), &conv()),
        Err(VerifyError::Signature(_))
    ));
    let dead = LiveWindow {
        from_ms: 0,
        until_ms: Some(T0 as i64 - 1),
    };
    assert_eq!(
        verify_message(&s.c, &cap, &parsed, &vk, &dead, &conv()),
        Err(VerifyError::CredentialNotLive)
    );
    // check 4: other conversation
    assert!(matches!(
        verify_message(
            &s.c,
            &cap,
            &parsed,
            &vk,
            &window(),
            &id(IdKind::Conversation, 7)
        ),
        Err(VerifyError::Target(_))
    ));
}

fn grace_setup() -> (AnchorInfo, Vec<(GracePayload, Vec<u8>)>) {
    let s = seal_text("anchor");
    let grant = GraceGrant {
        gk_pub: b64url_encode(&public_key_to_spki(gk().verifying_key())),
        x_s: 60,
        y_max: 3,
        policy_version: 7,
    };
    let (p, _) = anchor_for(&s, Some(grant.clone()));
    let anchor = AnchorInfo {
        assertion_id: id(IdKind::Assertion, 6),
        digest: assertion_digest(&p),
        actor_id: id(IdKind::User, 1),
        credential_id: cred(),
        conversation_id: conv(),
        client_ts: p.common().client_ts,
        grant,
    };
    let mut prev = anchor.digest;
    let mut msgs = vec![];
    for i in 1..=4 {
        let mut m = grace_message(i, &prev);
        m.client_ts = anchor.client_ts + 1000 * i as i64;
        prev = pulse_core::digest::grace_digest(&m);
        let sig = sign_grace(&gk(), &m);
        msgs.push((m, sig));
    }
    (anchor, msgs)
}

const POLICY: RecipientPolicy = RecipientPolicy { x_s: 60, y_max: 5 };

#[test]
fn grace_chain_accepts_valid_links() {
    let (a, msgs) = grace_setup();
    let mut prev = a.digest;
    for (i, (m, sig)) in msgs.iter().take(3).enumerate() {
        prev = check_grace_link(&a, &POLICY, i as u32 + 1, &prev, m, sig).unwrap();
    }
}

#[test]
fn grace_chain_rejections() {
    let (a, msgs) = grace_setup();
    let d1 = check_grace_link(&a, &POLICY, 1, &a.digest, &msgs[0].0, &msgs[0].1).unwrap();
    // wrong prev_digest
    assert!(check_grace_link(&a, &POLICY, 2, &a.digest, &msgs[1].0, &msgs[1].1).is_err());
    // index > y_max (y_max = 3, message 4) even with a correct link
    let d2 = check_grace_link(&a, &POLICY, 2, &d1, &msgs[1].0, &msgs[1].1).unwrap();
    let d3 = check_grace_link(&a, &POLICY, 3, &d2, &msgs[2].0, &msgs[2].1).unwrap();
    assert_eq!(
        check_grace_link(&a, &POLICY, 4, &d3, &msgs[3].0, &msgs[3].1),
        Err(VerifyError::Grace("grace_index exceeds y_max"))
    );
    // client_ts beyond x_s
    let mut m = msgs[0].0.clone();
    m.client_ts = a.client_ts + 60_001;
    let sig = sign_grace(&gk(), &m);
    assert_eq!(
        check_grace_link(&a, &POLICY, 1, &a.digest, &m, &sig),
        Err(VerifyError::Grace("client_ts outside x_s window"))
    );
    // grant beyond recipient's own policy
    let strict = RecipientPolicy { x_s: 30, y_max: 5 };
    assert!(check_grace_link(&a, &strict, 1, &a.digest, &msgs[0].0, &msgs[0].1).is_err());
    // signature by the ASK instead of GK (domain separation / wrong key)
    let sig = sign_grace(&ask(), &msgs[0].0);
    assert!(check_grace_link(&a, &POLICY, 1, &a.digest, &msgs[0].0, &sig).is_err());
    // out-of-order index
    assert!(check_grace_link(&a, &POLICY, 2, &a.digest, &msgs[0].0, &msgs[0].1).is_err());
}

#[test]
fn grace_content_text_only_and_small() {
    let s = seal_text("ok");
    let o = sealed::open(&s.c, &s.secrets.k_c, &conv(), &cred()).unwrap();
    check_grace_content(&s.c, &o).unwrap();
    let p = sealed::pad(BodyKind::Media, br#"{"media":[]}"#).unwrap();
    let m = sealed::seal_with(&p, &secrets(), &conv(), &cred()).unwrap();
    let o = sealed::open(&m.c, &m.secrets.k_c, &conv(), &cred()).unwrap();
    assert!(check_grace_content(&m.c, &o).is_err());
    let big = seal_text(&"y".repeat(5000));
    let o = sealed::open(&big.c, &big.secrets.k_c, &conv(), &cred()).unwrap();
    assert!(check_grace_content(&big.c, &o).is_err());
}

#[test]
fn sealed_vectors() {
    let s = seal_text("Pulse sealed vector");
    let (p, env) = anchor_for(&s, None);
    let v = json!({
        "conversation_id": conv(),
        "sender_credential_id": cred(),
        "kind": "text",
        "body": "Pulse sealed vector",
        "k_c": b64url_encode(&s.secrets.k_c),
        "r": b64url_encode(&s.secrets.r),
        "iv": b64url_encode(&s.secrets.iv),
        "p": b64url_encode(&padded("Pulse sealed vector")),
        "c": b64url_encode(&s.c),
        "content_hash": s.content_hash.to_wire(),
        "assertion": env,
        "assertion_digest": assertion_digest(&p).to_wire(),
    });
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/testvectors/sealed.json");
    if std::env::var("PULSE_REGEN_VECTORS").is_ok_and(|x| x == "1") {
        std::fs::write(path, serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
    }
    let disk: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(disk, v, "sealed.json drifted");
}
