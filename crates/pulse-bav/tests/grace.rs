//! Grace period at the BAV (DESIGN §5.6.4): anchor grant checks, chain state
//! and the ordered per-message checks. Every test takes `LOCK` because the
//! runtime system maximums (kill switch) are global Redis state.

mod common;

use std::sync::{Mutex, MutexGuard};

use common::*;
use p256::ecdsa::SigningKey;
use pulse_bav::error::Code;
use pulse_bav::grace::{GraceEndRequest, GraceLimits, GraceVerifyRequest};
use pulse_bav::verify::VerifyOutcome;
use pulse_bav::App;
use pulse_core::digest::{grace_digest, sign_grace};
use pulse_core::encoding::b64url_encode;
use pulse_core::ids::IdKind;
use pulse_core::payload::{
    ActionPayload, AssertionKind, BatchItem, BatchPayload, CommonFields, GraceGrant, GracePayload,
    SignedPayload,
};
use pulse_core::sig::public_key_to_spki;
use pulse_core::types::{ActionType, Target, TargetType};
use rand_core::OsRng;
use serde_json::{json, Value};
use uuid::Uuid;

static LOCK: Mutex<()> = Mutex::new(());
const WS: &str = "ws-conn-1";

fn setup() -> (MutexGuard<'static, ()>, App) {
    let g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let app = app();
    app.set_grace_limits(&GraceLimits {
        x_max: 120,
        y_max: 10,
    })
    .unwrap();
    (g, app)
}

/// Insert a conversation between `a` and `b`.
fn conversation(a: &Dev, b: &Dev, kind: &str, accepted: bool) -> Uuid {
    let id = new_uuid();
    let mut c = db();
    if kind == "DIRECT" {
        let (lo, hi) = if a.user < b.user {
            (a.user, b.user)
        } else {
            (b.user, a.user)
        };
        c.execute(
            "INSERT INTO conversations (id, kind, e2ee_protocol, direct_key, created_by, accepted_at)
             VALUES ($1,'DIRECT','SIGNAL_DR',$2,$3, CASE WHEN $4 THEN now() END)",
            &[&id, &format!("{lo}:{hi}"), &a.user, &accepted],
        )
        .unwrap();
    } else {
        c.execute(
            "INSERT INTO conversations (id, kind, e2ee_protocol, mls_epoch, created_by, accepted_at)
             VALUES ($1,'GROUP','MLS',1,$2, now())",
            &[&id, &a.user],
        )
        .unwrap();
    }
    for u in [a.user, b.user] {
        c.execute(
            "INSERT INTO conversation_members (conversation_id, user_id) VALUES ($1,$2)",
            &[&id, &u],
        )
        .unwrap();
    }
    id
}

fn conv_target(conv: Uuid) -> Target {
    Target {
        kind: TargetType::Conversation,
        id: wid(IdKind::Conversation, conv),
    }
}

/// Set a policy row for `owner` (scope) at a bumped head version. The
/// backing assertion row comes from a real BAV-verified action.
fn set_policy(app: &App, owner: &mut Dev, scope: &str, x: i32, y: i32) -> i64 {
    let (p, t, h) = comment(owner, app);
    let out = app
        .verify_and_consume(
            "test",
            &req(
                sign(owner, &p),
                expected_for(owner, "COMMENT_CREATE", &t, &h),
            ),
        )
        .unwrap();
    let aid = pulse_core::ids::PulseId::parse(out.result["assertion_id"].as_str().unwrap())
        .unwrap()
        .uuid;
    let mut c = db();
    let mut tx = c.transaction().unwrap();
    let v: i64 = tx
        .query_one(
            "INSERT INTO grace_policy_heads (user_id, version, updated_at) VALUES ($1, 2, now())
             ON CONFLICT (user_id) DO UPDATE SET version = grace_policy_heads.version + 1
             RETURNING version",
            &[&owner.user],
        )
        .unwrap()
        .get(0);
    tx.execute(
        "INSERT INTO grace_policies (user_id, scope, x, y, policy_version, assertion_id, signed_record, updated_at)
         VALUES ($1,$2,$3,$4,$5,$6,'\\x7b7d', now())
         ON CONFLICT (user_id, scope) DO UPDATE SET x = $3, y = $4, policy_version = $5, assertion_id = $6",
        &[&owner.user, &scope, &x, &y, &v, &aid],
    )
    .unwrap();
    tx.commit().unwrap();
    v
}

struct Anchor {
    out: VerifyOutcome,
    gk: SigningKey,
    conv: Uuid,
}

impl Anchor {
    fn id(&self) -> String {
        self.out.result["assertion_id"]
            .as_str()
            .unwrap()
            .to_string()
    }
    fn digest(&self) -> String {
        self.out.result["digest"].as_str().unwrap().to_string()
    }
}

/// Send a MESSAGE_SEND carrying a grant request.
fn anchor_ws(
    app: &App,
    d: &mut Dev,
    conv: Uuid,
    x: u32,
    y: u32,
    pv: u64,
    ws: Option<&str>,
) -> Anchor {
    let gk = SigningKey::random(&mut OsRng);
    let grant = GraceGrant {
        gk_pub: b64url_encode(&public_key_to_spki(gk.verifying_key())),
        x_s: x,
        y_max: y,
        policy_version: pv,
    };
    let ch = challenge(app, d, "MESSAGE_SEND");
    let t = conv_target(conv);
    let h = content_hash(format!("anchor-{}", new_uuid()).as_bytes());
    d.seq += 1;
    let common = CommonFields {
        actor_id: d.user_id(),
        credential_id: d.cred_id(),
        challenge_id: ch.challenge_id.clone(),
        challenge: ch.challenge.clone(),
        client_action_id: new_uuid().hyphenated().to_string(),
        client_ts: app.clock.now_ms(),
        seq: Some(d.seq),
    };
    let p = SignedPayload::Single(
        ActionPayload::new(
            AssertionKind::Action(ActionType::MessageSend),
            common,
            t.clone(),
            h.clone(),
            Some(grant),
        )
        .unwrap(),
    );
    let mut exp = json!({
        "user_id": d.user_id(), "device_id": d.device_id(), "action_type": "MESSAGE_SEND",
        "target": t, "content_hash": h,
    });
    if let Some(ws) = ws {
        exp["ws_connection_id"] = json!(ws);
    }
    let out = app
        .verify_and_consume(
            "test",
            &req(sign(d, &p), serde_json::from_value(exp).unwrap()),
        )
        .expect("the message itself is always accepted");
    Anchor { out, gk, conv }
}

fn anchor(app: &App, d: &mut Dev, conv: Uuid, x: u32, y: u32) -> Anchor {
    anchor_ws(app, d, conv, x, y, 1, Some(WS))
}

/// A grace frame under construction; tests mutate it before `send`.
struct Frame {
    p: GracePayload,
    body: Vec<u8>,
    sealed_len: usize,
    ws: String,
    sig: Vec<u8>,
}

fn frame(app: &App, d: &Dev, a: &Anchor, index: u32, prev: &str) -> Frame {
    let body = format!("grace-{}", new_uuid()).into_bytes();
    let p = GracePayload {
        v: 1,
        action_type: ActionType::MessageSendGrace,
        actor_id: d.user_id(),
        credential_id: d.cred_id(),
        target: conv_target(a.conv),
        content_hash: content_hash(&body),
        anchor_assertion_id: a.id(),
        grace_index: index,
        prev_digest: prev.to_string(),
        client_action_id: new_uuid().hyphenated().to_string(),
        client_ts: app.clock.now_ms(),
    };
    let sig = sign_grace(&a.gk, &p);
    Frame {
        sealed_len: body.len(),
        body,
        p,
        ws: WS.into(),
        sig,
    }
}

fn send(app: &App, d: &Dev, f: &Frame) -> Result<VerifyOutcome, Code> {
    let assertion = json!({
        "version": 1, "signed_payload": f.p.to_value(), "signature": b64url_encode(&f.sig),
    })
    .to_string();
    let expected = serde_json::from_value(json!({
        "user_id": d.user_id(), "device_id": d.device_id(),
        "conversation_id": f.p.target.id, "content_hash": content_hash(&f.body),
        "ws_connection_id": f.ws, "sealed_len": f.sealed_len,
    }))
    .unwrap();
    app.verify_grace(
        "test",
        &GraceVerifyRequest {
            assertion,
            expected,
        },
    )
    .map_err(|e| e.code)
}

/// Send the next valid grace message; returns its digest.
fn ok_next(app: &App, d: &Dev, a: &Anchor, index: u32, prev: &str) -> String {
    let f = frame(app, d, a, index, prev);
    let out = send(app, d, &f).unwrap_or_else(|c| panic!("grace {index} rejected: {c:?}"));
    assert_eq!(out.result["grace_index"], json!(index));
    grace_digest(&f.p).to_wire()
}

fn pair() -> (Dev, Dev, Uuid) {
    let a = enroll("ACTIVE", "PRIMARY");
    let b = enroll("ACTIVE", "PRIMARY");
    let conv = conversation(&a, &b, "DIRECT", true);
    (a, b, conv)
}

fn assert_dead(app: &App, d: &Dev, a: &Anchor, index: u32, prev: &str) {
    assert_eq!(
        send(app, d, &frame(app, d, a, index, prev)).unwrap_err(),
        Code::GraceNotActive,
        "the chain must be dead for the next otherwise-valid message"
    );
}

#[test]
fn valid_grant_acks_expiry_and_y_max() {
    let (_g, app) = setup();
    let (mut a, _b, conv) = pair();
    let an = anchor(&app, &mut a, conv, 60, 5);
    let g = &an.out.grace;
    assert_eq!(g["y_max"], json!(5));
    let verified = an.out.result["verified_at"].as_i64().unwrap();
    assert_eq!(g["grace_expires_at"].as_i64().unwrap(), verified + 60_000);
    assert_eq!(g["anchor_assertion_id"], json!(an.id()));
}

#[test]
fn invalid_grants_still_accept_the_message() {
    let (_g, app) = setup();
    let (mut a, mut b, conv) = pair();
    let null = |an: &Anchor, why: &str| {
        assert!(an.out.grace.is_null(), "{why}: grant must be null");
        assert!(
            an.out.result["assertion_id"].is_string(),
            "{why}: message accepted"
        );
    };
    // Not sent over a WebSocket connection.
    null(&anchor_ws(&app, &mut a, conv, 60, 5, 1, None), "no ws");
    // Exceeds the default recipient policy (60 s / 5).
    null(&anchor(&app, &mut a, conv, 61, 5), "x over policy");
    null(&anchor(&app, &mut a, conv, 60, 6), "y over policy");
    // Stale / future policy_version.
    null(
        &anchor_ws(&app, &mut a, conv, 60, 5, 2, Some(WS)),
        "wrong version",
    );
    // Unaccepted message request.
    let c = enroll("ACTIVE", "PRIMARY");
    let pending = conversation(&a, &c, "DIRECT", false);
    null(&anchor(&app, &mut a, pending, 60, 5), "unaccepted");
    // Group conversation.
    let group = conversation(&a, &c, "GROUP", true);
    null(&anchor(&app, &mut a, group, 60, 5), "group");
    // Recipient tightened policy: per-chat overrides the default.
    let v = set_policy(&app, &mut b, "default", 120, 10) as u64;
    assert!(anchor_ws(&app, &mut a, conv, 120, 10, v, Some(WS))
        .out
        .grace
        .is_object());
    null(
        &anchor_ws(&app, &mut a, conv, 120, 10, v - 1, Some(WS)),
        "stale version",
    );
    let v = set_policy(&app, &mut b, &conv.hyphenated().to_string(), 15, 1) as u64;
    null(
        &anchor_ws(&app, &mut a, conv, 60, 5, v, Some(WS)),
        "over chat policy",
    );
    assert!(anchor_ws(&app, &mut a, conv, 15, 1, v, Some(WS))
        .out
        .grace
        .is_object());
    // Recipient switched grace Off for this chat.
    let v = set_policy(&app, &mut b, &conv.hyphenated().to_string(), 0, 0) as u64;
    null(&anchor_ws(&app, &mut a, conv, 15, 1, v, Some(WS)), "off");
    // Sender cap.
    let (mut s, _r, conv2) = pair();
    set_policy(&app, &mut s, "sender_cap", 15, 2);
    null(&anchor(&app, &mut s, conv2, 60, 5), "over sender cap");
    assert!(anchor(&app, &mut s, conv2, 15, 2).out.grace.is_object());
    // A block in either direction.
    let (mut s, r, conv3) = pair();
    db().execute(
        "INSERT INTO blocks (blocker_id, blocked_id) VALUES ($1,$2)",
        &[&r.user, &s.user],
    )
    .unwrap();
    null(&anchor(&app, &mut s, conv3, 60, 5), "blocked");
}

#[test]
fn flow_b_probation_credentials_never_anchor() {
    let (_g, app) = setup();
    // (The WebAuthn-credential case is in tests/webauthn.rs, with a real
    // WebAuthn signature: webauthn_credential_never_anchors_grace.)
    // D-12: PROBATION after FIRST may anchor, after flow B may not.
    let mut p = enroll("PROBATION", "PRIMARY");
    let q = enroll("ACTIVE", "PRIMARY");
    let conv = conversation(&p, &q, "DIRECT", true);
    assert!(anchor(&app, &mut p, conv, 60, 5).out.grace.is_object());
    db().execute(
        "UPDATE credentials SET onboarding_flow = 'B' WHERE id = $1",
        &[&p.cred],
    )
    .unwrap();
    assert!(anchor(&app, &mut p, conv, 60, 5).out.grace.is_null());
}

/// INV-22: x_s > 120 or y_max > 10 is never granted, whatever the policy.
#[test]
fn hard_maximums_are_never_exceeded() {
    let (_g, app) = setup();
    let (mut a, mut b, conv) = pair();
    let v = set_policy(&app, &mut b, "default", 120, 10) as u64;
    for (x, y) in [(121u32, 10u32), (120, 11), (3600, 255)] {
        // The core refuses to build such a payload, so sign raw JSON.
        let gk = SigningKey::random(&mut OsRng);
        let ch = challenge(&app, &a, "MESSAGE_SEND");
        let t = conv_target(conv);
        let h = content_hash(b"big");
        a.seq += 1;
        let payload = json!({
            "v": 1, "action_type": "MESSAGE_SEND", "actor_id": a.user_id(),
            "credential_id": a.cred_id(), "target": t, "content_hash": h,
            "challenge_id": ch.challenge_id, "challenge": ch.challenge,
            "client_action_id": new_uuid().hyphenated().to_string(),
            "client_ts": app.clock.now_ms(), "seq": a.seq,
            "grace": {"gk_pub": b64url_encode(&public_key_to_spki(gk.verifying_key())),
                      "x_s": x, "y_max": y, "policy_version": v},
        });
        let mut msg = b"PULSE-AA-v1\0".to_vec();
        msg.extend(pulse_core::jcs::canonicalize(&payload).unwrap());
        let digest = pulse_core::encoding::Sha256Hash::of(&msg);
        let sig = pulse_core::sig::sign_prehash(&a.sk, digest.as_bytes());
        let env = json!({
            "version": 1, "format": "pulse-native-v1", "credential_id": a.cred_id(),
            "challenge_id": ch.challenge_id, "signed_payload": payload,
            "signature": b64url_encode(&sig),
        })
        .to_string();
        let mut exp = serde_json::to_value(json!({
            "user_id": a.user_id(), "device_id": a.device_id(), "action_type": "MESSAGE_SEND",
            "target": t, "content_hash": h, "ws_connection_id": WS,
        }))
        .unwrap();
        exp["ws_connection_id"] = json!(WS);
        let r = app.verify_and_consume("test", &req(env, serde_json::from_value(exp).unwrap()));
        let aid = match r {
            Ok(o) => {
                assert!(o.grace.is_null(), "x={x} y={y} must never be granted");
                o.result["assertion_id"].as_str().unwrap().to_string()
            }
            Err(e) => {
                assert_eq!(e.code, Code::AssertionMalformed);
                wid(IdKind::Assertion, new_uuid())
            }
        };
        // No chain state exists for the credential.
        let an = Anchor {
            out: dummy_outcome(&aid, &digest.to_wire()),
            gk,
            conv,
        };
        assert_dead(&app, &a, &an, 1, &digest.to_wire());
    }
}

fn dummy_outcome(aid: &str, digest: &str) -> VerifyOutcome {
    VerifyOutcome {
        result: json!({"assertion_id": aid, "digest": digest}),
        token: String::new(),
        next_challenge: None,
        replayed: false,
        grace: Value::Null,
    }
}

#[test]
fn batch_message_send_never_anchors_and_ends_the_chain() {
    let (_g, app) = setup();
    let (mut a, _b, conv) = pair();
    let an = anchor(&app, &mut a, conv, 60, 5);
    assert!(an.out.grace.is_object());
    let ch = challenge(&app, &a, "MESSAGE_SEND");
    a.seq += 1;
    let common = CommonFields {
        actor_id: a.user_id(),
        credential_id: a.cred_id(),
        challenge_id: ch.challenge_id.clone(),
        challenge: ch.challenge.clone(),
        client_action_id: new_uuid().hyphenated().to_string(),
        client_ts: app.clock.now_ms(),
        seq: Some(a.seq),
    };
    let t = conv_target(conv);
    let h = content_hash(b"outbox");
    let item = BatchItem {
        action_type: ActionType::MessageSend,
        target: t.clone(),
        content_hash: h.clone(),
        nonce: new_uuid().hyphenated().to_string(),
    };
    let p = SignedPayload::Batch(BatchPayload::new(common, vec![item]).unwrap());
    let exp = serde_json::from_value(json!({
        "user_id": a.user_id(), "device_id": a.device_id(), "action_type": "MESSAGE_SEND",
        "items": [{"action_type": "MESSAGE_SEND", "target": t, "content_hash": h}],
        "ws_connection_id": WS,
    }))
    .unwrap();
    let out = app
        .verify_and_consume("test", &req(sign(&a, &p), exp))
        .unwrap();
    assert!(out.grace.is_null());
    // A batch is a new accepted MESSAGE_SEND from the credential: old chain over.
    assert_dead(&app, &a, &an, 1, &an.digest());
}

#[test]
fn y_messages_then_limit_reached_with_linked_rows() {
    let (_g, app) = setup();
    let (mut a, _b, conv) = pair();
    let an = anchor(&app, &mut a, conv, 60, 3);
    let mut prev = an.digest();
    for i in 1..=3 {
        prev = ok_next(&app, &a, &an, i, &prev);
    }
    assert_eq!(
        send(&app, &a, &frame(&app, &a, &an, 4, &prev)).unwrap_err(),
        Code::GraceLimitReached
    );
    assert_dead(&app, &a, &an, 4, &prev);
    // Each grace message has its own row linked to the anchor (INV-32).
    let anchor_uuid = pulse_core::ids::PulseId::parse(&an.id()).unwrap().uuid;
    let rows = db()
        .query(
            "SELECT grace_index, assertion_id FROM message_assertions
              WHERE anchor_assertion_id = $1 ORDER BY grace_index",
            &[&anchor_uuid],
        )
        .unwrap();
    let idx: Vec<i16> = rows.iter().map(|r| r.get(0)).collect();
    assert_eq!(idx, vec![1, 2, 3]);
    let mut ids: Vec<Uuid> = rows.iter().map(|r| r.get(1)).collect();
    ids.dedup();
    assert_eq!(ids.len(), 3);
    assert!(!ids.contains(&anchor_uuid));
}

#[test]
fn window_runs_from_anchor_and_does_not_slide() {
    let (_g, app) = setup();
    let (mut a, _b, conv) = pair();
    let an = anchor(&app, &mut a, conv, 15, 5);
    app.clock.advance_ms(14_000);
    let d1 = ok_next(&app, &a, &an, 1, &an.digest());
    // An accepted message at t=14 s must not extend the 15 s window.
    app.clock.advance_ms(1_001);
    assert_eq!(
        send(&app, &a, &frame(&app, &a, &an, 2, &d1)).unwrap_err(),
        Code::GraceExpired
    );
    app.clock.advance_ms(-10_000);
    assert_dead(&app, &a, &an, 2, &d1);
}

#[test]
fn any_failed_check_kills_the_chain() {
    let (_g, app) = setup();
    type Tamper = fn(&mut Frame, &Anchor);
    let cases: [(&str, Tamper, Code); 6] = [
        (
            "wrong index",
            |f, a| {
                f.p.grace_index = 2;
                f.sig = sign_grace(&a.gk, &f.p)
            },
            Code::GraceChainBroken,
        ),
        (
            "wrong prev_digest",
            |f, a| {
                f.p.prev_digest = content_hash(b"other");
                f.sig = sign_grace(&a.gk, &f.p)
            },
            Code::GraceChainBroken,
        ),
        (
            "bad GK signature",
            |f, _| f.sig = sign_grace(&SigningKey::random(&mut OsRng), &f.p),
            Code::AssertionSignatureInvalid,
        ),
        (
            "oversize",
            |f, _| f.sealed_len = 4097,
            Code::PayloadTooLarge,
        ),
        (
            "content hash mismatch",
            |f, _| f.body = b"different bytes".to_vec(),
            Code::AssertionPayloadMismatch,
        ),
        (
            "clock skew",
            |f, a| {
                f.p.client_ts -= 91_000;
                f.sig = sign_grace(&a.gk, &f.p)
            },
            Code::AssertionClockSkew,
        ),
    ];
    for (name, tamper, code) in cases {
        let (mut a, _b, conv) = pair();
        let an = anchor(&app, &mut a, conv, 60, 5);
        let mut f = frame(&app, &a, &an, 1, &an.digest());
        tamper(&mut f, &an);
        assert_eq!(send(&app, &a, &f).unwrap_err(), code, "{name}");
        assert_dead(&app, &a, &an, 1, &an.digest());
    }
}

#[test]
fn frame_on_another_connection_is_not_active() {
    let (_g, app) = setup();
    let (mut a, _b, conv) = pair();
    let an = anchor(&app, &mut a, conv, 60, 5);
    let mut f = frame(&app, &a, &an, 1, &an.digest());
    f.ws = "ws-conn-2".into();
    assert_eq!(send(&app, &a, &f).unwrap_err(), Code::GraceNotActive);
    assert_dead(&app, &a, &an, 1, &an.digest());
    // Socket closed: the gateway ends chains bound to that connection.
    let an = anchor(&app, &mut a, conv, 60, 5);
    let r = app
        .end_grace(&GraceEndRequest {
            ws_connection_id: Some(WS.into()),
            user_id: Some(a.user_id()),
            reason: "socket_closed".into(),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(r["ended"].as_array().unwrap().len(), 1);
    assert_dead(&app, &a, &an, 1, &an.digest());
}

#[test]
fn another_users_frame_cannot_use_or_kill_a_chain() {
    let (_g, app) = setup();
    let (mut a, b, conv) = pair();
    let an = anchor(&app, &mut a, conv, 60, 5);
    // Bob replays Alice's payload shape under his own session.
    let f = frame(&app, &a, &an, 1, &an.digest());
    assert!(send(&app, &b, &f).is_err());
    ok_next(&app, &a, &an, 1, &an.digest());
}

#[test]
fn chain_enders_policy_block_revoke_freeze_new_anchor() {
    let (_g, app) = setup();
    // Recipient policy changed since the anchor.
    let (mut a, mut b, conv) = pair();
    let an = anchor(&app, &mut a, conv, 60, 5);
    set_policy(&app, &mut b, "default", 15, 1);
    assert_eq!(
        send(&app, &a, &frame(&app, &a, &an, 1, &an.digest())).unwrap_err(),
        Code::GracePolicyChanged
    );
    assert_dead(&app, &a, &an, 1, &an.digest());
    // Block.
    let (mut a, b, conv) = pair();
    let an = anchor(&app, &mut a, conv, 60, 5);
    db().execute(
        "INSERT INTO blocks (blocker_id, blocked_id) VALUES ($1,$2)",
        &[&b.user, &a.user],
    )
    .unwrap();
    assert_eq!(
        send(&app, &a, &frame(&app, &a, &an, 1, &an.digest())).unwrap_err(),
        Code::ForbiddenTarget
    );
    // Credential revoked / frozen.
    for status in ["REVOKED", "FROZEN", "INVALIDATED"] {
        let (mut a, _b, conv) = pair();
        let an = anchor(&app, &mut a, conv, 60, 5);
        set_status(&a, status);
        assert_eq!(
            send(&app, &a, &frame(&app, &a, &an, 1, &an.digest())).unwrap_err(),
            Code::CredentialRevoked,
            "{status}"
        );
        set_status(&a, "ACTIVE");
        assert_dead(&app, &a, &an, 1, &an.digest());
    }
    // Account frozen.
    let (mut a, _b, conv) = pair();
    let an = anchor(&app, &mut a, conv, 60, 5);
    db().execute(
        "UPDATE users SET frozen_at = now() WHERE id = $1",
        &[&a.user],
    )
    .unwrap();
    assert_eq!(
        send(&app, &a, &frame(&app, &a, &an, 1, &an.digest())).unwrap_err(),
        Code::AccountFrozen
    );
    // A new anchor in another chat ends the previous chain.
    let (mut a, _b, conv) = pair();
    let c = enroll("ACTIVE", "PRIMARY");
    let conv2 = conversation(&a, &c, "DIRECT", true);
    let old = anchor(&app, &mut a, conv, 60, 5);
    let new = anchor(&app, &mut a, conv2, 60, 5);
    assert!(new.out.grace.is_object());
    assert_dead(&app, &a, &old, 1, &old.digest());
    // ... and so does a plain MESSAGE_SEND without a grant (new chain is fine
    // until then).
    let new = anchor(&app, &mut a, conv2, 60, 5);
    ok_next(&app, &a, &new, 1, &new.digest());
}

#[test]
fn kill_switch_and_system_maximums() {
    let (_g, app) = setup();
    let (mut a, _b, conv) = pair();
    let an = anchor(&app, &mut a, conv, 60, 5);
    let r = app
        .set_grace_limits(&GraceLimits { x_max: 0, y_max: 0 })
        .unwrap();
    assert!(r["ended"].as_u64().unwrap() >= 1);
    assert_dead(&app, &a, &an, 1, &an.digest());
    assert!(
        anchor(&app, &mut a, conv, 60, 5).out.grace.is_null(),
        "kill switch on"
    );
    // Lowered system maximum bounds new grants.
    app.set_grace_limits(&GraceLimits {
        x_max: 30,
        y_max: 2,
    })
    .unwrap();
    assert!(anchor(&app, &mut a, conv, 60, 5).out.grace.is_null());
    assert!(anchor(&app, &mut a, conv, 30, 2).out.grace.is_object());
    // Raising cannot exceed the hard maximums.
    let r = app
        .set_grace_limits(&GraceLimits {
            x_max: 9999,
            y_max: 99,
        })
        .unwrap();
    assert_eq!(
        (r["x_max"].as_u64(), r["y_max"].as_u64()),
        (Some(120), Some(10))
    );
}

#[test]
fn redis_down_means_no_grace() {
    let (_g, app) = setup();
    let (mut a, _b, conv) = pair();
    let an = anchor(&app, &mut a, conv, 60, 5);
    let dead = app_with(
        pulse_bav::config::Env::Test,
        0,
        &infra().0,
        "redis://127.0.0.1:1/0",
    );
    let e = send(&dead, &a, &frame(&dead, &a, &an, 1, &an.digest())).unwrap_err();
    assert_eq!(e, Code::BavUnavailable);
}

#[test]
fn identical_retry_is_idempotent_and_does_not_advance() {
    let (_g, app) = setup();
    let (mut a, _b, conv) = pair();
    let an = anchor(&app, &mut a, conv, 60, 5);
    let f = frame(&app, &a, &an, 1, &an.digest());
    let first = send(&app, &a, &f).unwrap();
    let again = send(&app, &a, &f).unwrap();
    assert!(again.replayed);
    assert_eq!(first.result["assertion_id"], again.result["assertion_id"]);
    ok_next(&app, &a, &an, 2, &grace_digest(&f.p).to_wire());
}

/// INV-25: a GK signature can never verify as an ASK assertion, and an ASK
/// signature can never verify as a grace message.
#[test]
fn domain_separation() {
    let (_g, app) = setup();
    let (mut a, _b, conv) = pair();
    let an = anchor(&app, &mut a, conv, 60, 5);
    // Grace frame signed by the ASK instead of the GK.
    let mut f = frame(&app, &a, &an, 1, &an.digest());
    f.sig = sign_grace(&a.sk, &f.p);
    assert_eq!(
        send(&app, &a, &f).unwrap_err(),
        Code::AssertionSignatureInvalid
    );
    // A grace payload + signature submitted as an Action Assertion.
    let an = anchor(&app, &mut a, conv, 60, 5);
    let f = frame(&app, &a, &an, 1, &an.digest());
    let ch = challenge(&app, &a, "MESSAGE_SEND");
    let env = json!({
        "version": 1, "format": "pulse-native-v1", "credential_id": a.cred_id(),
        "challenge_id": ch.challenge_id, "signed_payload": f.p.to_value(),
        "signature": b64url_encode(&f.sig),
    })
    .to_string();
    let exp = expected_for(&a, "MESSAGE_SEND", &f.p.target, &f.p.content_hash);
    let before = count_rows(&a);
    assert!(app.verify_and_consume("test", &req(env, exp)).is_err());
    assert_eq!(count_rows(&a), before);
}
