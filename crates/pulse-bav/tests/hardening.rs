//! Status cache (INV-19), durable single-use backstop (INV-5), fail-closed
//! behaviour (INV-2) and production policy (INV-13) tests.

mod common;

use std::time::Duration;

use common::*;
use pulse_bav::cache::{CredCache, MAX_TTL};
use pulse_bav::config::{Config, Env};
use pulse_bav::error::{BavError, Code};
use pulse_bav::redis_store::ChallengeRecord;
use pulse_bav::verify::{ChallengeOut, ChallengeRequest};
use pulse_bav::App;
use pulse_core::payload::{AssertionKind, SignedPayload};
use pulse_core::types::{ActionType, Target};
use serde_json::json;
use tiny_http::Method;

fn code_of<T: std::fmt::Debug>(r: Result<T, BavError>) -> Code {
    r.expect_err("expected rejection").code
}

fn issue(app: &App, d: &Dev) -> Result<Vec<ChallengeOut>, BavError> {
    app.issue_challenges(&ChallengeRequest {
        user_id: d.user_id(),
        credential_id: d.cred_id(),
        device_id: None,
        session_id: None,
        action_type: "COMMENT_CREATE".into(),
        count: Some(1),
    })
}

fn comment_on(d: &mut Dev, ch: &ChallengeOut, body: &[u8]) -> (SignedPayload, Target, String) {
    let t = post_target();
    let h = content_hash(body);
    let p = build(
        d,
        ch,
        AssertionKind::Action(ActionType::CommentCreate),
        t.clone(),
        &h,
    );
    (p, t, h)
}

fn submit(
    app: &App,
    d: &Dev,
    (p, t, h): &(SignedPayload, Target, String),
) -> Result<pulse_bav::verify::VerifyOutcome, BavError> {
    app.verify_and_consume(
        "test",
        &req(sign(d, p), expected_for(d, "COMMENT_CREATE", t, h)),
    )
}

fn cached_app(ms: i64) -> App {
    let (db, redis) = infra().clone();
    app_with(Env::Test, ms, &db, &redis)
}

// ------------------------------------------------------------ status cache

#[test]
fn cache_push_invalidation_rejects_immediately() {
    for status in ["REVOKED", "FROZEN"] {
        let app = cached_app(5_000);
        let mut d = enroll("ACTIVE", "PRIMARY");
        let (c1, c2) = (
            challenge(&app, &d, "COMMENT_CREATE"),
            challenge(&app, &d, "COMMENT_CREATE"),
        );
        let first = comment_on(&mut d, &c1, b"one");
        submit(&app, &d, &first).unwrap();
        set_status(&d, status);
        // The cache is really on: the stale status is still served.
        issue(&app, &d).expect("cached ACTIVE status within TTL");
        // Push invalidation through the RPC route.
        let body = json!({"credential_id": d.cred_id()}).to_string();
        pulse_bav::rpc::route(
            &app,
            "test",
            &Method::Post,
            "/internal/v1/credentials/invalidate",
            body.as_bytes(),
        )
        .unwrap();
        assert_eq!(
            code_of(issue(&app, &d)),
            Code::CredentialRevoked,
            "{status}"
        );
        let second = comment_on(&mut d, &c2, b"two");
        assert_eq!(
            code_of(submit(&app, &d, &second)),
            Code::CredentialRevoked,
            "{status}"
        );
        assert_eq!(count_rows(&d), 1, "{status}");
    }
}

#[test]
fn cache_entry_expires_after_ttl_without_invalidation() {
    let app = cached_app(300);
    let mut d = enroll("ACTIVE", "PRIMARY");
    let (c1, c2) = (
        challenge(&app, &d, "COMMENT_CREATE"),
        challenge(&app, &d, "COMMENT_CREATE"),
    );
    let first = comment_on(&mut d, &c1, b"one");
    submit(&app, &d, &first).unwrap();
    set_status(&d, "REVOKED");
    std::thread::sleep(Duration::from_millis(400));
    let second = comment_on(&mut d, &c2, b"two");
    assert_eq!(code_of(submit(&app, &d, &second)), Code::CredentialRevoked);
    assert_eq!(code_of(issue(&app, &d)), Code::CredentialRevoked);
    assert_eq!(count_rows(&d), 1);
}

#[test]
fn cache_ttl_is_capped_at_five_seconds() {
    assert_eq!(MAX_TTL, Duration::from_secs(5));
    assert_eq!(CredCache::new(Duration::from_secs(60)).ttl(), MAX_TTL);
    assert_eq!(
        CredCache::new(Duration::from_secs(2)).ttl(),
        Duration::from_secs(2)
    );
    assert_eq!(cached_app(60_000).cache.ttl(), MAX_TTL);
    assert!(pulse_bav::config::Params::default().cred_cache_ttl_ms <= 5_000);
    let load = |ms: &'static str| {
        let get = move |k: &str| -> Option<String> {
            Some(
                match k {
                    "PULSE_ENV" => "test",
                    "PULSE_BAV_CRED_CACHE_MS" => ms,
                    "PULSE_BAV_ADDR" | "PULSE_BAV_WORKERS" | "PULSE_GRACE_X_MAX"
                    | "PULSE_GRACE_Y_MAX" => return None,
                    _ => "x",
                }
                .to_string(),
            )
        };
        Config::from_lookup(&get, false).unwrap()
    };
    assert_eq!(load("60000").params.cred_cache_ttl_ms, 5_000);
    assert_eq!(load("1500").params.cred_cache_ttl_ms, 1_500);
    assert_eq!(load("-5").params.cred_cache_ttl_ms, 0);
}

// ------------------------------------------------- durable single-use (INV-5)

#[test]
fn durable_backstop_rejects_reuse_after_redis_restore() {
    let app = app();
    let mut d = enroll("ACTIVE", "PRIMARY");
    let ch = challenge(&app, &d, "COMMENT_CREATE");
    let first = comment_on(&mut d, &ch, b"one");
    submit(&app, &d, &first).unwrap();
    // Simulate Redis losing the consumption and restoring the old record.
    let rec = ChallengeRecord {
        challenge_id: ch.challenge_id.clone(),
        challenge: ch.challenge.clone(),
        user_id: d.user_id(),
        credential_id: d.cred_id(),
        device_id: Some(d.device_id()),
        session_id: None,
        action_type: "COMMENT_CREATE".into(),
        issued_at_ms: now_ms(),
        expires_at_ms: now_ms() + 120_000,
    };
    let mut r = redis::Client::open(infra().1.as_str())
        .unwrap()
        .get_connection()
        .unwrap();
    let _: () = redis::cmd("SET")
        .arg(format!("chal:{}", ch.challenge_id))
        .arg(serde_json::to_string(&rec).unwrap())
        .query(&mut r)
        .unwrap();
    let _: () = redis::cmd("DEL")
        .arg(format!("chal:burnt:{}", ch.challenge_id))
        .query(&mut r)
        .unwrap();
    // A different, validly signed payload (new client_action_id, higher seq).
    let second = comment_on(&mut d, &ch, b"two");
    let e = submit(&app, &d, &second).expect_err("durable backstop");
    assert_eq!(e.code, Code::ChallengeAlreadyUsed);
    // Raised by the database constraint, not by a Redis pre-check.
    assert_eq!(e.detail, "challenge already consumed");
    assert_eq!(count_rows(&d), 1);
    let n: i64 = db()
        .query_one(
            "SELECT count(*) FROM consumed_challenges WHERE credential_id = $1",
            &[&d.cred],
        )
        .unwrap()
        .get(0);
    assert_eq!(n, 1);
}

// ------------------------------------------------------- fail closed (INV-2)

#[test]
fn redis_down_fails_closed() {
    let good = app();
    let mut d = enroll("ACTIVE", "PRIMARY");
    let ch = challenge(&good, &d, "COMMENT_CREATE");
    let dead = app_with(Env::Test, 0, &infra().0, "redis://127.0.0.1:1/0");
    assert_eq!(code_of(issue(&dead, &d)), Code::BavUnavailable);
    assert_eq!(Code::BavUnavailable.status(), 503);
    let c = comment_on(&mut d, &ch, b"one");
    assert_eq!(code_of(submit(&dead, &d, &c)), Code::BavUnavailable);
    assert_eq!(count_rows(&d), 0);
}

#[test]
fn database_down_fails_closed() {
    let good = app();
    let mut d = enroll("ACTIVE", "PRIMARY");
    let ch = challenge(&good, &d, "COMMENT_CREATE");
    let dead = app_with(
        Env::Test,
        0,
        "postgres://pulse@127.0.0.1:1/pulse",
        &infra().1,
    );
    assert_eq!(code_of(issue(&dead, &d)), Code::BavUnavailable);
    let c = comment_on(&mut d, &ch, b"one");
    assert_eq!(code_of(submit(&dead, &d, &c)), Code::BavUnavailable);
    assert_eq!(count_rows(&d), 0);
    // The outage granted nothing and burned nothing: the same assertion is
    // accepted once the BAV can reach its stores again.
    submit(&good, &d, &c).unwrap();
    assert_eq!(count_rows(&d), 1);
}

// ------------------------------------------------- production policy (INV-13)

#[test]
fn production_refuses_dev_test_attestation() {
    let test_app = app();
    let (db, redis) = infra().clone();
    let prod = app_with(Env::Production, 0, &db, &redis);
    let mut d = enroll("ACTIVE", "PRIMARY"); // DEV_TEST_ATTESTED
    let ch = challenge(&test_app, &d, "COMMENT_CREATE");
    let c = comment_on(&mut d, &ch, b"one");
    assert_eq!(code_of(submit(&prod, &d, &c)), Code::AttestationRejected);
    assert_eq!(code_of(issue(&prod, &d)), Code::AttestationRejected);
    assert_eq!(count_rows(&d), 0);
}

#[test]
fn dev_clock_route_absent_in_production() {
    let (db, redis) = infra().clone();
    let body = br#"{"offset_ms": 3600000}"#;
    let prod = app_with(Env::Production, 0, &db, &redis);
    let r = pulse_bav::rpc::route(&prod, "test", &Method::Post, "/internal/v1/dev/clock", body);
    assert_eq!(code_of(r), Code::NotFound);
    assert_eq!(prod.clock.offset_ms(), 0);
    // Present in test.
    let t = app();
    pulse_bav::rpc::route(&t, "test", &Method::Post, "/internal/v1/dev/clock", body).unwrap();
    assert_eq!(t.clock.offset_ms(), 3_600_000);
}
