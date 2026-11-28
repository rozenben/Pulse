//! Shared harness for BAV integration tests: a dedicated database
//! (`<test db>_bav`), Redis DB 3, fresh users/credentials per test and a
//! software ASK signing exactly as a device would.
#![allow(dead_code)]

use std::sync::OnceLock;

use p256::ecdsa::SigningKey;
use postgres::{Client, NoTls};
use pulse_bav::config::Config;
use pulse_bav::keys::Keys;
use pulse_bav::verify::{ChallengeOut, ChallengeRequest, Expected, VerifyRequest};
use pulse_bav::App;
use pulse_core::cose;
use pulse_core::digest::sign_assertion;
use pulse_core::encoding::{b64url_encode, Sha256Hash};
use pulse_core::ids::{IdKind, PulseId};
use pulse_core::payload::{ActionPayload, AssertionKind, CommonFields, SignedPayload};
use pulse_core::types::{ActionType, Target, TargetType};
use rand_core::{OsRng, RngCore};
use serde_json::{json, Value};
use uuid::Uuid;

static SETUP: OnceLock<(String, String)> = OnceLock::new();

fn replace_db(url: &str, db: &str) -> String {
    let (base, query) = match url.split_once('?') {
        Some((b, q)) => (b, format!("?{q}")),
        None => (url, String::new()),
    };
    let idx = base.rfind('/').expect("db url has a path");
    format!("{}/{db}{query}", &base[..idx])
}

/// (database url, redis url) — creates and migrates the test database once.
pub fn infra() -> &'static (String, String) {
    SETUP.get_or_init(|| {
        let get = pulse_bav::config::env_lookup();
        let base = get("PULSE_TEST_DATABASE_URL")
            .expect("PULSE_TEST_DATABASE_URL (run scripts/dev-up.sh)");
        let redis = get("PULSE_TEST_REDIS_URL").expect("PULSE_TEST_REDIS_URL");
        let redis = format!("{}/3", redis.rsplit_once('/').unwrap().0);
        let admin = replace_db(&base, "postgres");
        let mut c =
            Client::connect(&admin, NoTls).expect("connect postgres (run scripts/dev-up.sh)");
        c.batch_execute("DROP DATABASE IF EXISTS pulse_bav_test WITH (FORCE)")
            .unwrap();
        c.batch_execute("CREATE DATABASE pulse_bav_test").unwrap();
        let url = replace_db(&base, "pulse_bav_test");
        let mut t = Client::connect(&url, NoTls).unwrap();
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../services/migrations");
        let mut files: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|x| x == "sql"))
            .collect();
        files.sort();
        for f in files {
            let sql = std::fs::read_to_string(&f).unwrap();
            t.batch_execute(&sql)
                .unwrap_or_else(|e| panic!("{}: {e}", f.display()));
        }
        (url, redis)
    })
}

pub fn db() -> Client {
    Client::connect(&infra().0, NoTls).unwrap()
}

/// A fresh App with its own clock, test keys and caller "test".
pub fn app() -> App {
    let (db, redis) = infra().clone();
    app_with(pulse_bav::config::Env::Test, 0, &db, &redis)
}

/// An App with an explicit environment, credential-cache TTL and backends.
pub fn app_with(env: pulse_bav::config::Env, cache_ms: i64, db: &str, redis: &str) -> App {
    let mut cfg = Config {
        env,
        database_url: db.into(),
        redis_url: redis.into(),
        key_dir: std::path::PathBuf::from("/nonexistent"),
        addr: "127.0.0.1:0".into(),
        workers: 4,
        params: Default::default(),
    };
    cfg.params.cred_cache_ttl_ms = cache_ms;
    App::new(cfg, Keys::generate(&["test"])).unwrap()
}

pub fn now_ms() -> i64 {
    pulse_bav::clock::Clock::new().now_ms()
}

pub fn new_uuid() -> Uuid {
    let mut r = [0u8; 10];
    OsRng.fill_bytes(&mut r);
    pulse_core::ids::uuid_v7(now_ms() as u64, r)
}

pub fn wid(kind: IdKind, u: Uuid) -> String {
    PulseId { kind, uuid: u }.to_wire()
}

/// A user with one native credential.
pub struct Dev {
    pub user: Uuid,
    pub device: Uuid,
    pub cred: Uuid,
    pub sk: SigningKey,
    pub seq: u64,
}

impl Dev {
    pub fn user_id(&self) -> String {
        wid(IdKind::User, self.user)
    }
    pub fn device_id(&self) -> String {
        wid(IdKind::Device, self.device)
    }
    pub fn cred_id(&self) -> String {
        wid(IdKind::Credential, self.cred)
    }
}

/// Insert user + device + credential with the given status and role.
pub fn enroll(status: &str, role: &str) -> Dev {
    let mut c = db();
    let (user, device, cred) = (new_uuid(), new_uuid(), new_uuid());
    let sk = SigningKey::random(&mut OsRng);
    let cose = cose::encode_p256(sk.verifying_key());
    let handle = format!("u{}", &user.simple().to_string()[20..]);
    c.execute(
        "INSERT INTO users (id, handle, display_name) VALUES ($1,$2,'T')",
        &[&user, &handle],
    )
    .unwrap();
    c.execute(
        "INSERT INTO devices (id, user_id, platform, e2ee_identity_key, e2ee_key_cross_sig)
         VALUES ($1,$2,'IOS','\\x01','\\x02')",
        &[&device, &user],
    )
    .unwrap();
    c.execute(
        "INSERT INTO credentials (id, user_id, device_id, kind, public_key_cose, key_security_level,
            biometric_bound, attestation_format, attestation_verified, attestation_strength, attested_at,
            status, role, onboarding_flow, hold_until, revoked_at)
         VALUES ($1,$2,$3,'IOS_SECURE_ENCLAVE',$4,'SECURE_ENCLAVE',TRUE,'apple-appattest',TRUE,
            'DEV_TEST_ATTESTED', now(), $5, $6, 'FIRST',
            CASE WHEN $5 = 'HOLD' THEN now() + interval '1 day' END,
            CASE WHEN $5 = 'REVOKED' THEN now() END)",
        &[&cred, &user, &device, &cose, &status, &role],
    )
    .unwrap();
    Dev {
        user,
        device,
        cred,
        sk,
        seq: 0,
    }
}

pub fn set_status(d: &Dev, status: &str) {
    db().execute(
        "UPDATE credentials SET status = $2,
            hold_until = CASE WHEN $2 = 'HOLD' THEN now() + interval '1 day' END,
            revoked_at = CASE WHEN $2 = 'REVOKED' THEN now() END WHERE id = $1",
        &[&d.cred, &status],
    )
    .unwrap();
}

pub fn challenge(app: &App, d: &Dev, action: &str) -> ChallengeOut {
    let mut v = app
        .issue_challenges(&ChallengeRequest {
            user_id: d.user_id(),
            credential_id: d.cred_id(),
            device_id: Some(d.device_id()),
            session_id: None,
            action_type: action.into(),
            count: Some(1),
        })
        .unwrap();
    v.pop().unwrap()
}

pub fn content_hash(body: &[u8]) -> String {
    Sha256Hash::of(body).to_wire()
}

pub fn conv_target() -> Target {
    Target {
        kind: TargetType::Conversation,
        id: wid(IdKind::Conversation, new_uuid()),
    }
}

/// A signed CALL_PLACE-style single payload.
pub struct Signed {
    pub payload: SignedPayload,
    pub envelope: Value,
}

pub fn build(
    d: &mut Dev,
    ch: &ChallengeOut,
    kind: AssertionKind,
    target: Target,
    hash: &str,
) -> SignedPayload {
    d.seq += 1;
    let common = CommonFields {
        actor_id: d.user_id(),
        credential_id: d.cred_id(),
        challenge_id: ch.challenge_id.clone(),
        challenge: ch.challenge.clone(),
        client_action_id: new_uuid().hyphenated().to_string(),
        client_ts: now_ms(),
        seq: Some(d.seq),
    };
    SignedPayload::Single(ActionPayload::new(kind, common, target, hash, None).unwrap())
}

pub fn envelope(p: &SignedPayload, sig: &[u8]) -> String {
    let c = p.common();
    json!({
        "version": 1, "format": "pulse-native-v1",
        "credential_id": c.credential_id, "challenge_id": c.challenge_id,
        "signed_payload": p.to_value(), "signature": b64url_encode(sig),
    })
    .to_string()
}

pub fn sign(d: &Dev, p: &SignedPayload) -> String {
    envelope(p, &sign_assertion(&d.sk, p))
}

pub fn expected_for(d: &Dev, action: &str, target: &Target, hash: &str) -> Expected {
    serde_json::from_value(json!({
        "user_id": d.user_id(), "device_id": d.device_id(), "action_type": action,
        "target": target, "content_hash": hash,
    }))
    .unwrap()
}

pub fn req(assertion: String, expected: Expected) -> VerifyRequest {
    VerifyRequest {
        assertion,
        expected,
    }
}

pub fn call_place(d: &mut Dev, app: &App) -> (SignedPayload, Target, String) {
    let ch = challenge(app, d, "CALL_PLACE");
    let t = conv_target();
    let h = content_hash(b"{\"media\":[],\"text\":\"hi\"}");
    let p = build(
        d,
        &ch,
        AssertionKind::Action(ActionType::CallPlace),
        t.clone(),
        &h,
    );
    (p, t, h)
}

pub fn count_rows(d: &Dev) -> i64 {
    let c: i64 = db()
        .query_one(
            "SELECT (SELECT count(*) FROM action_assertions WHERE credential_id = $1)
                  + (SELECT count(*) FROM message_assertions WHERE credential_id = $1)",
            &[&d.cred],
        )
        .unwrap()
        .get(0);
    c
}
