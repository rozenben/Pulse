//! M07: WebAuthn registration and assertion verification (DESIGN §4.2, §4.6;
//! INV-8, INV-12, INV-13).
//!
//! `pulse_sim::SoftAuthenticator` produces byte-exact WebAuthn responses, so
//! every flag, origin, RP ID and counter behaviour can be driven from tests.

mod common;

use std::sync::Arc;

use common::*;
use ed25519_dalek::Signer as _;
use pulse_bav::attest::EnrollmentChallengeRequest;
use pulse_bav::error::{BavError, Code};
use pulse_bav::trust::{TrustProfile, DEV_PROFILE_JSON, PRODUCTION_PROFILE_JSON};
use pulse_bav::webauthn::WebAuthnEnrollmentRequest;
use pulse_bav::App;
use pulse_core::cose;
use pulse_core::digest::assertion_digest;
use pulse_core::encoding::{b64url_encode, Sha256Hash};
use pulse_core::enrollment::{
    identity_xsig_message, signed_prekey_message, tagged_key, DeviceMetadata, E2eeKeys,
    SignedPrekey, WebEnrollmentBinding,
};
use pulse_core::ids::IdKind;
use pulse_core::payload::{ActionPayload, AssertionKind, CommonFields, SignedPayload};
use pulse_core::sig;
use pulse_core::types::ActionType;
use pulse_sim::webauthn::{AttestationMode, SoftAuthenticator};
use pulse_sim::TestRoot;
use rand_core::{OsRng, RngCore};
use serde_json::json;
use tiny_http::Method;
use uuid::Uuid;

const RP: &str = "localhost";
const ORIGIN: &str = "http://localhost:5173";
/// The Chromium CDP virtual authenticator AAGUID (unanchored, dev only).
const CDP_AAGUID: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8];

fn code_of<T: std::fmt::Debug>(r: Result<T, BavError>) -> Code {
    r.expect_err("expected rejection").code
}

fn shared_root() -> &'static TestRoot {
    static R: std::sync::OnceLock<TestRoot> = std::sync::OnceLock::new();
    R.get_or_init(|| TestRoot::generate("Pulse DEV Test Attestation Root (M07 webauthn)").unwrap())
}

fn app_profile(json: &str, production: bool) -> App {
    let mut app = common::app();
    let dir = std::env::temp_dir().join(format!("pulse-bav-wa-{}", new_uuid()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("test-attestation-root.crt"),
        shared_root().cert_pem(),
    )
    .unwrap();
    app.trust = Arc::new(TrustProfile::parse(json, &dir, production).unwrap());
    app
}

fn dev_app() -> App {
    app_profile(DEV_PROFILE_JSON, false)
}

fn rand32() -> [u8; 32] {
    let mut b = [0u8; 32];
    OsRng.fill_bytes(&mut b);
    b
}

// ---------------------------------------------------------------- registration

struct Reg {
    challenge_id: String,
    binding: WebEnrollmentBinding,
    id_key: ed25519_dalek::SigningKey,
}

/// Issue an enrollment challenge and build the web binding for it.
fn begin(app: &App) -> Reg {
    let jkt = b64url_encode(&rand32());
    let ch = app
        .issue_enrollment_challenge(&EnrollmentChallengeRequest {
            dpop_jkt: jkt.clone(),
            platform: "webauthn".into(),
            onboarding_id: None,
        })
        .unwrap();
    let id_key = ed25519_dalek::SigningKey::from_bytes(&rand32());
    let mls = ed25519_dalek::SigningKey::from_bytes(&rand32());
    let spk = rand32();
    let spk_sig = id_key.sign(&signed_prekey_message(1, &spk));
    let binding = WebEnrollmentBinding {
        v: 1,
        enrollment_challenge: ch.challenge.clone(),
        platform: "webauthn".into(),
        e2ee: E2eeKeys {
            identity_key: tagged_key("ed25519", id_key.verifying_key().as_bytes()),
            signed_prekey: SignedPrekey {
                key_id: 1,
                public: tagged_key("x25519", &spk),
                signature: b64url_encode(&spk_sig.to_bytes()),
            },
            mls_signature_key: tagged_key("ed25519", mls.verifying_key().as_bytes()),
        },
        device: DeviceMetadata {
            model: "Chromium".into(),
            os_version: "Linux".into(),
            app_version: "0.1.0".into(),
            name: "web".into(),
        },
        dpop_jkt: jkt,
    };
    Reg {
        challenge_id: ch.challenge_id,
        binding,
        id_key,
    }
}

fn register_req(
    reg: &Reg,
    auth: &mut SoftAuthenticator,
    mode: AttestationMode<'_>,
) -> WebAuthnEnrollmentRequest {
    let r = auth
        .register(reg.binding.digest().as_bytes(), mode)
        .unwrap();
    let xsig = reg
        .id_key
        .sign(&identity_xsig_message(&auth.public_key_spki()));
    WebAuthnEnrollmentRequest {
        challenge_id: reg.challenge_id.clone(),
        onboarding_id: None,
        binding: reg.binding.clone(),
        credential_id: b64url_encode(&r.credential_id),
        attestation_object: b64url_encode(&r.attestation_object),
        client_data_json: b64url_encode(&r.client_data_json),
        identity_xsig: b64url_encode(&xsig.to_bytes()),
    }
}

fn try_register(
    app: &App,
    auth: &mut SoftAuthenticator,
    mode: AttestationMode<'_>,
) -> Result<pulse_bav::attest::EnrollmentVerified, BavError> {
    let reg = begin(app);
    let req = register_req(&reg, auth, mode);
    app.verify_webauthn_enrollment(&req)
}

#[test]
fn packed_x5c_registration_under_dev_root_is_accepted() {
    let app = dev_app();
    let mut auth = SoftAuthenticator::new(RP, ORIGIN);
    let out = try_register(&app, &mut auth, AttestationMode::PackedX5c(shared_root())).unwrap();
    assert_eq!(out.kind, "WEBAUTHN");
    assert_eq!(out.platform, "webauthn");
    assert!(out.attestation_verified);
    assert!(!out.backup_eligible);
    assert!(!out.uv_biometric_assured, "web UV may be a PIN (D-15)");
    assert_eq!(out.attestation_strength, "DEV_TEST_ATTESTED");
    assert_eq!(
        out.webauthn_cred_id.as_deref(),
        Some(b64url_encode(&auth.credential_id).as_str())
    );
    assert_eq!(out.public_key_spki, b64url_encode(&auth.public_key_spki()));
    assert!(!out.receipt.is_empty());
}

#[test]
fn production_profile_refuses_dev_authenticator() {
    let app = app_profile(PRODUCTION_PROFILE_JSON, true);
    let mut auth = SoftAuthenticator::new(RP, ORIGIN);
    let r = try_register(&app, &mut auth, AttestationMode::PackedX5c(shared_root()));
    // Either the origin/RP or the AAGUID/root check refuses it; never accepted.
    assert_eq!(code_of(r), Code::AttestationRejected);
}

#[test]
fn backup_eligible_synced_passkey_is_refused() {
    let app = dev_app();
    for (be, bs) in [(true, false), (true, true)] {
        let mut auth = SoftAuthenticator::new(RP, ORIGIN);
        auth.backup_eligible = be;
        auth.backup_state = bs;
        let r = try_register(&app, &mut auth, AttestationMode::PackedX5c(shared_root()));
        assert_eq!(code_of(r), Code::AttestationRejected);
    }
}

#[test]
fn aaguid_off_allow_list_is_refused() {
    let app = dev_app();
    let mut auth = SoftAuthenticator::new(RP, ORIGIN);
    auth.aaguid = *b"not-allow-listed";
    let r = try_register(&app, &mut auth, AttestationMode::PackedX5c(shared_root()));
    assert_eq!(code_of(r), Code::AttestationRejected);
}

#[test]
fn none_and_self_attestation_rules() {
    let app = dev_app();
    // `none` is refused for every AAGUID.
    let mut auth = SoftAuthenticator::new(RP, ORIGIN);
    assert_eq!(
        code_of(try_register(&app, &mut auth, AttestationMode::None)),
        Code::AttestationRejected
    );
    // Self attestation is refused for an anchored AAGUID ...
    let mut auth = SoftAuthenticator::new(RP, ORIGIN);
    assert_eq!(
        code_of(try_register(&app, &mut auth, AttestationMode::PackedSelf)),
        Code::AttestationRejected
    );
    // ... and accepted only for the dev-only unanchored (CDP) AAGUID.
    let mut auth = SoftAuthenticator::new(RP, ORIGIN);
    auth.aaguid = CDP_AAGUID;
    let out = try_register(&app, &mut auth, AttestationMode::PackedSelf).unwrap();
    assert_eq!(out.attestation_strength, "DEV_TEST_ATTESTED");
    let mut auth = SoftAuthenticator::new(RP, ORIGIN);
    auth.aaguid = CDP_AAGUID;
    assert_eq!(
        code_of(try_register(&app, &mut auth, AttestationMode::None)),
        Code::AttestationRejected
    );
}

#[test]
fn registration_without_uv_or_up_is_refused() {
    let app = dev_app();
    let mut auth = SoftAuthenticator::new(RP, ORIGIN);
    auth.uv = false;
    let r = try_register(&app, &mut auth, AttestationMode::PackedX5c(shared_root()));
    assert_eq!(code_of(r), Code::AttestationRejected);
    let mut auth = SoftAuthenticator::new(RP, ORIGIN);
    auth.up = false;
    let r = try_register(&app, &mut auth, AttestationMode::PackedX5c(shared_root()));
    assert_eq!(code_of(r), Code::AttestationRejected);
}

#[test]
fn registration_with_wrong_origin_or_rp_is_refused() {
    let app = dev_app();
    let mut auth = SoftAuthenticator::new(RP, "https://evil.example");
    let r = try_register(&app, &mut auth, AttestationMode::PackedX5c(shared_root()));
    assert_eq!(code_of(r), Code::AttestationRejected);
    let mut auth = SoftAuthenticator::new("evil.example", ORIGIN);
    let r = try_register(&app, &mut auth, AttestationMode::PackedX5c(shared_root()));
    assert_eq!(code_of(r), Code::AttestationRejected);
}

#[test]
fn registration_binding_and_challenge_are_enforced() {
    let app = dev_app();
    // create() challenge that is not the binding digest.
    let reg = begin(&app);
    let mut auth = SoftAuthenticator::new(RP, ORIGIN);
    let mut req = register_req(&reg, &mut auth, AttestationMode::PackedX5c(shared_root()));
    let mut other = reg.binding.clone();
    other.device.name = "tampered".into();
    req.binding = other;
    assert_eq!(
        code_of(app.verify_webauthn_enrollment(&req)),
        Code::AttestationRejected
    );
    // Missing / invalid identity counter-signature.
    let reg = begin(&app);
    let mut auth = SoftAuthenticator::new(RP, ORIGIN);
    let mut req = register_req(&reg, &mut auth, AttestationMode::PackedX5c(shared_root()));
    req.identity_xsig = String::new();
    assert_eq!(
        code_of(app.verify_webauthn_enrollment(&req)),
        Code::AttestationRejected
    );
    let reg = begin(&app);
    let mut auth = SoftAuthenticator::new(RP, ORIGIN);
    let mut req = register_req(&reg, &mut auth, AttestationMode::PackedX5c(shared_root()));
    req.identity_xsig = b64url_encode(&reg.id_key.sign(b"something else").to_bytes());
    assert_eq!(
        code_of(app.verify_webauthn_enrollment(&req)),
        Code::AttestationRejected
    );
    // The enrollment challenge is single use.
    let reg = begin(&app);
    let mut auth = SoftAuthenticator::new(RP, ORIGIN);
    let req = register_req(&reg, &mut auth, AttestationMode::PackedX5c(shared_root()));
    app.verify_webauthn_enrollment(&req).unwrap();
    assert_eq!(
        code_of(app.verify_webauthn_enrollment(&req)),
        Code::ChallengeUnknown
    );
}

// ------------------------------------------------------------------ assertions

struct WebDev {
    user: Uuid,
    device: Uuid,
    cred: Uuid,
    auth: SoftAuthenticator,
}

impl WebDev {
    fn user_id(&self) -> String {
        wid(IdKind::User, self.user)
    }
    fn device_id(&self) -> String {
        wid(IdKind::Device, self.device)
    }
    fn cred_id(&self) -> String {
        wid(IdKind::Credential, self.cred)
    }
}

/// Insert an ACTIVE WebAuthn credential for a fresh user.
fn web_enroll(auth: SoftAuthenticator) -> WebDev {
    let mut c = db();
    let (user, device, cred) = (new_uuid(), new_uuid(), new_uuid());
    let vk = sig::public_key_from_spki(&auth.public_key_spki()).unwrap();
    let cose_key = cose::encode_p256(&vk);
    let handle = format!("w{}", &user.simple().to_string()[20..]);
    c.execute(
        "INSERT INTO users (id, handle, display_name) VALUES ($1,$2,'W')",
        &[&user, &handle],
    )
    .unwrap();
    c.execute(
        "INSERT INTO devices (id, user_id, platform, e2ee_identity_key, e2ee_key_cross_sig)
         VALUES ($1,$2,'WEB','\\x01','\\x02')",
        &[&device, &user],
    )
    .unwrap();
    c.execute(
        "INSERT INTO credentials (id, user_id, device_id, kind, webauthn_cred_id, public_key_cose,
            key_security_level, biometric_bound, uv_biometric_assured, aaguid, attestation_format,
            attestation_verified, attestation_strength, attested_at, status, role, onboarding_flow)
         VALUES ($1,$2,$3,'WEBAUTHN',$4,$5,'PLATFORM_AUTHENTICATOR',FALSE,FALSE,NULL,'webauthn-packed',
            TRUE,'DEV_TEST_ATTESTED',now(),'ACTIVE','PRIMARY','FIRST')",
        &[&cred, &user, &device, &auth.credential_id, &cose_key],
    )
    .unwrap();
    WebDev {
        user,
        device,
        cred,
        auth,
    }
}

struct WebSigned {
    envelope: serde_json::Value,
    expected: pulse_bav::verify::Expected,
    digest: Sha256Hash,
}

/// A COMMENT_CREATE signed through WebAuthn (no `seq`, D-5).
fn web_comment(app: &App, d: &mut WebDev) -> WebSigned {
    let ch = app
        .issue_challenges(&pulse_bav::verify::ChallengeRequest {
            user_id: d.user_id(),
            credential_id: d.cred_id(),
            device_id: Some(d.device_id()),
            session_id: None,
            action_type: "COMMENT_CREATE".into(),
            count: Some(1),
        })
        .unwrap()
        .pop()
        .unwrap();
    let target = post_target();
    let h = content_hash(b"{\"media\":[],\"text\":\"web\"}");
    let common = CommonFields {
        actor_id: d.user_id(),
        credential_id: d.cred_id(),
        challenge_id: ch.challenge_id.clone(),
        challenge: ch.challenge.clone(),
        client_action_id: new_uuid().hyphenated().to_string(),
        client_ts: now_ms(),
        seq: None,
    };
    let p = SignedPayload::Single(
        ActionPayload::new(
            AssertionKind::Action(ActionType::CommentCreate),
            common,
            target.clone(),
            &h,
            None,
        )
        .unwrap(),
    );
    let digest = assertion_digest(&p);
    let r = d.auth.get(digest.as_bytes());
    let envelope = json!({
        "version": 1, "format": "webauthn",
        "credential_id": d.cred_id(), "challenge_id": ch.challenge_id,
        "signed_payload": p.to_value(),
        "signature": b64url_encode(&r.signature),
        "authenticator_data": b64url_encode(&r.authenticator_data),
        "client_data_json": b64url_encode(&r.client_data_json),
    });
    let expected = serde_json::from_value(json!({
        "user_id": d.user_id(), "device_id": d.device_id(), "action_type": "COMMENT_CREATE",
        "target": target, "content_hash": h,
    }))
    .unwrap();
    WebSigned {
        envelope,
        expected,
        digest,
    }
}

fn submit(app: &App, s: &WebSigned) -> Result<pulse_bav::verify::VerifyOutcome, BavError> {
    app.verify_and_consume("test", &req(s.envelope.to_string(), s.expected.clone()))
}

fn rows(d: &WebDev) -> i64 {
    db().query_one(
        "SELECT count(*) FROM action_assertions WHERE credential_id = $1",
        &[&d.cred],
    )
    .unwrap()
    .get(0)
}

#[test]
fn webauthn_assertion_is_accepted_and_sign_count_stored() {
    let app = dev_app();
    let mut d = web_enroll(SoftAuthenticator::new(RP, ORIGIN));
    let s = web_comment(&app, &mut d);
    let out = submit(&app, &s).unwrap();
    assert_eq!(out.result["digest"], s.digest.to_wire());
    let row = db()
        .query_one(
            "SELECT format, sign_count, seq, uv_verified, authenticator_data IS NOT NULL,
                    client_data_json IS NOT NULL
               FROM action_assertions WHERE credential_id = $1",
            &[&d.cred],
        )
        .unwrap();
    assert_eq!(row.get::<_, String>(0), "webauthn");
    assert_eq!(row.get::<_, Option<i64>>(1), Some(1));
    assert_eq!(row.get::<_, Option<i64>>(2), None);
    assert!(row.get::<_, bool>(3));
    assert!(row.get::<_, bool>(4) && row.get::<_, bool>(5));
    let sc: i64 = db()
        .query_one(
            "SELECT sign_count FROM credentials WHERE id = $1",
            &[&d.cred],
        )
        .unwrap()
        .get(0);
    assert_eq!(sc, 1);
    // A second assertion with a higher count is fine.
    let s = web_comment(&app, &mut d);
    submit(&app, &s).unwrap();
    assert_eq!(rows(&d), 2);
}

#[test]
fn uv_or_up_missing_is_rejected() {
    let app = dev_app();
    let mut auth = SoftAuthenticator::new(RP, ORIGIN);
    auth.uv = false;
    let mut d = web_enroll(auth);
    let s = web_comment(&app, &mut d);
    assert_eq!(code_of(submit(&app, &s)), Code::AssertionUvMissing);
    d.auth.uv = true;
    d.auth.up = false;
    let s = web_comment(&app, &mut d);
    assert_eq!(code_of(submit(&app, &s)), Code::AssertionUvMissing);
    assert_eq!(rows(&d), 0, "rejections never write assertion rows");
}

#[test]
fn wrong_origin_or_rp_id_is_rejected() {
    let app = dev_app();
    let mut d = web_enroll(SoftAuthenticator::new(RP, "https://phish.example"));
    let s = web_comment(&app, &mut d);
    assert_eq!(code_of(submit(&app, &s)), Code::AssertionPayloadMismatch);
    let mut d = web_enroll(SoftAuthenticator::new("phish.example", ORIGIN));
    let s = web_comment(&app, &mut d);
    assert_eq!(code_of(submit(&app, &s)), Code::AssertionPayloadMismatch);
    assert_eq!(rows(&d), 0);
}

#[test]
fn wrong_type_or_challenge_in_client_data_is_rejected() {
    let app = dev_app();
    let mut d = web_enroll(SoftAuthenticator::new(RP, ORIGIN));
    // Re-sign with a clientDataJSON of type webauthn.create.
    let mut s = web_comment(&app, &mut d);
    let ad =
        pulse_core::encoding::b64url_decode(s.envelope["authenticator_data"].as_str().unwrap())
            .unwrap();
    let cdj = json!({"type":"webauthn.create","challenge":b64url_encode(s.digest.as_bytes()),
                     "origin":ORIGIN,"crossOrigin":false})
    .to_string()
    .into_bytes();
    let r = d.auth.sign_raw(ad.clone(), cdj);
    s.envelope["client_data_json"] = json!(b64url_encode(&r.client_data_json));
    s.envelope["signature"] = json!(b64url_encode(&r.signature));
    assert_eq!(code_of(submit(&app, &s)), Code::AssertionPayloadMismatch);
    // A challenge that is not b64url(digest).
    let mut s = web_comment(&app, &mut d);
    let ad =
        pulse_core::encoding::b64url_decode(s.envelope["authenticator_data"].as_str().unwrap())
            .unwrap();
    let cdj = json!({"type":"webauthn.get","challenge":b64url_encode(&rand32()),
                     "origin":ORIGIN,"crossOrigin":false})
    .to_string()
    .into_bytes();
    let r = d.auth.sign_raw(ad, cdj);
    s.envelope["client_data_json"] = json!(b64url_encode(&r.client_data_json));
    s.envelope["signature"] = json!(b64url_encode(&r.signature));
    assert_eq!(code_of(submit(&app, &s)), Code::AssertionPayloadMismatch);
    assert_eq!(rows(&d), 0);
}

#[test]
fn non_increasing_sign_count_is_rejected_and_flagged() {
    let app = dev_app();
    let mut d = web_enroll(SoftAuthenticator::new(RP, ORIGIN));
    submit(&app, &web_comment(&app, &mut d)).unwrap();
    // Cloned authenticator: the count stays at 1.
    d.auth.counter_step = 0;
    let s = web_comment(&app, &mut d);
    assert_eq!(code_of(submit(&app, &s)), Code::AssertionCounterRegression);
    let flagged: bool = db()
        .query_one(
            "SELECT flagged_at IS NOT NULL FROM credentials WHERE id = $1",
            &[&d.cred],
        )
        .unwrap()
        .get(0);
    assert!(flagged);
    assert_eq!(rows(&d), 1);
}

#[test]
fn zero_sign_count_authenticator_is_accepted() {
    let app = dev_app();
    let mut auth = SoftAuthenticator::new(RP, ORIGIN);
    auth.counter_step = 0;
    let mut d = web_enroll(auth);
    submit(&app, &web_comment(&app, &mut d)).unwrap();
    submit(&app, &web_comment(&app, &mut d)).unwrap();
    assert_eq!(rows(&d), 2);
}

#[test]
fn high_s_webauthn_signature_is_normalized_and_bad_signature_rejected() {
    let app = dev_app();
    let mut d = web_enroll(SoftAuthenticator::new(RP, ORIGIN));
    let mut s = web_comment(&app, &mut d);
    let der =
        pulse_core::encoding::b64url_decode(s.envelope["signature"].as_str().unwrap()).unwrap();
    s.envelope["signature"] = json!(b64url_encode(&sig::flip_s(&der).unwrap()));
    submit(&app, &s).unwrap();
    // Tampered authenticator data no longer verifies.
    let mut s = web_comment(&app, &mut d);
    let mut ad =
        pulse_core::encoding::b64url_decode(s.envelope["authenticator_data"].as_str().unwrap())
            .unwrap();
    ad[36] ^= 0x01;
    s.envelope["authenticator_data"] = json!(b64url_encode(&ad));
    assert_eq!(code_of(submit(&app, &s)), Code::AssertionSignatureInvalid);
}

#[test]
fn format_must_match_credential_kind() {
    let app = dev_app();
    let mut d = web_enroll(SoftAuthenticator::new(RP, ORIGIN));
    let mut s = web_comment(&app, &mut d);
    s.envelope["format"] = json!("pulse-native-v1");
    assert_eq!(code_of(submit(&app, &s)), Code::AssertionMalformed);
    // And a WebAuthn envelope for a native credential.
    let mut n = enroll("ACTIVE", "PRIMARY");
    let (p, t, h) = comment(&mut n, &app);
    let mut env: serde_json::Value = serde_json::from_str(&sign(&n, &p)).unwrap();
    env["format"] = json!("webauthn");
    env["authenticator_data"] = json!(b64url_encode(&[0u8; 37]));
    env["client_data_json"] = json!(b64url_encode(b"{}"));
    let r = app.verify_and_consume(
        "test",
        &req(env.to_string(), expected_for(&n, "COMMENT_CREATE", &t, &h)),
    );
    assert_eq!(code_of(r), Code::AssertionMalformed);
}

// ------------------------------------------------------------- API surface

const FORBIDDEN: [&str; 5] = ["pin", "password", "passcode", "otp", "passphrase"];

#[test]
fn no_bav_route_or_request_type_accepts_a_knowledge_factor() {
    for (_, path) in pulse_bav::rpc::ROUTES {
        let p = path.to_ascii_lowercase();
        for w in FORBIDDEN {
            assert!(
                !p.split('/').any(|seg| seg.contains(w)),
                "route {path} mentions {w}"
            );
        }
    }
    // Field declarations in every request-handling source file.
    let sources = [
        include_str!("../src/rpc.rs"),
        include_str!("../src/attest.rs"),
        include_str!("../src/webauthn.rs"),
        include_str!("../src/verify.rs"),
        include_str!("../../pulse-core/src/envelope.rs"),
        include_str!("../../pulse-core/src/enrollment.rs"),
    ];
    for src in sources {
        for line in src.lines() {
            let t = line.trim();
            let Some(decl) = t.strip_prefix("pub ").or(Some(t)) else {
                continue;
            };
            let Some((name, _ty)) = decl.split_once(':') else {
                continue;
            };
            let name = name.trim();
            if name.chars().all(|c| c.is_ascii_lowercase() || c == '_') && !name.is_empty() {
                for w in FORBIDDEN {
                    assert!(
                        !name.split('_').any(|part| part == w),
                        "field `{name}` looks like a knowledge factor"
                    );
                }
            }
        }
    }
}

#[test]
fn request_bodies_with_pin_or_otp_fields_are_refused() {
    let app = dev_app();
    let mut d = web_enroll(SoftAuthenticator::new(RP, ORIGIN));
    let s = web_comment(&app, &mut d);
    for extra in FORBIDDEN {
        // /verify with an extra knowledge factor next to the assertion.
        let mut body = json!({"assertion": s.envelope.to_string(), "expected": serde_json::to_value(
            json!({"user_id": d.user_id(), "device_id": d.device_id(), "action_type": "COMMENT_CREATE",
                   "target": s.envelope["signed_payload"]["target"],
                   "content_hash": s.envelope["signed_payload"]["content_hash"]})).unwrap()});
        body[extra] = json!("123456");
        let r = pulse_bav::rpc::route(
            &app,
            "test",
            &Method::Post,
            "/internal/v1/verify",
            body.to_string().as_bytes(),
        );
        assert_eq!(
            code_of(r),
            Code::AssertionMalformed,
            "/verify accepted {extra}"
        );
        // A PIN in place of the assertion is not an assertion.
        let body = json!({"assertion": json!({extra: "123456"}).to_string(), "expected": body["expected"]});
        let r = pulse_bav::rpc::route(
            &app,
            "test",
            &Method::Post,
            "/internal/v1/verify",
            body.to_string().as_bytes(),
        );
        assert_eq!(code_of(r), Code::AssertionMalformed);
        // Envelope with an extra field.
        let mut env = s.envelope.clone();
        env[extra] = json!("123456");
        let body = json!({"assertion": env.to_string(), "expected": body["expected"]});
        let r = pulse_bav::rpc::route(
            &app,
            "test",
            &Method::Post,
            "/internal/v1/verify",
            body.to_string().as_bytes(),
        );
        assert_eq!(
            code_of(r),
            Code::AssertionMalformed,
            "envelope accepted {extra}"
        );
        // Enrollment routes.
        for path in [
            "/internal/v1/enrollment/challenge",
            "/internal/v1/enrollment/verify",
            "/internal/v1/enrollment/webauthn/verify",
            "/internal/v1/challenges",
        ] {
            let body = json!({extra: "123456"});
            let r = pulse_bav::rpc::route(
                &app,
                "test",
                &Method::Post,
                path,
                body.to_string().as_bytes(),
            );
            assert_eq!(
                code_of(r),
                Code::AssertionMalformed,
                "{path} accepted {extra}"
            );
        }
    }
    // The original assertion still verifies: none of the above consumed it.
    submit(&app, &s).unwrap();
}

/// §5.6.4: a WebAuthn credential never anchors grace. The message itself is
/// accepted; the grant is ignored (`grace: null`) and no chain state exists.
#[test]
fn webauthn_credential_never_anchors_grace() {
    let app = dev_app();
    let mut d = web_enroll(SoftAuthenticator::new(RP, ORIGIN));
    let peer = enroll("ACTIVE", "PRIMARY");
    let conv = new_uuid();
    let (lo, hi) = if d.user < peer.user {
        (d.user, peer.user)
    } else {
        (peer.user, d.user)
    };
    let mut c = db();
    c.execute(
        "INSERT INTO conversations (id, kind, e2ee_protocol, direct_key, created_by, accepted_at)
         VALUES ($1,'DIRECT','SIGNAL_DR',$2,$3, now())",
        &[&conv, &format!("{lo}:{hi}"), &d.user],
    )
    .unwrap();
    for u in [d.user, peer.user] {
        c.execute(
            "INSERT INTO conversation_members (conversation_id, user_id) VALUES ($1,$2)",
            &[&conv, &u],
        )
        .unwrap();
    }
    let ch = app
        .issue_challenges(&pulse_bav::verify::ChallengeRequest {
            user_id: d.user_id(),
            credential_id: d.cred_id(),
            device_id: Some(d.device_id()),
            session_id: None,
            action_type: "MESSAGE_SEND".into(),
            count: Some(1),
        })
        .unwrap()
        .pop()
        .unwrap();
    let target = pulse_core::types::Target {
        kind: pulse_core::types::TargetType::Conversation,
        id: wid(IdKind::Conversation, conv),
    };
    let h = content_hash(b"sealed");
    let gk = p256::ecdsa::SigningKey::random(&mut OsRng);
    let common = CommonFields {
        actor_id: d.user_id(),
        credential_id: d.cred_id(),
        challenge_id: ch.challenge_id.clone(),
        challenge: ch.challenge.clone(),
        client_action_id: new_uuid().hyphenated().to_string(),
        client_ts: now_ms(),
        seq: None,
    };
    let grant = pulse_core::payload::GraceGrant {
        gk_pub: b64url_encode(&sig::public_key_to_spki(gk.verifying_key())),
        x_s: 60,
        y_max: 5,
        policy_version: 1,
    };
    let p = SignedPayload::Single(
        ActionPayload::new(
            AssertionKind::Action(ActionType::MessageSend),
            common,
            target.clone(),
            &h,
            Some(grant),
        )
        .unwrap(),
    );
    let r = d.auth.get(assertion_digest(&p).as_bytes());
    let envelope = json!({
        "version": 1, "format": "webauthn",
        "credential_id": d.cred_id(), "challenge_id": ch.challenge_id,
        "signed_payload": p.to_value(),
        "signature": b64url_encode(&r.signature),
        "authenticator_data": b64url_encode(&r.authenticator_data),
        "client_data_json": b64url_encode(&r.client_data_json),
    });
    let expected = serde_json::from_value(json!({
        "user_id": d.user_id(), "device_id": d.device_id(), "action_type": "MESSAGE_SEND",
        "target": target, "content_hash": h, "ws_connection_id": "ws-1",
    }))
    .unwrap();
    let out = app
        .verify_and_consume("test", &req(envelope.to_string(), expected))
        .expect("message accepted");
    assert!(out.result["assertion_id"].is_string());
    assert!(
        out.grace.is_null(),
        "WebAuthn credentials never get a grant"
    );
    let ended = app
        .end_grace(&pulse_bav::grace::GraceEndRequest {
            credential_id: Some(d.cred_id()),
            reason: "probe".into(),
            ..Default::default()
        })
        .unwrap();
    assert!(
        ended["ended"].as_array().unwrap().is_empty(),
        "no chain state"
    );
}

// ------------------------------------------- dev platform authenticator policy

/// Dev profile with `dev_platform_authenticators` switched on (as
/// `PULSE_WEBAUTHN_DEV_PLATFORM=1` does for `make run`).
fn dev_platform_app() -> App {
    let mut app = dev_app();
    let mut t = (*app.trust).clone();
    t.webauthn.dev_platform_authenticators = true;
    app.trust = Arc::new(t);
    app
}

/// Register with `none` attestation, then rewrite the fmt string to `fmt4`
/// (exactly four ASCII characters).
fn register_with_fmt(
    app: &App,
    auth: &mut SoftAuthenticator,
    fmt4: &[u8; 4],
) -> Result<pulse_bav::attest::EnrollmentVerified, BavError> {
    let reg = begin(app);
    let mut req = register_req(&reg, auth, AttestationMode::None);
    let mut ao = pulse_core::encoding::b64url_decode(&req.attestation_object).unwrap();
    let pos = ao
        .windows(5)
        .position(|w| w == b"\x64none")
        .expect("fmt none");
    ao[pos + 1..pos + 5].copy_from_slice(fmt4);
    req.attestation_object = b64url_encode(&ao);
    app.verify_webauthn_enrollment(&req)
}

#[test]
fn dev_platform_accepts_none_and_unlisted_aaguid_labelled_dev() {
    let app = dev_platform_app();
    let mut auth = SoftAuthenticator::new(RP, ORIGIN);
    auth.aaguid = *b"real-touch-id-ok";
    let out = try_register(&app, &mut auth, AttestationMode::None).unwrap();
    assert_eq!(out.attestation_strength, "DEV_TEST_ATTESTED");
    assert_eq!(out.trust_root, "dev-platform-authenticator");
    assert!(!out.uv_biometric_assured);
    assert!(!out.biometric_bound);
    assert!(!out.backup_eligible);
    let mut auth = SoftAuthenticator::new(RP, ORIGIN);
    auth.aaguid = *b"not-allow-listed";
    let out = try_register(&app, &mut auth, AttestationMode::PackedSelf).unwrap();
    assert_eq!(out.trust_root, "dev-platform-authenticator");
    assert!(!out.uv_biometric_assured);
    // A format outside DEV_PLATFORM_FORMATS is refused.
    let mut auth = SoftAuthenticator::new(RP, ORIGIN);
    assert_eq!(
        code_of(register_with_fmt(&app, &mut auth, b"fake")),
        Code::AttestationRejected
    );
}

#[test]
fn dev_platform_still_refuses_uv_up_backup_origin_rp() {
    let app = dev_platform_app();
    type Tweak = fn(&mut SoftAuthenticator);
    let cases: [Tweak; 4] = [
        |a| a.uv = false,
        |a| a.up = false,
        |a| a.backup_eligible = true,
        |a| {
            a.backup_eligible = true;
            a.backup_state = true;
        },
    ];
    for c in cases {
        let mut auth = SoftAuthenticator::new(RP, ORIGIN);
        auth.aaguid = *b"real-touch-id-ok";
        c(&mut auth);
        assert_eq!(
            code_of(try_register(&app, &mut auth, AttestationMode::None)),
            Code::AttestationRejected
        );
    }
    let mut auth = SoftAuthenticator::new(RP, "https://evil.example");
    assert_eq!(
        code_of(try_register(&app, &mut auth, AttestationMode::None)),
        Code::AttestationRejected
    );
    let mut auth = SoftAuthenticator::new("evil.example", ORIGIN);
    assert_eq!(
        code_of(try_register(&app, &mut auth, AttestationMode::None)),
        Code::AttestationRejected
    );
}

#[test]
fn dev_platform_flag_is_ignored_in_production_env() {
    let mut app = dev_platform_app();
    app.config.env = pulse_bav::config::Env::Production;
    let mut auth = SoftAuthenticator::new(RP, ORIGIN);
    auth.aaguid = *b"real-touch-id-ok";
    assert_eq!(
        code_of(try_register(&app, &mut auth, AttestationMode::None)),
        Code::AttestationRejected
    );
    let mut auth = SoftAuthenticator::new(RP, ORIGIN);
    auth.aaguid = *b"not-allow-listed";
    assert_eq!(
        code_of(try_register(&app, &mut auth, AttestationMode::PackedSelf)),
        Code::AttestationRejected
    );
}

// ------------------------------------------- identical retry (D-7, INV-7/8/10)

fn stored_sign_count(d: &WebDev) -> i64 {
    db().query_one(
        "SELECT sign_count FROM credentials WHERE id = $1",
        &[&d.cred],
    )
    .unwrap()
    .get(0)
}

fn env_bytes(s: &WebSigned, field: &str) -> Vec<u8> {
    pulse_core::encoding::b64url_decode(s.envelope[field].as_str().unwrap()).unwrap()
}

/// Accept one WebAuthn comment and return it with the accepted outcome.
fn accepted_comment(app: &App, d: &mut WebDev) -> (WebSigned, pulse_bav::verify::VerifyOutcome) {
    let s = web_comment(app, d);
    let out = submit(app, &s).unwrap();
    assert!(!out.replayed);
    assert_eq!(rows(d), 1);
    (s, out)
}

#[test]
fn identical_webauthn_retry_returns_original_result_without_side_effects() {
    let app = dev_app();
    let mut d = web_enroll(SoftAuthenticator::new(RP, ORIGIN));
    let (s, first) = accepted_comment(&app, &mut d);
    let sc = stored_sign_count(&d);
    assert_eq!(sc, 1);

    let again = submit(&app, &s).unwrap();
    assert!(again.replayed, "identical retry is flagged as a replay");
    assert_eq!(again.result["assertion_id"], first.result["assertion_id"]);
    assert_eq!(again.result["digest"], s.digest.to_wire());
    assert_eq!(rows(&d), 1, "a retry never writes a second assertion row");
    assert_eq!(
        stored_sign_count(&d),
        sc,
        "sign_count not advanced by a retry"
    );
    let flagged: bool = db()
        .query_one(
            "SELECT flagged_at IS NOT NULL FROM credentials WHERE id = $1",
            &[&d.cred],
        )
        .unwrap()
        .get(0);
    assert!(!flagged, "a retry is not a counter regression");
}

#[test]
fn webauthn_retry_with_corrupted_signature_is_rejected() {
    let app = dev_app();
    let mut d = web_enroll(SoftAuthenticator::new(RP, ORIGIN));
    let (mut s, _) = accepted_comment(&app, &mut d);
    // A valid DER signature by the right key over a *different* message.
    let other = d
        .auth
        .sign_raw(env_bytes(&s, "authenticator_data"), b"{}".to_vec());
    s.envelope["signature"] = json!(b64url_encode(&other.signature));
    assert_eq!(code_of(submit(&app, &s)), Code::AssertionSignatureInvalid);
    // Garbage bytes are refused as well (never honoured as a retry).
    s.envelope["signature"] = json!(b64url_encode(&[0x30, 0x02, 0x01, 0x01]));
    assert!(submit(&app, &s).is_err());
    assert_eq!(rows(&d), 1);
    assert_eq!(stored_sign_count(&d), 1);
}

#[test]
fn webauthn_retry_without_uv_is_rejected() {
    let app = dev_app();
    let mut d = web_enroll(SoftAuthenticator::new(RP, ORIGIN));
    let (mut s, _) = accepted_comment(&app, &mut d);
    // Same digest, validly re-signed, but authenticatorData has UV = 0.
    let mut ad = env_bytes(&s, "authenticator_data");
    ad[32] &= !0x04;
    let r = d.auth.sign_raw(ad, env_bytes(&s, "client_data_json"));
    s.envelope["authenticator_data"] = json!(b64url_encode(&r.authenticator_data));
    s.envelope["signature"] = json!(b64url_encode(&r.signature));
    assert_eq!(code_of(submit(&app, &s)), Code::AssertionUvMissing);
    assert_eq!(rows(&d), 1);
    assert_eq!(stored_sign_count(&d), 1);
}

#[test]
fn webauthn_retry_from_unlisted_origin_is_rejected() {
    let app = dev_app();
    let mut d = web_enroll(SoftAuthenticator::new(RP, ORIGIN));
    let (mut s, _) = accepted_comment(&app, &mut d);
    let cdj = json!({"type":"webauthn.get","challenge":b64url_encode(s.digest.as_bytes()),
                     "origin":"https://phish.example","crossOrigin":false})
    .to_string()
    .into_bytes();
    let r = d.auth.sign_raw(env_bytes(&s, "authenticator_data"), cdj);
    s.envelope["client_data_json"] = json!(b64url_encode(&r.client_data_json));
    s.envelope["signature"] = json!(b64url_encode(&r.signature));
    assert_eq!(code_of(submit(&app, &s)), Code::AssertionPayloadMismatch);
    assert_eq!(rows(&d), 1);
    assert_eq!(stored_sign_count(&d), 1);
}
