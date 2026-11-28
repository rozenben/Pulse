//! M07: enrollment attestation (DESIGN §4.2, §4.3, §6.8; INV-12, INV-13).
//!
//! The simulator produces exactly what a device would; the BAV must accept a
//! genuine attestation under the dev profile only, and refuse every policy
//! violation with `ATTESTATION_REJECTED`.

mod common;

use std::sync::Arc;

use pulse_bav::attest::{EnrollmentChallengeRequest, EnrollmentVerified, NativeEnrollmentRequest};
use pulse_bav::config::Env;
use pulse_bav::error::Code;
use pulse_bav::trust::{
    Anchor, TrustProfile, DEV_PROFILE_JSON, PRODUCTION_PROFILE_JSON, STRENGTH_DEV,
};
use pulse_bav::App;
use pulse_core::encoding::{b64url_decode, b64url_encode, sha256};
use pulse_core::enrollment::Platform;
use pulse_sim::requests::EnrollmentMaterial;
use pulse_sim::{Device, TestRoot, Variant};

/// A temp key dir holding `test-attestation-root.crt` for `root`.
pub fn key_dir_with(root: &TestRoot) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("pulse-bav-trust-{}", common::new_uuid()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("test-attestation-root.crt"), root.cert_pem()).unwrap();
    dir
}

fn shared_root() -> &'static TestRoot {
    static R: std::sync::OnceLock<TestRoot> = std::sync::OnceLock::new();
    R.get_or_init(|| TestRoot::generate("Pulse DEV Test Attestation Root (M07 tests)").unwrap())
}

/// App with the dev profile trusting `shared_root()`.
fn dev_app() -> App {
    let mut app = common::app();
    let dir = key_dir_with(shared_root());
    app.trust = Arc::new(TrustProfile::parse(DEV_PROFILE_JSON, &dir, false).unwrap());
    app
}

/// App with the production profile (same backends).
fn prod_app() -> App {
    let mut app = common::app();
    let dir = key_dir_with(shared_root());
    app.trust = Arc::new(TrustProfile::parse(PRODUCTION_PROFILE_JSON, &dir, true).unwrap());
    app
}

fn new_device(p: Platform) -> Device {
    Device::new(p, Device::default_metadata(p)).unwrap()
}

/// Issue a challenge and build the enrollment request for `variant`.
fn request(app: &App, dev: &mut Device, variant: Variant) -> NativeEnrollmentRequest {
    let jkt = dev.dpop_key().jwk_thumbprint().unwrap();
    let ch = app
        .issue_enrollment_challenge(&EnrollmentChallengeRequest {
            dpop_jkt: jkt,
            platform: dev_platform(dev).into(),
            onboarding_id: None,
        })
        .unwrap();
    let raw: [u8; 32] = b64url_decode(&ch.challenge).unwrap().try_into().unwrap();
    let m = dev
        .enrollment_material(shared_root(), &raw, variant, true)
        .unwrap();
    to_request(&ch.challenge_id, m)
}

fn dev_platform(dev: &Device) -> &'static str {
    dev.status().platform.as_str()
}

fn to_request(challenge_id: &str, m: EnrollmentMaterial) -> NativeEnrollmentRequest {
    NativeEnrollmentRequest {
        challenge_id: challenge_id.into(),
        onboarding_id: None,
        binding: m.binding,
        binding_signature: m.binding_signature,
        identity_xsig: m.identity_xsig,
        attestation: m.attestation,
    }
}

fn rejected(app: &App, req: &NativeEnrollmentRequest) -> String {
    let e = app
        .verify_native_enrollment(req)
        .expect_err("must be rejected");
    assert_eq!(e.code, Code::AttestationRejected, "{e}");
    e.detail
}

fn check_receipt(app: &App, v: &EnrollmentVerified) {
    let d = v.receipt_digest().unwrap();
    let sig = b64url_decode(&v.receipt).unwrap();
    pulse_core::sig::verify_prehash_low_s(&app.keys.vtoken_public(), &d, &sig).unwrap();
}

#[test]
fn genuine_android_and_ios_accepted_under_dev_profile() {
    let app = dev_app();
    for p in [Platform::AndroidKeystore, Platform::IosSe] {
        let mut dev = new_device(p);
        let req = request(&app, &mut dev, Variant::Genuine);
        let v = app.verify_native_enrollment(&req).unwrap();
        assert_eq!(v.attestation_strength, STRENGTH_DEV);
        assert!(v.attestation_verified && !v.backup_eligible && v.biometric_bound);
        assert_eq!(v.public_key_spki, req.binding.credential_public_key);
        let expect = match p {
            Platform::AndroidKeystore => ("ANDROID_KEYSTORE", "STRONGBOX"),
            Platform::IosSe => ("IOS_SECURE_ENCLAVE", "SECURE_ENCLAVE"),
        };
        assert_eq!((v.kind.as_str(), v.key_security_level.as_str()), expect);
        let vk =
            pulse_core::cose::decode_p256(&b64url_decode(&v.public_key_cose).unwrap()).unwrap();
        assert_eq!(
            pulse_core::sig::public_key_to_spki(&vk),
            dev.ask_public_key_spki().unwrap()
        );
        check_receipt(&app, &v);
    }
}

#[test]
fn simulator_attestation_rejected_under_production_profile() {
    let app = prod_app();
    assert!(app.trust.roots.is_empty() && !app.trust.accept_dev_formats);
    for p in [Platform::AndroidKeystore, Platform::IosSe] {
        let mut dev = new_device(p);
        // Challenge from the production app so only the trust decision differs.
        let req = request(&app, &mut dev, Variant::Genuine);
        let d = rejected(&app, &req);
        assert!(d.contains("not accepted by profile production"), "{d}");
    }
}

#[test]
fn production_env_loads_production_profile_only() {
    // Even with the test root present in the key dir, production trusts nothing.
    let dir = key_dir_with(shared_root());
    let p = TrustProfile::for_env(Env::Production, &dir, &|k| match k {
        "PULSE_WEBAUTHN_RP_ID" => Some("evil.example".into()),
        "PULSE_WEBAUTHN_ORIGINS" => Some("https://evil.example".into()),
        _ => None,
    })
    .unwrap();
    assert_eq!(p.name, "production");
    assert!(p.roots.is_empty());
    assert_eq!(p.webauthn.rp_id, "pulse.app");
    assert_eq!(p.webauthn.origins, vec!["https://pulse.app".to_string()]);
    assert!(p.webauthn.aaguids.is_empty());
    // The dev profile cannot be loaded as production.
    assert!(TrustProfile::parse(DEV_PROFILE_JSON, &dir, true).is_err());
    // A production profile that tries to trust a keystore file is refused.
    let tampered = PRODUCTION_PROFILE_JSON.replace(
        "\"roots\": []",
        "\"roots\": [{\"label\":\"x\",\"keystore_file\":\"test-attestation-root.crt\",\
         \"strength\":\"ANDROID_KEY_ATTESTED\",\"purposes\":[\"android\"]}]",
    );
    assert_ne!(
        tampered, PRODUCTION_PROFILE_JSON,
        "fixture must change the profile"
    );
    assert!(TrustProfile::parse(&tampered, &dir, true).is_err());
    // Dev/test profile with the root present trusts it.
    let d = TrustProfile::for_env(Env::Test, &dir, &|_| None).unwrap();
    assert_eq!(d.roots.len(), 1);
    // Dev profile without generated keys trusts nothing (fail closed).
    let empty =
        TrustProfile::for_env(Env::Dev, std::path::Path::new("/nonexistent"), &|_| None).unwrap();
    assert!(empty.roots.is_empty());
}

#[test]
fn policy_violations_each_rejected() {
    let app = dev_app();
    let cases: &[(Platform, Variant, &str)] = &[
        (Platform::AndroidKeystore, Variant::SoftwareKey, "SOFTWARE"),
        (
            Platform::AndroidKeystore,
            Variant::AuthTimeout,
            "authTimeout",
        ),
        (
            Platform::AndroidKeystore,
            Variant::NoUserAuth,
            "noAuthRequired",
        ),
        (
            Platform::AndroidKeystore,
            Variant::WrongChallenge,
            "challenge",
        ),
        (
            Platform::AndroidKeystore,
            Variant::UnverifiedBoot,
            "verified boot",
        ),
        (Platform::AndroidKeystore, Variant::WrongApp, "package"),
        (
            Platform::AndroidKeystore,
            Variant::UntrustedRoot,
            "trusted root",
        ),
        (Platform::IosSe, Variant::SoftwareKey, "Secure Enclave"),
        (Platform::IosSe, Variant::WrongChallenge, "nonce"),
        (Platform::IosSe, Variant::WrongApp, "app id"),
        (Platform::IosSe, Variant::UntrustedRoot, "trusted root"),
    ];
    for (p, v, needle) in cases {
        let mut dev = new_device(*p);
        let req = request(&app, &mut dev, *v);
        let d = rejected(&app, &req);
        assert!(d.contains(needle), "{p:?}/{v:?}: {d}");
    }
}

#[test]
fn binding_signature_missing_or_invalid_rejected() {
    let app = dev_app();
    for p in [Platform::AndroidKeystore, Platform::IosSe] {
        // Missing.
        let mut dev = new_device(p);
        let mut req = request(&app, &mut dev, Variant::Genuine);
        req.binding_signature = String::new();
        rejected(&app, &req);
        // Signed by another key.
        let mut req = request(&app, &mut dev, Variant::Genuine);
        let other = p256::ecdsa::SigningKey::random(&mut rand_core::OsRng);
        let sig = pulse_core::sig::sign_prehash(&other, req.binding.digest().as_bytes());
        req.binding_signature = b64url_encode(&sig);
        rejected(&app, &req);
        // Valid signature, but the binding was altered afterwards.
        let mut req = request(&app, &mut dev, Variant::Genuine);
        req.binding.device.name = "attacker".into();
        rejected(&app, &req);
        // Identity counter-signature missing / wrong.
        let mut req = request(&app, &mut dev, Variant::Genuine);
        req.identity_xsig = String::new();
        rejected(&app, &req);
        let mut req = request(&app, &mut dev, Variant::Genuine);
        req.identity_xsig = b64url_encode(&[7u8; 64]);
        rejected(&app, &req);
        // Attestation of a different key than the bound ASK.
        let mut other_dev = new_device(p);
        let mut req = request(&app, &mut dev, Variant::Genuine);
        let foreign = request(&app, &mut other_dev, Variant::Genuine);
        req.attestation = foreign.attestation;
        rejected(&app, &req);
    }
}

#[test]
fn enrollment_challenge_single_use_and_bound() {
    let app = dev_app();
    let mut dev = new_device(Platform::AndroidKeystore);
    let req = request(&app, &mut dev, Variant::Genuine);
    app.verify_native_enrollment(&req).unwrap();
    // Replay: the challenge is gone.
    let e = app.verify_native_enrollment(&req).unwrap_err();
    assert_eq!(e.code, Code::ChallengeUnknown);
    // A failed attempt burns the challenge too.
    let mut bad = request(&app, &mut dev, Variant::Genuine);
    let good_sig = bad.binding_signature.clone();
    bad.binding_signature = String::new();
    rejected(&app, &bad);
    bad.binding_signature = good_sig;
    assert_eq!(
        app.verify_native_enrollment(&bad).unwrap_err().code,
        Code::ChallengeUnknown
    );
    // Unknown challenge id.
    let mut req = request(&app, &mut dev, Variant::Genuine);
    req.challenge_id = "chl_doesnotexist".into();
    assert_eq!(
        app.verify_native_enrollment(&req).unwrap_err().code,
        Code::ChallengeUnknown
    );
    // Challenge bound to another DPoP key.
    let ch = app
        .issue_enrollment_challenge(&EnrollmentChallengeRequest {
            dpop_jkt: b64url_encode(&sha256(b"someone else")),
            platform: "android_keystore".into(),
            onboarding_id: None,
        })
        .unwrap();
    let raw: [u8; 32] = b64url_decode(&ch.challenge).unwrap().try_into().unwrap();
    let m = dev
        .enrollment_material(shared_root(), &raw, Variant::Genuine, true)
        .unwrap();
    rejected(&app, &to_request(&ch.challenge_id, m));
    // Challenge issued for iOS used by Android.
    let jkt = dev.dpop_key().jwk_thumbprint().unwrap();
    let ch = app
        .issue_enrollment_challenge(&EnrollmentChallengeRequest {
            dpop_jkt: jkt,
            platform: "ios_se".into(),
            onboarding_id: None,
        })
        .unwrap();
    let raw: [u8; 32] = b64url_decode(&ch.challenge).unwrap().try_into().unwrap();
    let m = dev
        .enrollment_material(shared_root(), &raw, Variant::Genuine, true)
        .unwrap();
    rejected(&app, &to_request(&ch.challenge_id, m));
}

#[test]
fn enrollment_challenge_expires_after_five_minutes() {
    let app = dev_app();
    let mut dev = new_device(Platform::AndroidKeystore);
    let req = request(&app, &mut dev, Variant::Genuine);
    app.clock.set_offset_ms(300_001);
    let e = app.verify_native_enrollment(&req).unwrap_err();
    assert_eq!(e.code, Code::ChallengeExpired, "{e}");
}

#[test]
fn biometric_gate_required_for_binding() {
    let app = dev_app();
    let mut dev = new_device(Platform::AndroidKeystore);
    let jkt = dev.dpop_key().jwk_thumbprint().unwrap();
    let ch = app
        .issue_enrollment_challenge(&EnrollmentChallengeRequest {
            dpop_jkt: jkt,
            platform: "android_keystore".into(),
            onboarding_id: None,
        })
        .unwrap();
    let raw: [u8; 32] = b64url_decode(&ch.challenge).unwrap().try_into().unwrap();
    // The simulator refuses to sign without a biometric match.
    assert!(dev
        .enrollment_material(shared_root(), &raw, Variant::Genuine, false)
        .is_err());
}

#[test]
fn pinned_root_mode_accepts_chain_ending_in_pinned_root() {
    let app = dev_app();
    let mut dev = new_device(Platform::AndroidKeystore);
    let mut req = request(&app, &mut dev, Variant::Genuine);
    // Production style: x5c includes the root, the profile pins its SPKI.
    let root_der = shared_root().cert_der().to_vec();
    let spki = pulse_bav::chain::leaf_spki(&root_der).unwrap();
    req.attestation.x5c.push(b64url_encode(&root_der));
    let mut trust = (*app.trust).clone();
    trust.roots[0].anchor = Anchor::Pin(sha256(&spki));
    let mut app2 = app.clone();
    app2.trust = Arc::new(trust.clone());
    app2.verify_native_enrollment(&req).unwrap();
    // A different pin rejects the same chain.
    let mut req = request(&app2, &mut dev, Variant::Genuine);
    req.attestation.x5c.push(b64url_encode(&root_der));
    trust.roots[0].anchor = Anchor::Pin([9u8; 32]);
    app2.trust = Arc::new(trust);
    rejected(&app2, &req);
}

#[test]
fn dev_platform_authenticators_only_in_dev_and_test() {
    let dir = key_dir_with(shared_root());
    let on = |k: &str| (k == "PULSE_WEBAUTHN_DEV_PLATFORM").then(|| "1".to_string());
    // Production ignores the env switch entirely.
    let p = TrustProfile::for_env(Env::Production, &dir, &on).unwrap();
    assert!(!p.webauthn.dev_platform_authenticators);
    // Dev/test: off by default, on only with the explicit switch.
    assert!(
        !TrustProfile::for_env(Env::Test, &dir, &|_| None)
            .unwrap()
            .webauthn
            .dev_platform_authenticators
    );
    assert!(
        TrustProfile::for_env(Env::Dev, &dir, &on)
            .unwrap()
            .webauthn
            .dev_platform_authenticators
    );
    // A production profile that turns it on is refused at load.
    let v: serde_json::Value = serde_json::from_str(PRODUCTION_PROFILE_JSON).unwrap();
    let mut v = v;
    v["webauthn"]["dev_platform_authenticators"] = serde_json::Value::Bool(true);
    assert!(TrustProfile::parse(&v.to_string(), &dir, true).is_err());
}
