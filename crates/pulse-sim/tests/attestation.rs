//! Test attestations and the enrollment binding (§4.3, §6.8).

use pulse_core::attestation::*;
use pulse_core::encoding::{b64url_decode, b64url_encode, sha256};
use pulse_core::enrollment::{EnrollmentBinding, Platform};
use pulse_core::ids::{IdKind, PulseId};
use pulse_sim::requests::EnrollmentMaterial;
use pulse_sim::{Device, SimError, TestRoot, Variant};
use x509_parser::prelude::*;

const CHALLENGE: [u8; 32] = [0x42; 32];

fn device(p: Platform) -> Device {
    let mut d = Device::new(p, Device::default_metadata(p)).unwrap();
    d.bind(
        &PulseId::from_parts(IdKind::User, 1, [1; 10]).to_wire(),
        &PulseId::from_parts(IdKind::Credential, 1, [2; 10]).to_wire(),
        None,
    )
    .unwrap();
    d
}

/// Validate leaf → intermediate → root signatures and CA flags; return the
/// leaf's dev extension payload and the leaf SPKI.
fn validate_chain(
    root_der: &[u8],
    m: &EnrollmentMaterial,
) -> Result<(serde_json::Value, Vec<u8>), String> {
    let ders: Vec<Vec<u8>> = m
        .attestation
        .x5c
        .iter()
        .map(|c| b64url_decode(c).unwrap())
        .collect();
    assert_eq!(ders.len(), 2);
    let (_, leaf) = X509Certificate::from_der(&ders[0]).unwrap();
    let (_, int) = X509Certificate::from_der(&ders[1]).unwrap();
    let (_, root) = X509Certificate::from_der(root_der).unwrap();
    assert!(int.is_ca());
    assert!(!leaf.is_ca());
    if int.issuer() != root.subject() || leaf.issuer() != int.subject() {
        return Err("name chaining".into());
    }
    int.verify_signature(Some(root.public_key()))
        .map_err(|e| format!("int: {e}"))?;
    leaf.verify_signature(Some(int.public_key()))
        .map_err(|e| format!("leaf: {e}"))?;
    let oid = match m.platform {
        Platform::AndroidKeystore => OID_ANDROID_KEY_DEV_STR,
        Platform::IosSe => OID_APP_ATTEST_DEV_STR,
    };
    let ext = leaf
        .extensions()
        .iter()
        .find(|e| e.oid.to_id_string() == oid)
        .ok_or("missing extension")?;
    assert!(!ext.critical);
    let body = parse_der_octet_string(ext.value).ok_or("extension not an OCTET STRING")?;
    Ok((
        serde_json::from_slice(body).unwrap(),
        leaf.public_key().raw.to_vec(),
    ))
}

#[test]
fn android_chain_validates_to_root_and_embeds_challenge() {
    let root = TestRoot::generate("Pulse DEV TEST Attestation Root").unwrap();
    let mut d = device(Platform::AndroidKeystore);
    let m = d
        .enrollment_material(&root, &CHALLENGE, Variant::Genuine, true)
        .unwrap();
    let (ext, leaf_spki) = validate_chain(root.cert_der(), &m).unwrap();
    // The attested key is the ASK.
    assert_eq!(b64url_encode(&leaf_spki), m.credential_public_key);
    let desc: AndroidKeyDescription = serde_json::from_value(ext).unwrap();
    assert_eq!(desc.attestation_challenge, b64url_encode(&CHALLENGE));
    assert_eq!(desc.attestation_security_level, SecurityLevel::StrongBox);
    let hw = &desc.hardware_enforced;
    assert!(!hw.no_auth_required);
    assert_eq!(hw.user_auth_type, vec!["BIOMETRIC"]);
    assert_eq!(hw.auth_timeout, Some(0));
    assert_eq!(hw.purpose, vec!["SIGN"]);
    assert_eq!(hw.origin.as_deref(), Some("GENERATED"));
    assert!(hw.invalidated_by_biometric_enrollment && hw.unlocked_device_required);
    assert_eq!(
        hw.root_of_trust.as_ref().unwrap().verified_boot_state,
        "VERIFIED"
    );
    assert_eq!(
        desc.software_enforced
            .attestation_application_id
            .unwrap()
            .package_name,
        DEV_ANDROID_PACKAGE
    );
}

#[test]
fn ios_chain_binds_ask_through_client_data_hash() {
    let root = TestRoot::generate("Pulse DEV TEST Attestation Root").unwrap();
    let mut d = device(Platform::IosSe);
    let m = d
        .enrollment_material(&root, &CHALLENGE, Variant::Genuine, true)
        .unwrap();
    let (ext, leaf_spki) = validate_chain(root.cert_der(), &m).unwrap();
    let desc: AppAttestDescription = serde_json::from_value(ext).unwrap();
    let auth_data = b64url_decode(m.attestation.authenticator_data.as_ref().unwrap()).unwrap();
    let ask = b64url_decode(&m.credential_public_key).unwrap();
    let cdh = app_attest_client_data_hash(&CHALLENGE, &ask);
    assert_eq!(
        desc.nonce,
        b64url_encode(&app_attest_nonce(&auth_data, &cdh))
    );
    assert_eq!(&auth_data[..32], &sha256(DEV_IOS_APP_ID.as_bytes()));
    assert_eq!(&auth_data[37..53], APP_ATTEST_AAGUID_DEV);
    assert_eq!(
        m.attestation.key_id.as_deref().unwrap(),
        b64url_encode(&sha256(&leaf_spki))
    );
    assert_eq!(desc.key_storage, "secure_enclave");
    assert_ne!(leaf_spki, ask, "App Attest key is distinct from the ASK");
}

#[test]
fn negative_variants() {
    let root = TestRoot::generate("Pulse DEV TEST Attestation Root").unwrap();
    // Software key: chain is fine, security level is not.
    let mut d = device(Platform::AndroidKeystore);
    let m = d
        .enrollment_material(&root, &CHALLENGE, Variant::SoftwareKey, true)
        .unwrap();
    let desc: AndroidKeyDescription =
        serde_json::from_value(validate_chain(root.cert_der(), &m).unwrap().0).unwrap();
    assert_eq!(desc.attestation_security_level, SecurityLevel::Software);
    assert_eq!(desc.hardware_enforced, AuthorizationList::default());
    let mut i = device(Platform::IosSe);
    let m = i
        .enrollment_material(&root, &CHALLENGE, Variant::SoftwareKey, true)
        .unwrap();
    let desc: AppAttestDescription =
        serde_json::from_value(validate_chain(root.cert_der(), &m).unwrap().0).unwrap();
    assert_eq!(desc.key_storage, "software");
    // Untrusted root: the chain does not validate to the test root.
    for p in [Platform::AndroidKeystore, Platform::IosSe] {
        let m = device(p)
            .enrollment_material(&root, &CHALLENGE, Variant::UntrustedRoot, true)
            .unwrap();
        assert!(validate_chain(root.cert_der(), &m).is_err());
    }
    // Wrong challenge: the attestation commits elsewhere, the binding does not.
    let m = d
        .enrollment_material(&root, &CHALLENGE, Variant::WrongChallenge, true)
        .unwrap();
    let desc: AndroidKeyDescription =
        serde_json::from_value(validate_chain(root.cert_der(), &m).unwrap().0).unwrap();
    assert_ne!(desc.attestation_challenge, b64url_encode(&CHALLENGE));
    assert_eq!(m.binding.enrollment_challenge, b64url_encode(&CHALLENGE));
    // Android-only variants.
    let m = d
        .enrollment_material(&root, &CHALLENGE, Variant::NoUserAuth, true)
        .unwrap();
    let desc: AndroidKeyDescription =
        serde_json::from_value(validate_chain(root.cert_der(), &m).unwrap().0).unwrap();
    assert!(desc.hardware_enforced.no_auth_required);
    let m = d
        .enrollment_material(&root, &CHALLENGE, Variant::UnverifiedBoot, true)
        .unwrap();
    let desc: AndroidKeyDescription =
        serde_json::from_value(validate_chain(root.cert_der(), &m).unwrap().0).unwrap();
    assert_eq!(
        desc.hardware_enforced
            .root_of_trust
            .unwrap()
            .verified_boot_state,
        "UNVERIFIED"
    );
    assert!(i
        .enrollment_material(&root, &CHALLENGE, Variant::NoUserAuth, true)
        .is_err());
}

#[test]
fn binding_verifies_and_tampering_fails() {
    let root = TestRoot::generate("root").unwrap();
    for p in [Platform::AndroidKeystore, Platform::IosSe] {
        let mut d = device(p);
        let m = d
            .enrollment_material(&root, &CHALLENGE, Variant::Genuine, true)
            .unwrap();
        let bsig = b64url_decode(&m.binding_signature).unwrap();
        let xsig = b64url_decode(&m.identity_xsig).unwrap();
        m.binding.verify(&bsig, &xsig).unwrap();
        assert_eq!(m.binding.dpop_jkt, d.dpop_key().jwk_thumbprint().unwrap());

        let mut t: EnrollmentBinding = m.binding.clone();
        t.device.model = "Evil".into();
        assert!(t.verify(&bsig, &xsig).is_err(), "metadata is signed");
        let mut t = m.binding.clone();
        t.e2ee.identity_key = m.binding.e2ee.mls_signature_key.clone();
        assert!(t.verify(&bsig, &xsig).is_err(), "E2EE keys are signed");
        let mut t = m.binding.clone();
        t.enrollment_challenge = b64url_encode(&[0u8; 32]);
        assert!(t.verify(&bsig, &xsig).is_err(), "challenge is signed");
        let mut bad = xsig.clone();
        bad[0] ^= 1;
        assert!(m.binding.verify(&bsig, &bad).is_err(), "xsig checked");
    }
}

#[test]
fn enrollment_needs_the_biometric_and_a_valid_key() {
    let root = TestRoot::generate("root").unwrap();
    let mut d = device(Platform::AndroidKeystore);
    assert!(matches!(
        d.enrollment_material(&root, &CHALLENGE, Variant::Genuine, false),
        Err(SimError::BiometricFailed)
    ));
    d.biometric_set_changed();
    assert!(matches!(
        d.enrollment_material(&root, &CHALLENGE, Variant::Genuine, true),
        Err(SimError::KeyInvalidated)
    ));
}

#[test]
fn loads_openssl_generated_root_pem() {
    // Same shape as scripts/gen-dev-keys.sh: openssl PKCS#8 key + x509 cert.
    let dir = tempfile::tempdir().unwrap();
    let k = dir.path().join("test-attestation-root.key");
    let c = dir.path().join("test-attestation-root.crt");
    let ok = std::process::Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-days",
            "30",
            "-subj",
            "/O=Pulse DEV/CN=Pulse DEV TEST Attestation Root - NOT FOR PRODUCTION",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ])
        .arg("-keyout")
        .arg(&k)
        .arg("-out")
        .arg(&c)
        .output()
        .expect("openssl available");
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let root = TestRoot::load_dir(dir.path()).unwrap();
    let mut d = device(Platform::AndroidKeystore);
    let m = d
        .enrollment_material(&root, &CHALLENGE, Variant::Genuine, true)
        .unwrap();
    validate_chain(root.cert_der(), &m).unwrap();
}
