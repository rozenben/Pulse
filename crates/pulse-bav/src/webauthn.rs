//! WebAuthn registration and assertion verification (DESIGN §4.2 "Web",
//! §4.6 step 8; INV-8, INV-13; D-15).
//!
//! Registration (`navigator.credentials.create`) is accepted only when:
//! the ceremony challenge is `b64url(WebEnrollmentBinding::digest())` for a
//! live enrollment challenge; `type == "webauthn.create"`, the origin is
//! allow-listed and not cross-origin; `rpIdHash == SHA-256(rp_id)`; UP, UV
//! and AT are set; the credential is **not** backup-eligible (no synced
//! passkeys); the AAGUID is on the profile's allow-list; and the `packed`
//! attestation verifies (x5c to a trusted WebAuthn root for anchored
//! AAGUIDs; `none` is always refused).
//!
//! Assertions (`navigator.credentials.get`) are checked by
//! [`check_assertion`]; the signCount compare-and-set lives in `verify.rs`.

use ciborium::value::Value as Cbor;
use p256::ecdsa::VerifyingKey;
use p256::EncodedPoint;
use pulse_core::attestation::parse_der_octet_string;
use pulse_core::cose;
use pulse_core::encoding::{b64url_decode, b64url_encode, sha256};
use pulse_core::enrollment::WebEnrollmentBinding;
use pulse_core::sig;
use serde::Deserialize;
use serde_json::Value;

use crate::attest::{reject, EnrollmentVerified};
use crate::chain;
use crate::error::{BavError, BavResult, Code};
use crate::trust::{AaguidAttestation, WebAuthnPolicy, STRENGTH_DEV};
use crate::App;

pub const FLAG_UP: u8 = 0x01;
pub const FLAG_UV: u8 = 0x04;
pub const FLAG_BE: u8 = 0x08;
pub const FLAG_BS: u8 = 0x10;
pub const FLAG_AT: u8 = 0x40;
pub const FLAG_ED: u8 = 0x80;

/// Attestation formats the dev platform-authenticator policy accepts
/// without anchoring (statement not verified; dev only).
const DEV_PLATFORM_FORMATS: [&str; 6] = [
    "none",
    "packed",
    "apple",
    "tpm",
    "android-key",
    "android-safetynet",
];
/// FIDO AAGUID certificate extension.
pub const OID_FIDO_AAGUID: &str = "1.3.6.1.4.1.45724.1.1.4";
/// Bounds on untrusted input.
pub const MAX_ATTESTATION_OBJECT: usize = 16 * 1024;
pub const MAX_CLIENT_DATA: usize = 4 * 1024;
pub const MAX_CREDENTIAL_ID: usize = 1023;

/// `POST /internal/v1/enrollment/webauthn/verify`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebAuthnEnrollmentRequest {
    pub challenge_id: String,
    #[serde(default)]
    pub onboarding_id: Option<String>,
    /// The binding whose digest was used as the `create()` challenge.
    pub binding: WebEnrollmentBinding,
    /// b64url raw credential id (`PublicKeyCredential.rawId`).
    pub credential_id: String,
    /// b64url CBOR attestation object.
    pub attestation_object: String,
    /// b64url `clientDataJSON`.
    pub client_data_json: String,
    /// b64url Ed25519 by the identity key over the credential SPKI.
    pub identity_xsig: String,
}

/// Parsed authenticator data.
#[derive(Debug, Clone)]
pub struct AuthData {
    pub rp_id_hash: [u8; 32],
    pub flags: u8,
    pub sign_count: u32,
    pub aaguid: Option<[u8; 16]>,
    pub credential_id: Option<Vec<u8>>,
    pub public_key: Option<VerifyingKey>,
}

fn malformed(d: &str) -> BavError {
    BavError::new(Code::AssertionMalformed, d.to_string())
}

fn cbor_int(v: &Cbor) -> Option<i128> {
    v.as_integer().map(i128::from)
}

/// Decode one CBOR item from the front of `bytes`; returns it and the rest.
fn cbor_prefix(bytes: &[u8]) -> Result<(Cbor, &[u8]), String> {
    let mut r = bytes;
    let v: Cbor = ciborium::de::from_reader(&mut r).map_err(|e| format!("bad CBOR: {e}"))?;
    Ok((v, r))
}

/// Parse an authenticator's COSE_Key: EC2 / ES256 / P-256, nothing else.
pub fn parse_cose_key(v: &Cbor) -> Result<VerifyingKey, String> {
    let m = v.as_map().ok_or("COSE key is not a map")?;
    let (mut kty, mut alg, mut crv, mut x, mut y) = (None, None, None, None, None);
    for (k, val) in m {
        match k.as_integer().map(i128::from) {
            Some(1) => kty = cbor_int(val),
            Some(3) => alg = cbor_int(val),
            Some(-1) => crv = cbor_int(val),
            Some(-2) => x = val.as_bytes().cloned(),
            Some(-3) => y = val.as_bytes().cloned(),
            _ => return Err("unexpected COSE key parameter".into()),
        }
    }
    if kty != Some(2) || alg != Some(-7) || crv != Some(1) {
        return Err("COSE key must be EC2 / ES256 / P-256".into());
    }
    let (x, y) = (x.ok_or("COSE x missing")?, y.ok_or("COSE y missing")?);
    if x.len() != 32 || y.len() != 32 {
        return Err("COSE coordinates must be 32 bytes".into());
    }
    let pt = EncodedPoint::from_affine_coordinates(x.as_slice().into(), y.as_slice().into(), false);
    VerifyingKey::from_encoded_point(&pt).map_err(|_| "COSE point not on curve".into())
}

/// Parse authenticator data (with attested credential data when AT is set).
pub fn parse_auth_data(ad: &[u8]) -> Result<AuthData, String> {
    if ad.len() < 37 {
        return Err("authenticator data too short".into());
    }
    let rp_id_hash: [u8; 32] = ad[..32].try_into().expect("32 bytes");
    let flags = ad[32];
    let sign_count = u32::from_be_bytes(ad[33..37].try_into().expect("4 bytes"));
    let mut rest = &ad[37..];
    let (mut aaguid, mut credential_id, mut public_key) = (None, None, None);
    if flags & FLAG_AT != 0 {
        if rest.len() < 18 {
            return Err("attested credential data too short".into());
        }
        aaguid = Some(rest[..16].try_into().expect("16 bytes"));
        let n = u16::from_be_bytes([rest[16], rest[17]]) as usize;
        if n == 0 || n > MAX_CREDENTIAL_ID || rest.len() < 18 + n {
            return Err("bad credential id length".into());
        }
        credential_id = Some(rest[18..18 + n].to_vec());
        let (key, after) = cbor_prefix(&rest[18 + n..])?;
        public_key = Some(parse_cose_key(&key)?);
        rest = after;
    }
    if flags & FLAG_ED != 0 {
        let (ext, after) = cbor_prefix(rest)?;
        if ext.as_map().is_none() {
            return Err("extensions are not a map".into());
        }
        rest = after;
    }
    if !rest.is_empty() {
        return Err("trailing bytes in authenticator data".into());
    }
    Ok(AuthData {
        rp_id_hash,
        flags,
        sign_count,
        aaguid,
        credential_id,
        public_key,
    })
}

/// Parsed and checked `clientDataJSON`.
fn check_client_data(
    policy: &WebAuthnPolicy,
    cdj: &[u8],
    typ: &str,
    challenge: &[u8],
) -> Result<(), BavError> {
    if cdj.len() > MAX_CLIENT_DATA {
        return Err(malformed("clientDataJSON too large"));
    }
    let v: Value =
        serde_json::from_slice(cdj).map_err(|_| malformed("clientDataJSON is not JSON"))?;
    let s = |k: &str| v.get(k).and_then(Value::as_str);
    let mismatch = |d: &str| BavError::new(Code::AssertionPayloadMismatch, d.to_string());
    if s("type") != Some(typ) {
        return Err(mismatch("clientData type mismatch"));
    }
    if s("challenge") != Some(b64url_encode(challenge).as_str()) {
        return Err(mismatch("clientData challenge is not b64url(digest)"));
    }
    match s("origin") {
        Some(o) if policy.origins.iter().any(|a| a == o) => {}
        _ => return Err(mismatch("origin not allow-listed")),
    }
    if v.get("crossOrigin").and_then(Value::as_bool) == Some(true) {
        return Err(mismatch("cross-origin ceremony"));
    }
    if v.get("topOrigin").is_some() {
        return Err(mismatch("embedded (topOrigin) ceremony"));
    }
    Ok(())
}

/// Step 8 for WebAuthn assertions (INV-8). Returns the authenticator's
/// signCount; the caller verifies the signature and compares the counter.
pub fn check_assertion(
    policy: &WebAuthnPolicy,
    authenticator_data: &[u8],
    client_data_json: &[u8],
    digest: &[u8; 32],
) -> BavResult<u32> {
    check_client_data(policy, client_data_json, "webauthn.get", digest)?;
    let ad = parse_auth_data(authenticator_data).map_err(|e| malformed(&e))?;
    if ad.flags & FLAG_AT != 0 {
        return Err(malformed("assertion carries attested credential data"));
    }
    if ad.rp_id_hash != sha256(policy.rp_id.as_bytes()) {
        return Err(BavError::new(
            Code::AssertionPayloadMismatch,
            "rpIdHash mismatch",
        ));
    }
    if ad.flags & FLAG_UP == 0 {
        return Err(BavError::new(
            Code::AssertionUvMissing,
            "user presence flag not set",
        ));
    }
    if ad.flags & FLAG_UV == 0 {
        return Err(BavError::new(
            Code::AssertionUvMissing,
            "user verification flag not set",
        ));
    }
    if ad.flags & (FLAG_BE | FLAG_BS) != 0 && !policy.dev_allow_synced {
        // BE is fixed at creation; a credential registered BE=0 never reports it.
        return Err(reject(
            "credential reports backup eligibility (synced keys are refused)",
        ));
    }
    Ok(ad.sign_count)
}

fn map_get<'a>(m: &'a [(Cbor, Cbor)], key: &str) -> Option<&'a Cbor> {
    m.iter()
        .find(|(k, _)| k.as_text() == Some(key))
        .map(|(_, v)| v)
}

/// Verify a `packed` attestation statement. Returns the trust root label
/// and strength.
fn verify_packed(
    app: &App,
    stmt: &[(Cbor, Cbor)],
    signed: &[u8],
    cred_key: &VerifyingKey,
    aaguid: &[u8; 16],
    mode: AaguidAttestation,
) -> BavResult<(String, String)> {
    for (k, _) in stmt {
        match k.as_text() {
            Some("alg") | Some("sig") | Some("x5c") => {}
            _ => return Err(reject("unexpected attStmt member (ECDAA/unknown)")),
        }
    }
    if map_get(stmt, "alg").and_then(cbor_int) != Some(-7) {
        return Err(reject("packed attestation alg must be ES256"));
    }
    let sig_der = map_get(stmt, "sig")
        .and_then(Cbor::as_bytes)
        .ok_or_else(|| reject("packed attestation signature missing"))?;
    match map_get(stmt, "x5c") {
        Some(x) => {
            let certs: Vec<Vec<u8>> = x
                .as_array()
                .ok_or_else(|| reject("x5c is not an array"))?
                .iter()
                .map(|c| {
                    c.as_bytes()
                        .cloned()
                        .ok_or_else(|| reject("x5c entry is not bytes"))
                })
                .collect::<BavResult<_>>()?;
            if certs.is_empty() || certs.len() > chain::MAX_CHAIN_LEN {
                return Err(reject("x5c length out of bounds"));
            }
            let leaf = &certs[0];
            let spki = chain::leaf_spki(leaf).map_err(reject)?;
            let ak = sig::public_key_from_spki(&spki)
                .map_err(|_| reject("attestation key is not P-256"))?;
            sig::verify_message_normalizing(&ak, signed, sig_der)
                .map_err(|_| reject("attestation signature does not verify"))?;
            let (version, ous) = chain::leaf_subject_ou(leaf).map_err(reject)?;
            if version != 3 || !ous.iter().any(|o| o == "Authenticator Attestation") {
                return Err(reject(
                    "packed attestation certificate requirements not met",
                ));
            }
            match chain::leaf_extension(leaf, OID_FIDO_AAGUID).map_err(reject)? {
                Some(v) => {
                    if parse_der_octet_string(&v) != Some(aaguid.as_slice()) {
                        return Err(reject("certificate AAGUID differs from authenticator data"));
                    }
                }
                None if mode == AaguidAttestation::Anchored => {
                    return Err(reject("attestation certificate lacks the AAGUID extension"))
                }
                None => {}
            }
            let roots = app.trust.roots_for("webauthn");
            match chain::validate(&certs, &roots, app.clock.now_ms().div_euclid(1000)) {
                Ok(r) => Ok((r.label.clone(), r.strength.clone())),
                Err(_) if mode == AaguidAttestation::Unanchored => {
                    Ok(("unanchored-dev-aaguid".into(), STRENGTH_DEV.into()))
                }
                Err(e) => Err(reject(e)),
            }
        }
        None => {
            if mode != AaguidAttestation::Unanchored {
                return Err(reject("self attestation not accepted for this AAGUID"));
            }
            sig::verify_message_normalizing(cred_key, signed, sig_der)
                .map_err(|_| reject("self attestation signature does not verify"))?;
            Ok(("unanchored-dev-aaguid".into(), STRENGTH_DEV.into()))
        }
    }
}

impl App {
    /// Verify a WebAuthn registration for enrollment (credential `PENDING`).
    pub fn verify_webauthn_enrollment(
        &self,
        req: &WebAuthnEnrollmentRequest,
    ) -> BavResult<EnrollmentVerified> {
        let r = self.verify_webauthn_inner(req);
        self.audit_enrollment("webauthn", req.onboarding_id.as_deref(), &r);
        r
    }

    fn verify_webauthn_inner(
        &self,
        req: &WebAuthnEnrollmentRequest,
    ) -> BavResult<EnrollmentVerified> {
        let b = &req.binding;
        b.validate().map_err(BavError::from)?;
        self.consume_enrollment_challenge(
            &req.challenge_id,
            "webauthn",
            &b.dpop_jkt,
            &b.enrollment_challenge,
            req.onboarding_id.as_deref(),
        )?;
        let policy = &self.trust.webauthn;
        let to_reject = |e: BavError| reject(e.detail);
        let cdj = b64url_decode(&req.client_data_json).map_err(BavError::from)?;
        check_client_data(policy, &cdj, "webauthn.create", b.digest().as_bytes())
            .map_err(to_reject)?;
        let ao = b64url_decode(&req.attestation_object).map_err(BavError::from)?;
        if ao.len() > MAX_ATTESTATION_OBJECT {
            return Err(reject("attestation object too large"));
        }
        let (obj, rest) = cbor_prefix(&ao).map_err(reject)?;
        if !rest.is_empty() {
            return Err(reject("trailing bytes after attestation object"));
        }
        let m = obj
            .as_map()
            .ok_or_else(|| reject("attestation object is not a map"))?;
        let fmt = map_get(m, "fmt")
            .and_then(Cbor::as_text)
            .ok_or_else(|| reject("fmt missing"))?;
        let stmt = map_get(m, "attStmt")
            .and_then(Cbor::as_map)
            .ok_or_else(|| reject("attStmt missing"))?;
        let ad_bytes = map_get(m, "authData")
            .and_then(Cbor::as_bytes)
            .ok_or_else(|| reject("authData missing"))?;
        let ad = parse_auth_data(ad_bytes).map_err(reject)?;
        if ad.rp_id_hash != sha256(policy.rp_id.as_bytes()) {
            return Err(reject("rpIdHash mismatch"));
        }
        if ad.flags & FLAG_UP == 0 || ad.flags & FLAG_UV == 0 {
            return Err(reject("registration without user verification"));
        }
        let synced = ad.flags & (FLAG_BE | FLAG_BS) != 0;
        if synced && !(policy.dev_allow_synced && self.config.env.is_dev_or_test()) {
            return Err(reject("backup-eligible (synced) credential refused"));
        }
        let (Some(aaguid), Some(cred_id), Some(key)) =
            (ad.aaguid, ad.credential_id.clone(), ad.public_key)
        else {
            return Err(reject("attested credential data missing"));
        };
        if b64url_decode(&req.credential_id).ok().as_deref() != Some(cred_id.as_slice()) {
            return Err(reject("credential id differs from authenticator data"));
        }
        let signed = [ad_bytes.as_slice(), &sha256(&cdj)].concat();
        let entry = policy.aaguid(&aaguid);
        let (root_label, strength) = match (entry, fmt) {
            (Some(e), "packed") => {
                verify_packed(self, stmt, &signed, &key, &aaguid, e.attestation)?
            }
            // Dev-only policy for real platform authenticators on localhost
            // (production loader refuses the flag).
            _ if policy.dev_platform_authenticators && self.config.env.is_dev_or_test() => {
                if !DEV_PLATFORM_FORMATS.contains(&fmt) {
                    return Err(reject(format!("attestation format {fmt:?} refused")));
                }
                ("dev-platform-authenticator".into(), STRENGTH_DEV.into())
            }
            (None, _) => return Err(reject("authenticator AAGUID not on the allow-list")),
            _ => return Err(reject(format!("attestation format {fmt:?} refused"))),
        };
        let aaguid_label = uuid::Uuid::from_bytes(aaguid).hyphenated().to_string();
        let spki = sig::public_key_to_spki(&key);
        let xsig = b64url_decode(&req.identity_xsig)
            .map_err(|_| reject("bad identity counter-signature"))?;
        b.verify_e2ee(&spki, &xsig)
            .map_err(|e| reject(format!("E2EE binding does not verify: {}", e.api_code())))?;
        let mut out = EnrollmentVerified {
            kind: "WEBAUTHN".into(),
            platform: "webauthn".into(),
            key_security_level: "PLATFORM_AUTHENTICATOR".into(),
            public_key_cose: b64url_encode(&cose::encode_p256(&key)),
            public_key_spki: b64url_encode(&spki),
            attestation_format: format!("webauthn-{fmt}"),
            attestation_strength: strength,
            attestation_verified: true,
            backup_eligible: synced,
            biometric_bound: false,
            // UV on a platform authenticator may be a device PIN (D-15).
            uv_biometric_assured: false,
            aaguid: Some(aaguid_label),
            webauthn_cred_id: Some(b64url_encode(&cred_id)),
            sign_count: ad.sign_count,
            app_attest_counter: None,
            identity_key: b.e2ee.identity_key.clone(),
            identity_xsig: req.identity_xsig.clone(),
            dpop_jkt: b.dpop_jkt.clone(),
            onboarding_id: req.onboarding_id.clone(),
            trust_root: root_label,
            verified_at: self.clock.now_ms(),
            receipt: String::new(),
        };
        self.sign_enrollment(&mut out)?;
        Ok(out)
    }
}
