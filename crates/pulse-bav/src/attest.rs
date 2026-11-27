//! Enrollment attestation (DESIGN §4.2, §4.3, §6.8; INV-13).
//!
//! The BAV issues a single-use 32-byte enrollment challenge (5 min TTL,
//! Redis `enr:{id}`, bound to the onboarding DPoP key and the platform) and
//! verifies the device's proof at `/devices/enrollment/verify`:
//!
//! 1. the challenge is consumed atomically (`GETDEL`, single use even when
//!    verification then fails) and must match the binding;
//! 2. the binding signature by the new ASK and the E2EE identity key's
//!    counter-signature verify (one biometric prompt, §6.8);
//! 3. the platform attestation chains to a root the active trust profile
//!    trusts for that platform, and its claims satisfy the policy: hardware
//!    key, biometric-only per-use auth, invalidated on biometric enrollment,
//!    verified boot, fresh patch level, the Pulse app.
//!
//! Every failure is `ATTESTATION_REJECTED` (or a challenge error); there is
//! no fallback that enrolls an unattested or software key.

use pulse_core::attestation::{
    app_attest_client_data_hash, app_attest_nonce, parse_der_octet_string, AndroidKeyDescription,
    AppAttestDescription, AttestationObject, AuthorizationList, SecurityLevel,
    APP_ATTEST_AAGUID_DEV, FORMAT_ANDROID_KEY_DEV, FORMAT_APP_ATTEST_DEV, OID_ANDROID_KEY_DEV_STR,
    OID_APP_ATTEST_DEV_STR,
};
use pulse_core::cose;
use pulse_core::digest::domain_digest;
use pulse_core::encoding::{b64url_decode, b64url_decode_fixed, b64url_encode, sha256};
use pulse_core::enrollment::{EnrollmentBinding, Platform};
use pulse_core::ids::IdKind;
use pulse_core::{jcs, sig};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::chain;
use crate::error::{BavError, BavResult, Code};
use crate::trust::TrustProfile;
use crate::App;

/// Enrollment challenge TTL: 5 minutes (digest §12).
pub const ENROLLMENT_CHALLENGE_TTL_MS: i64 = 300_000;
/// Domain of the BAV's enrollment receipt signature.
pub const DOMAIN_ENROLL_RECEIPT: &[u8] = b"PULSE-BAV-ENR-v1\x00";
/// Platforms an enrollment challenge can be bound to.
pub const PLATFORMS: [&str; 3] = ["android_keystore", "ios_se", "webauthn"];
/// Production App Attest AAGUID (`appattest` followed by seven zero bytes).
pub const APP_ATTEST_AAGUID_PROD: &[u8; 16] = b"appattest\0\0\0\0\0\0\0";

pub(crate) fn reject(detail: impl Into<String>) -> BavError {
    BavError::new(Code::AttestationRejected, detail)
}

/// `POST /internal/v1/enrollment/challenge`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentChallengeRequest {
    /// RFC 7638 thumbprint of the onboarding DPoP key.
    pub dpop_jkt: String,
    /// `android_keystore`, `ios_se` or `webauthn`.
    pub platform: String,
    #[serde(default)]
    pub onboarding_id: Option<String>,
}

/// An issued enrollment challenge.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnrollmentChallenge {
    pub challenge_id: String,
    /// b64url of 32 random bytes.
    pub challenge: String,
    pub platform: String,
    pub expires_at: i64,
}

/// Stored in Redis under `enr:{challenge_id}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct EnrollRecord {
    pub challenge: String,
    pub dpop_jkt: String,
    pub platform: String,
    pub onboarding_id: Option<String>,
    pub expires_at_ms: i64,
}

/// `POST /internal/v1/enrollment/verify` (native platforms).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeEnrollmentRequest {
    pub challenge_id: String,
    #[serde(default)]
    pub onboarding_id: Option<String>,
    pub binding: EnrollmentBinding,
    /// b64url DER ECDSA by the ASK over the binding digest.
    pub binding_signature: String,
    /// b64url Ed25519 by the E2EE identity key over the ASK SPKI.
    pub identity_xsig: String,
    pub attestation: AttestationObject,
}

/// A verified enrollment: exactly what the Auth service stores in
/// `credentials` (status `PENDING`; the BAV never activates anything).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnrollmentVerified {
    /// `ANDROID_KEYSTORE`, `IOS_SECURE_ENCLAVE` or `WEBAUTHN`.
    pub kind: String,
    pub platform: String,
    /// `STRONGBOX`, `TEE`, `SECURE_ENCLAVE` or `PLATFORM_AUTHENTICATOR`.
    pub key_security_level: String,
    /// b64url COSE_Key (ES256).
    pub public_key_cose: String,
    /// b64url SPKI DER.
    pub public_key_spki: String,
    pub attestation_format: String,
    pub attestation_strength: String,
    pub attestation_verified: bool,
    pub backup_eligible: bool,
    pub biometric_bound: bool,
    pub uv_biometric_assured: bool,
    pub aaguid: Option<String>,
    /// b64url WebAuthn credential id (WebAuthn only).
    pub webauthn_cred_id: Option<String>,
    pub sign_count: u32,
    pub app_attest_counter: Option<u32>,
    pub identity_key: String,
    pub identity_xsig: String,
    pub dpop_jkt: String,
    pub onboarding_id: Option<String>,
    pub trust_root: String,
    pub verified_at: i64,
    /// b64url ECDSA (BAV token key) over
    /// `SHA-256("PULSE-BAV-ENR-v1" ‖ 0x00 ‖ JCS(this object without receipt))`.
    pub receipt: String,
}

impl EnrollmentVerified {
    /// The receipt digest (also used by callers that verify the receipt).
    pub fn receipt_digest(&self) -> BavResult<[u8; 32]> {
        let mut v = serde_json::to_value(self).expect("serializes");
        v.as_object_mut().expect("object").remove("receipt");
        let c = jcs::canonicalize(&v).map_err(BavError::from)?;
        Ok(*domain_digest(DOMAIN_ENROLL_RECEIPT, &c).as_bytes())
    }
}

impl App {
    /// Issue an enrollment challenge (32 bytes, 5 min, single use).
    pub fn issue_enrollment_challenge(
        &self,
        req: &EnrollmentChallengeRequest,
    ) -> BavResult<EnrollmentChallenge> {
        if !PLATFORMS.contains(&req.platform.as_str()) {
            return Err(BavError::new(Code::AssertionMalformed, "unknown platform"));
        }
        b64url_decode_fixed::<32>(&req.dpop_jkt)
            .map_err(|_| BavError::new(Code::AssertionMalformed, "bad dpop_jkt"))?;
        let now = self.clock.now_ms();
        let mut raw = [0u8; 32];
        OsRng.fill_bytes(&mut raw);
        let mut rnd = [0u8; 10];
        OsRng.fill_bytes(&mut rnd);
        let id = pulse_core::ids::PulseId {
            kind: IdKind::Challenge,
            uuid: pulse_core::ids::uuid_v7(now as u64, rnd),
        }
        .to_wire();
        let rec = EnrollRecord {
            challenge: b64url_encode(&raw),
            dpop_jkt: req.dpop_jkt.clone(),
            platform: req.platform.clone(),
            onboarding_id: req.onboarding_id.clone(),
            expires_at_ms: now + ENROLLMENT_CHALLENGE_TTL_MS,
        };
        let json = serde_json::to_string(&rec).expect("record serializes");
        if !self
            .redis
            .set_px_nx(&format!("enr:{id}"), &json, ENROLLMENT_CHALLENGE_TTL_MS)?
        {
            return Err(BavError::unavailable("enrollment challenge id collision"));
        }
        Ok(EnrollmentChallenge {
            challenge_id: id,
            challenge: rec.challenge,
            platform: rec.platform,
            expires_at: rec.expires_at_ms,
        })
    }

    /// Consume an enrollment challenge and check its binding.
    pub(crate) fn consume_enrollment_challenge(
        &self,
        challenge_id: &str,
        platform: &str,
        dpop_jkt: &str,
        binding_challenge: &str,
        onboarding_id: Option<&str>,
    ) -> BavResult<[u8; 32]> {
        if challenge_id.len() > 64 {
            return Err(BavError::new(Code::AssertionMalformed, "bad challenge_id"));
        }
        let raw = self
            .redis
            .getdel(&format!("enr:{challenge_id}"))?
            .ok_or_else(|| {
                BavError::new(
                    Code::ChallengeUnknown,
                    "enrollment challenge unknown or used",
                )
            })?;
        let rec: EnrollRecord = serde_json::from_str(&raw)
            .map_err(|_| BavError::unavailable("corrupt enrollment challenge"))?;
        if self.clock.now_ms() > rec.expires_at_ms {
            return Err(BavError::new(
                Code::ChallengeExpired,
                "enrollment challenge expired",
            ));
        }
        if rec.platform != platform {
            return Err(reject("enrollment challenge bound to another platform"));
        }
        if rec.dpop_jkt != dpop_jkt {
            return Err(reject("enrollment challenge bound to another DPoP key"));
        }
        if rec.onboarding_id.is_some() && rec.onboarding_id.as_deref() != onboarding_id {
            return Err(reject(
                "enrollment challenge bound to another onboarding session",
            ));
        }
        if rec.challenge != binding_challenge {
            return Err(reject(
                "binding commits to a different enrollment challenge",
            ));
        }
        b64url_decode_fixed::<32>(&rec.challenge)
            .map_err(|_| BavError::unavailable("corrupt enrollment challenge"))
    }

    /// Verify a native (Android-key-like / App-Attest-like) enrollment.
    pub fn verify_native_enrollment(
        &self,
        req: &NativeEnrollmentRequest,
    ) -> BavResult<EnrollmentVerified> {
        let r = self.verify_native_inner(req);
        self.audit_enrollment(
            req.binding.platform.as_str(),
            req.onboarding_id.as_deref(),
            &r,
        );
        r
    }

    fn verify_native_inner(&self, req: &NativeEnrollmentRequest) -> BavResult<EnrollmentVerified> {
        let b = &req.binding;
        let challenge = self.consume_enrollment_challenge(
            &req.challenge_id,
            b.platform.as_str(),
            &b.dpop_jkt,
            &b.enrollment_challenge,
            req.onboarding_id.as_deref(),
        )?;
        // Binding: the ASK signed the challenge, E2EE keys and metadata; the
        // identity key counter-signed the ASK public key (§6.8).
        let bsig = b64url_decode(&req.binding_signature)
            .map_err(|_| reject("binding signature missing or undecodable"))?;
        let xsig = b64url_decode(&req.identity_xsig)
            .map_err(|_| reject("identity counter-signature missing or undecodable"))?;
        if bsig.is_empty() || xsig.is_empty() {
            return Err(reject("binding signature missing"));
        }
        b.verify(&bsig, &xsig)
            .map_err(|e| reject(format!("binding does not verify: {}", e.api_code())))?;
        let ask_spki = b64url_decode(&b.credential_public_key).map_err(BavError::from)?;
        let ask = sig::public_key_from_spki(&ask_spki).map_err(BavError::from)?;
        let now = self.clock.now_ms();
        let x5c = decode_x5c(&req.attestation.x5c)?;
        let (kind, level, root, counter) = match b.platform {
            Platform::AndroidKeystore => {
                let (level, root) = verify_android(
                    &self.trust,
                    &req.attestation,
                    &x5c,
                    &challenge,
                    &ask_spki,
                    now,
                )?;
                ("ANDROID_KEYSTORE", level, root, None)
            }
            Platform::IosSe => {
                let (root, counter) = verify_ios(
                    &self.trust,
                    &req.attestation,
                    &x5c,
                    &challenge,
                    &ask_spki,
                    now,
                )?;
                ("IOS_SECURE_ENCLAVE", "SECURE_ENCLAVE", root, Some(counter))
            }
        };
        let mut out = EnrollmentVerified {
            kind: kind.into(),
            platform: b.platform.as_str().into(),
            key_security_level: level.into(),
            public_key_cose: b64url_encode(&cose::encode_p256(&ask)),
            public_key_spki: b.credential_public_key.clone(),
            attestation_format: req.attestation.format.clone(),
            attestation_strength: root.1,
            attestation_verified: true,
            backup_eligible: false,
            biometric_bound: true,
            uv_biometric_assured: true,
            aaguid: None,
            webauthn_cred_id: None,
            sign_count: 0,
            app_attest_counter: counter,
            identity_key: b.e2ee.identity_key.clone(),
            identity_xsig: req.identity_xsig.clone(),
            dpop_jkt: b.dpop_jkt.clone(),
            onboarding_id: req.onboarding_id.clone(),
            trust_root: root.0,
            verified_at: now,
            receipt: String::new(),
        };
        self.sign_enrollment(&mut out)?;
        Ok(out)
    }

    /// Attach the enrollment receipt.
    pub(crate) fn sign_enrollment(&self, out: &mut EnrollmentVerified) -> BavResult<()> {
        let d = out.receipt_digest()?;
        out.receipt = b64url_encode(&sig::sign_prehash(&self.keys.vtoken, &d));
        Ok(())
    }

    /// Audit event (no keys, no attestation bytes: INV-43).
    pub(crate) fn audit_enrollment(
        &self,
        platform: &str,
        onboarding_id: Option<&str>,
        r: &BavResult<EnrollmentVerified>,
    ) {
        let (ev, data): (&str, Value) = match r {
            Ok(v) => (
                "enrollment.attested",
                json!({"platform": platform, "onboarding_id": onboarding_id,
                       "strength": v.attestation_strength, "trust_root": v.trust_root}),
            ),
            Err(e) => (
                "enrollment.rejected",
                json!({"platform": platform, "onboarding_id": onboarding_id,
                       "code": e.code.as_str(), "detail": e.detail}),
            ),
        };
        let _ = self.publish(crate::verify::STREAM_AUDIT, ev, None, data);
    }
}

/// Decode `x5c` (b64url DER, leaf first).
pub(crate) fn decode_x5c(x5c: &[String]) -> BavResult<Vec<Vec<u8>>> {
    if x5c.is_empty() || x5c.len() > chain::MAX_CHAIN_LEN {
        return Err(reject("attestation chain length out of bounds"));
    }
    x5c.iter()
        .map(|c| b64url_decode(c).map_err(|_| reject("undecodable certificate")))
        .collect()
}

/// `(label, strength)` of the trusted root a chain anchors to.
type RootRef = (String, String);

fn anchor(trust: &TrustProfile, purpose: &str, x5c: &[Vec<u8>], now_ms: i64) -> BavResult<RootRef> {
    let roots = trust.roots_for(purpose);
    let r = chain::validate(x5c, &roots, now_ms.div_euclid(1000)).map_err(reject)?;
    Ok((r.label.clone(), r.strength.clone()))
}

/// `(year, month)` (UTC) of a Unix time in milliseconds.
pub fn year_month(now_ms: i64) -> (i64, u32) {
    // Howard Hinnant's civil_from_days.
    let z = now_ms.div_euclid(86_400_000) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m)
}

/// Patch level `YYYYMM` at most `max_months` old (and not in the future).
fn patch_ok(level: u32, now_ms: i64, max_months: u32) -> bool {
    let (y, m) = year_month(now_ms);
    let (py, pm) = (i64::from(level / 100), level % 100);
    if !(1..=12).contains(&pm) {
        return false;
    }
    let age = (y * 12 + i64::from(m)) - (py * 12 + i64::from(pm));
    (0..=i64::from(max_months)).contains(&age)
}

/// Parse a dev attestation extension: DER OCTET STRING of strict JSON that
/// must already be in canonical (JCS) form.
fn ext_json<T: serde::de::DeserializeOwned>(leaf: &[u8], oid: &str) -> BavResult<T> {
    let v = chain::leaf_extension(leaf, oid)
        .map_err(reject)?
        .ok_or_else(|| reject("attestation extension missing"))?;
    let body =
        parse_der_octet_string(&v).ok_or_else(|| reject("attestation extension malformed"))?;
    let text = std::str::from_utf8(body).map_err(|_| reject("attestation extension not UTF-8"))?;
    let val =
        jcs::parse_strict(text).map_err(|_| reject("attestation extension not strict JSON"))?;
    let canon =
        jcs::canonicalize(&val).map_err(|_| reject("attestation extension not canonical"))?;
    if canon != body {
        return Err(reject("attestation extension not canonical"));
    }
    serde_json::from_value(val).map_err(|e| reject(format!("attestation extension: {e}")))
}

fn hw_level(l: SecurityLevel) -> Option<&'static str> {
    match l {
        SecurityLevel::StrongBox => Some("STRONGBOX"),
        SecurityLevel::TrustedEnvironment => Some("TEE"),
        SecurityLevel::Software => None,
    }
}

/// Authorization-list policy (§4.3 "Android"), on the hardware-enforced list.
fn check_auth_list(hw: &AuthorizationList, now_ms: i64, max_patch_months: u32) -> BavResult<()> {
    if hw.no_auth_required {
        return Err(reject(
            "key usable without user authentication (noAuthRequired)",
        ));
    }
    if !hw
        .user_auth_type
        .iter()
        .any(|t| t == "BIOMETRIC" || t == "FINGERPRINT")
    {
        return Err(reject("key not bound to biometric authentication"));
    }
    if hw
        .user_auth_type
        .iter()
        .any(|t| t != "BIOMETRIC" && t != "FINGERPRINT")
    {
        // Device credential (PIN/pattern/password) must not unlock the key (INV-12).
        return Err(reject("key also unlockable by device credential"));
    }
    if hw.auth_timeout.unwrap_or(0) != 0 {
        return Err(reject("authTimeout > 0: key not authorized per use"));
    }
    if hw.purpose != ["SIGN"] {
        return Err(reject("key purpose must be SIGN only"));
    }
    if hw.origin.as_deref() != Some("GENERATED") {
        return Err(reject("key not generated in secure hardware"));
    }
    if hw.algorithm.as_deref() != Some("EC") || hw.ec_curve.as_deref() != Some("P_256") {
        return Err(reject("key must be EC P-256"));
    }
    if !hw.invalidated_by_biometric_enrollment {
        return Err(reject("key not invalidated by biometric enrollment"));
    }
    if !hw.unlocked_device_required {
        return Err(reject("key usable on a locked device"));
    }
    match &hw.root_of_trust {
        Some(r) if r.verified_boot_state == "VERIFIED" && r.device_locked => {}
        _ => return Err(reject("verified boot state is not VERIFIED/locked")),
    }
    match hw.os_patch_level {
        Some(l) if patch_ok(l, now_ms, max_patch_months) => {}
        _ => return Err(reject("security patch level too old or missing")),
    }
    Ok(())
}

/// Android-key-like verification; returns `(key_security_level, root)`.
pub(crate) fn verify_android(
    trust: &TrustProfile,
    att: &AttestationObject,
    x5c: &[Vec<u8>],
    challenge: &[u8; 32],
    ask_spki: &[u8],
    now_ms: i64,
) -> BavResult<(&'static str, RootRef)> {
    if att.format != FORMAT_ANDROID_KEY_DEV || !trust.accept_dev_formats {
        return Err(reject(format!(
            "attestation format {:?} not accepted by profile {}",
            att.format, trust.name
        )));
    }
    if att.authenticator_data.is_some() || att.key_id.is_some() {
        return Err(reject(
            "unexpected App Attest fields in Android attestation",
        ));
    }
    let root = anchor(trust, "android", x5c, now_ms)?;
    let leaf = &x5c[0];
    if chain::leaf_spki(leaf).map_err(reject)? != ask_spki {
        return Err(reject("attested key is not the enrolled ASK"));
    }
    let d: AndroidKeyDescription = ext_json(leaf, OID_ANDROID_KEY_DEV_STR)?;
    let got =
        b64url_decode(&d.attestation_challenge).map_err(|_| reject("bad attestation challenge"))?;
    if got != challenge {
        return Err(reject("attestation challenge mismatch"));
    }
    let level = hw_level(d.attestation_security_level)
        .ok_or_else(|| reject("attestation security level is SOFTWARE"))?;
    if hw_level(d.keymaster_security_level) != Some(level) {
        return Err(reject("key is not in secure hardware"));
    }
    check_auth_list(
        &d.hardware_enforced,
        now_ms,
        trust.android.max_patch_age_months,
    )?;
    // The application id is software-enforced on real devices.
    let app = d
        .software_enforced
        .attestation_application_id
        .as_ref()
        .or(d.hardware_enforced.attestation_application_id.as_ref())
        .ok_or_else(|| reject("attestation application id missing"))?;
    if !trust.android.package_names.contains(&app.package_name) {
        return Err(reject("package name not allowed"));
    }
    if app.signature_digests.is_empty()
        || !app
            .signature_digests
            .iter()
            .all(|s| trust.android.signature_digests.contains(s))
    {
        return Err(reject("app signing certificate not allowed"));
    }
    Ok((level, root))
}

/// App-Attest-like verification; returns `(root, counter)`.
pub(crate) fn verify_ios(
    trust: &TrustProfile,
    att: &AttestationObject,
    x5c: &[Vec<u8>],
    challenge: &[u8; 32],
    ask_spki: &[u8],
    now_ms: i64,
) -> BavResult<(RootRef, u32)> {
    if att.format != FORMAT_APP_ATTEST_DEV || !trust.accept_dev_formats {
        return Err(reject(format!(
            "attestation format {:?} not accepted by profile {}",
            att.format, trust.name
        )));
    }
    let root = anchor(trust, "ios", x5c, now_ms)?;
    let leaf = &x5c[0];
    let aa_spki = chain::leaf_spki(leaf).map_err(reject)?;
    let key_id = sha256(&aa_spki);
    let claimed = att
        .key_id
        .as_deref()
        .ok_or_else(|| reject("key_id missing"))
        .and_then(|k| b64url_decode(k).map_err(|_| reject("bad key_id")))?;
    if claimed != key_id {
        return Err(reject("key_id is not the hash of the attested key"));
    }
    let ad = att
        .authenticator_data
        .as_deref()
        .ok_or_else(|| reject("authenticator data missing"))
        .and_then(|a| b64url_decode(a).map_err(|_| reject("bad authenticator data")))?;
    if ad.len() != 32 + 1 + 4 + 16 + 2 + 32 {
        return Err(reject("authenticator data has the wrong length"));
    }
    let (rp_hash, flags) = (&ad[..32], ad[32]);
    let counter = u32::from_be_bytes(ad[33..37].try_into().expect("4 bytes"));
    let aaguid: &[u8] = &ad[37..53];
    let cid_len = u16::from_be_bytes([ad[53], ad[54]]) as usize;
    if cid_len != 32 || ad[55..] != key_id {
        return Err(reject("authenticator data credential id mismatch"));
    }
    if flags & 0x40 == 0 {
        return Err(reject("attested credential data flag not set"));
    }
    let d: AppAttestDescription = ext_json(leaf, OID_APP_ATTEST_DEV_STR)?;
    if !trust.ios.app_ids.contains(&d.app_id) || rp_hash != sha256(d.app_id.as_bytes()) {
        return Err(reject("app id not allowed"));
    }
    if !trust.ios.environments.contains(&d.environment) {
        return Err(reject("App Attest environment not allowed"));
    }
    let want_aaguid: &[u8] = match d.environment.as_str() {
        "development" => APP_ATTEST_AAGUID_DEV,
        "production" => APP_ATTEST_AAGUID_PROD,
        _ => return Err(reject("unknown App Attest environment")),
    };
    if aaguid != want_aaguid {
        return Err(reject("App Attest AAGUID does not match the environment"));
    }
    if d.key_storage != "secure_enclave" {
        return Err(reject("key is not in the Secure Enclave"));
    }
    let cdh = app_attest_client_data_hash(challenge, ask_spki);
    let nonce = app_attest_nonce(&ad, &cdh);
    if b64url_decode(&d.nonce).ok().as_deref() != Some(nonce.as_slice()) {
        return Err(reject(
            "App Attest nonce mismatch (challenge or ASK binding)",
        ));
    }
    Ok((root, counter))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_dates() {
        assert_eq!(year_month(0), (1970, 1));
        assert_eq!(year_month(1_767_225_600_000), (2026, 1)); // 2026-01-01
        assert_eq!(year_month(1_709_164_800_000), (2024, 2)); // 2024-02-29
    }

    #[test]
    fn patch_window() {
        let now = 1_767_225_600_000; // 2026-01
        assert!(patch_ok(202601, now, 12));
        assert!(patch_ok(202501, now, 12));
        assert!(!patch_ok(202412, now, 12));
        assert!(!patch_ok(202602, now, 12));
        assert!(!patch_ok(202513, now, 12));
    }
}
