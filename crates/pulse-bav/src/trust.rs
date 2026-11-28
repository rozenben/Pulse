//! Attestation trust profiles (DESIGN §4.3, INV-13).
//!
//! Two profiles are compiled into the BAV from `config/trust/`:
//!
//! * `dev.json` — loaded only when `PULSE_ENV` is `dev` or `test`. Trusts the
//!   generated dev **test attestation root** (`<key dir>/test-attestation-root.crt`)
//!   and accepts the dev attestation formats of [`pulse_core::attestation`].
//! * `production.json` — loaded whenever `PULSE_ENV` is unset or
//!   `production`. Contains production root pins only. The loader refuses
//!   keystore-file roots, `DEV_TEST_ATTESTED` strength and dev formats in this
//!   profile, so no configuration mistake can make production trust the
//!   simulator.

use std::path::Path;

use serde::Deserialize;
use uuid::Uuid;

use crate::config::Env;

/// Embedded profile sources.
pub const DEV_PROFILE_JSON: &str = include_str!("../../../config/trust/dev.json");
pub const PRODUCTION_PROFILE_JSON: &str = include_str!("../../../config/trust/production.json");

/// `attestation_strength` values (credentials CHECK constraint).
pub const STRENGTH_DEV: &str = "DEV_TEST_ATTESTED";
pub const STRENGTH_ANDROID: &str = "ANDROID_KEY_ATTESTED";
pub const STRENGTH_IOS: &str = "IOS_APP_ATTESTED";
pub const STRENGTH_WEBAUTHN: &str = "WEBAUTHN_ATTESTED";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RootSpec {
    label: String,
    #[serde(default)]
    keystore_file: Option<String>,
    /// Lowercase hex SHA-256 of the root's SubjectPublicKeyInfo DER.
    #[serde(default)]
    spki_sha256: Option<String>,
    strength: String,
    purposes: Vec<String>,
}

/// Android policy (§4.3 "Android").
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AndroidPolicy {
    pub package_names: Vec<String>,
    /// b64url SHA-256 of the Pulse signing certificate(s).
    pub signature_digests: Vec<String>,
    pub max_patch_age_months: u32,
}

/// iOS policy (§4.3 "iOS").
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IosPolicy {
    pub app_ids: Vec<String>,
    /// App Attest environments accepted (`production`, `development`).
    pub environments: Vec<String>,
}

/// How strongly an allow-listed AAGUID must be attested.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AaguidAttestation {
    /// `packed` with an `x5c` chain to a trusted WebAuthn root.
    Anchored,
    /// `packed` (x5c or self) whose signature verifies, without a trusted
    /// anchor. Dev only (Chromium's virtual authenticator); refused in the
    /// production profile.
    Unanchored,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AaguidEntry {
    pub aaguid: Uuid,
    pub name: String,
    pub attestation: AaguidAttestation,
}

/// WebAuthn relying-party policy (§4.3 "Web", §4.6 step 8).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebAuthnPolicy {
    pub rp_id: String,
    pub origins: Vec<String>,
    pub allow_env_override: bool,
    pub aaguids: Vec<AaguidEntry>,
    /// Dev only: accept real platform authenticators (Touch ID, Windows
    /// Hello, Android) whose AAGUID is not allow-listed or whose attestation
    /// cannot be anchored (`none`, `apple`, `tpm`, ...). UV, UP, a P-256 key
    /// and BE = 0 are still required; the credential is labelled
    /// `DEV_TEST_ATTESTED` and `uv_biometric_assured = false`. Refused by the
    /// production profile loader.
    #[serde(default)]
    pub dev_platform_authenticators: bool,
    /// Dev only: also accept backup-eligible (synced) passkeys, which many
    /// consumer platforms now create by default (Windows Hello, iCloud
    /// Keychain, Google Password Manager). Production refuses synced keys
    /// (the key must stay on one device); this exists so a reviewer can
    /// enroll a laptop on localhost. The credential is recorded with
    /// `backup_eligible = true`. Refused by the production profile loader.
    #[serde(default)]
    pub dev_allow_synced: bool,
}

impl WebAuthnPolicy {
    pub fn aaguid(&self, a: &[u8; 16]) -> Option<&AaguidEntry> {
        self.aaguids.iter().find(|e| e.aaguid.as_bytes() == a)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileSpec {
    profile: String,
    #[serde(default, rename = "_comment")]
    _comment: Option<String>,
    accept_dev_formats: bool,
    roots: Vec<RootSpec>,
    android: AndroidPolicy,
    ios: IosPolicy,
    webauthn: WebAuthnPolicy,
}

/// How a root is anchored.
#[derive(Debug, Clone)]
pub enum Anchor {
    /// Full certificate (DER): the chain's last certificate must be issued
    /// by it.
    Cert(Vec<u8>),
    /// SPKI pin: the chain must end in a self-signed root with this SPKI hash.
    Pin([u8; 32]),
}

/// A trusted attestation root.
#[derive(Debug, Clone)]
pub struct TrustedRoot {
    pub label: String,
    pub anchor: Anchor,
    pub strength: String,
    pub purposes: Vec<String>,
}

impl TrustedRoot {
    pub fn allows(&self, purpose: &str) -> bool {
        self.purposes.iter().any(|p| p == purpose)
    }
}

/// A loaded trust profile.
#[derive(Debug, Clone)]
pub struct TrustProfile {
    pub name: String,
    pub accept_dev_formats: bool,
    pub roots: Vec<TrustedRoot>,
    pub android: AndroidPolicy,
    pub ios: IosPolicy,
    pub webauthn: WebAuthnPolicy,
}

/// Decode a PEM certificate (first CERTIFICATE block) to DER.
pub fn pem_cert_to_der(pem: &str) -> Result<Vec<u8>, String> {
    let (_, p) = x509_parser::pem::parse_x509_pem(pem.as_bytes())
        .map_err(|e| format!("bad certificate PEM: {e}"))?;
    if p.label != "CERTIFICATE" {
        return Err(format!("unexpected PEM label {}", p.label));
    }
    Ok(p.contents)
}

impl TrustProfile {
    /// Parse a profile. `production` enforces the production-only rules.
    pub fn parse(json: &str, key_dir: &Path, production: bool) -> Result<TrustProfile, String> {
        let spec: ProfileSpec =
            serde_json::from_str(json).map_err(|e| format!("trust profile: {e}"))?;
        if production {
            if spec.profile != "production" {
                return Err("production must load the production trust profile".into());
            }
            if spec.accept_dev_formats {
                return Err("production profile may not accept dev formats".into());
            }
            if spec.webauthn.allow_env_override {
                return Err("production profile may not allow RP overrides".into());
            }
            if spec.webauthn.dev_platform_authenticators {
                return Err("production profile may not accept dev platform authenticators".into());
            }
            if spec.webauthn.dev_allow_synced {
                return Err("production profile may not accept synced passkeys".into());
            }
            if spec
                .webauthn
                .aaguids
                .iter()
                .any(|a| a.attestation == AaguidAttestation::Unanchored)
            {
                return Err("production profile may not accept unanchored AAGUIDs".into());
            }
        }
        let mut roots = Vec::new();
        for r in spec.roots {
            if production && (r.keystore_file.is_some() || r.strength == STRENGTH_DEV) {
                return Err(format!(
                    "production profile may only pin production roots ({})",
                    r.label
                ));
            }
            if ![
                STRENGTH_DEV,
                STRENGTH_ANDROID,
                STRENGTH_IOS,
                STRENGTH_WEBAUTHN,
            ]
            .contains(&r.strength.as_str())
            {
                return Err(format!("{}: unknown strength {}", r.label, r.strength));
            }
            let anchor = match (r.keystore_file.as_deref(), r.spki_sha256.as_deref()) {
                (Some(f), None) => {
                    let path = key_dir.join(f);
                    match std::fs::read_to_string(&path) {
                        Ok(pem) => Anchor::Cert(pem_cert_to_der(&pem)?),
                        // A dev box without generated keys simply trusts
                        // nothing (fail closed) rather than refusing to start.
                        Err(_) => {
                            log::warn!("trust root {} missing: {}", r.label, path.display());
                            continue;
                        }
                    }
                }
                (None, Some(h)) => {
                    let b = hex::decode(h).map_err(|_| format!("{}: bad pin", r.label))?;
                    Anchor::Pin(
                        b.try_into()
                            .map_err(|_| format!("{}: pin is not 32 bytes", r.label))?,
                    )
                }
                _ => {
                    return Err(format!(
                        "{}: exactly one of keystore_file, spki_sha256",
                        r.label
                    ))
                }
            };
            roots.push(TrustedRoot {
                label: r.label,
                anchor,
                strength: r.strength,
                purposes: r.purposes,
            });
        }
        Ok(TrustProfile {
            name: spec.profile,
            accept_dev_formats: spec.accept_dev_formats,
            roots,
            android: spec.android,
            ios: spec.ios,
            webauthn: spec.webauthn,
        })
    }

    /// The profile for an environment. Production always gets the embedded
    /// production profile; `lookup` may override the WebAuthn RP ID and
    /// origins only where the profile allows it (dev/test).
    pub fn for_env(
        env: Env,
        key_dir: &Path,
        lookup: &dyn Fn(&str) -> Option<String>,
    ) -> Result<TrustProfile, String> {
        let mut p = if env.is_dev_or_test() {
            TrustProfile::parse(DEV_PROFILE_JSON, key_dir, false)?
        } else {
            TrustProfile::parse(PRODUCTION_PROFILE_JSON, key_dir, true)?
        };
        if p.webauthn.allow_env_override && env.is_dev_or_test() {
            if let Some(rp) = lookup("PULSE_WEBAUTHN_RP_ID").filter(|v| !v.is_empty()) {
                p.webauthn.rp_id = rp;
            }
            if lookup("PULSE_WEBAUTHN_DEV_PLATFORM").as_deref() == Some("1") {
                p.webauthn.dev_platform_authenticators = true;
            }
            if lookup("PULSE_WEBAUTHN_DEV_ALLOW_SYNCED").as_deref() == Some("1") {
                p.webauthn.dev_allow_synced = true;
            }
            if let Some(o) = lookup("PULSE_WEBAUTHN_ORIGINS").filter(|v| !v.is_empty()) {
                p.webauthn.origins = o.split(',').map(|s| s.trim().to_string()).collect();
            }
        }
        Ok(p)
    }

    /// Roots usable for `purpose` (`android`, `ios`, `webauthn`).
    pub fn roots_for(&self, purpose: &str) -> Vec<&TrustedRoot> {
        self.roots.iter().filter(|r| r.allows(purpose)).collect()
    }
}
