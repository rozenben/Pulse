//! Software WebAuthn authenticator for tests (stands in for Chromium's CDP
//! virtual authenticator inside Rust/Go tests; DESIGN §4.2 "Web").
//!
//! It produces byte-exact WebAuthn registration and assertion responses:
//! authenticator data, `clientDataJSON`, a CBOR attestation object
//! (`packed` with an `x5c` chain under the dev test attestation root,
//! `packed` self attestation, or `none`) and ES256 signatures. Every flag
//! (UP, UV, BE, BS), the origin, the RP ID and the counter behaviour can be
//! set, so negative tests can model a PIN-only authenticator (UV = 0), a
//! synced passkey (BE = 1), a phishing origin or a cloned key.

use ciborium::value::Value as Cbor;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use pulse_core::attestation::der_octet_string;
use pulse_core::encoding::{b64url_encode, sha256};
use pulse_core::{cose, sig};
use rand_core::{OsRng, RngCore};
use rcgen::CustomExtension;
use serde_json::json;

use crate::attest::TestRoot;
use crate::error::{Result, SimError};

/// FIDO AAGUID certificate extension: 1.3.6.1.4.1.45724.1.1.4.
pub const OID_FIDO_AAGUID: &[u64] = &[1, 3, 6, 1, 4, 1, 45724, 1, 1, 4];
/// AAGUID of this software authenticator ("Pulse DEV soft authenticator").
pub const SOFT_AAGUID: [u8; 16] = *b"pulse-dev-softwa";

pub const FLAG_UP: u8 = 0x01;
pub const FLAG_UV: u8 = 0x04;
pub const FLAG_BE: u8 = 0x08;
pub const FLAG_BS: u8 = 0x10;
pub const FLAG_AT: u8 = 0x40;

/// How the registration is attested.
pub enum AttestationMode<'a> {
    /// `packed` with `x5c = [leaf, intermediate]` issued by `root`.
    PackedX5c(&'a TestRoot),
    /// `packed` self attestation (signed by the credential key).
    PackedSelf,
    /// `none`.
    None,
}

/// A registration response (`AuthenticatorAttestationResponse`).
#[derive(Debug, Clone)]
pub struct Registration {
    pub credential_id: Vec<u8>,
    pub attestation_object: Vec<u8>,
    pub client_data_json: Vec<u8>,
}

/// An assertion response (`AuthenticatorAssertionResponse`).
#[derive(Debug, Clone)]
pub struct AssertionResponse {
    pub authenticator_data: Vec<u8>,
    pub client_data_json: Vec<u8>,
    pub signature: Vec<u8>,
}

/// A software platform authenticator holding one credential.
pub struct SoftAuthenticator {
    key: SigningKey,
    pub credential_id: Vec<u8>,
    pub aaguid: [u8; 16],
    pub rp_id: String,
    pub origin: String,
    /// Report user verification (false models a presence-only/PIN-less path).
    pub uv: bool,
    pub up: bool,
    /// Backup eligibility / state (a synced passkey sets both).
    pub backup_eligible: bool,
    pub backup_state: bool,
    pub sign_count: u32,
    /// Counter increment per assertion (0 = authenticator without a counter).
    pub counter_step: u32,
}

impl SoftAuthenticator {
    pub fn new(rp_id: &str, origin: &str) -> Self {
        let mut id = vec![0u8; 32];
        OsRng.fill_bytes(&mut id);
        SoftAuthenticator {
            key: SigningKey::random(&mut OsRng),
            credential_id: id,
            aaguid: SOFT_AAGUID,
            rp_id: rp_id.into(),
            origin: origin.into(),
            uv: true,
            up: true,
            backup_eligible: false,
            backup_state: false,
            sign_count: 0,
            counter_step: 1,
        }
    }

    /// Credential public key as SPKI DER.
    pub fn public_key_spki(&self) -> Vec<u8> {
        sig::public_key_to_spki(self.key.verifying_key())
    }

    fn flags(&self, at: bool) -> u8 {
        let mut f = 0;
        if self.up {
            f |= FLAG_UP;
        }
        if self.uv {
            f |= FLAG_UV;
        }
        if self.backup_eligible {
            f |= FLAG_BE;
        }
        if self.backup_state {
            f |= FLAG_BS;
        }
        if at {
            f |= FLAG_AT;
        }
        f
    }

    fn client_data(&self, typ: &str, challenge: &[u8]) -> Vec<u8> {
        // Field order as browsers emit it; verifiers must not depend on it.
        json!({
            "type": typ,
            "challenge": b64url_encode(challenge),
            "origin": self.origin,
            "crossOrigin": false,
        })
        .to_string()
        .into_bytes()
    }

    /// `navigator.credentials.create` with `attestation: "direct"`.
    pub fn register(
        &mut self,
        challenge: &[u8],
        mode: AttestationMode<'_>,
    ) -> Result<Registration> {
        let mut ad = sha256(self.rp_id.as_bytes()).to_vec();
        ad.push(self.flags(true));
        ad.extend_from_slice(&self.sign_count.to_be_bytes());
        ad.extend_from_slice(&self.aaguid);
        ad.extend_from_slice(&(self.credential_id.len() as u16).to_be_bytes());
        ad.extend_from_slice(&self.credential_id);
        ad.extend_from_slice(&cose::encode_p256(self.key.verifying_key()));
        let cdj = self.client_data("webauthn.create", challenge);
        let signed = [ad.as_slice(), &sha256(&cdj)].concat();
        let (fmt, stmt) = match mode {
            AttestationMode::None => ("none", vec![]),
            AttestationMode::PackedSelf => {
                let s: Signature = self.key.sign(&signed);
                (
                    "packed",
                    vec![
                        (Cbor::Text("alg".into()), Cbor::Integer((-7).into())),
                        (
                            Cbor::Text("sig".into()),
                            Cbor::Bytes(s.to_der().as_bytes().to_vec()),
                        ),
                    ],
                )
            }
            AttestationMode::PackedX5c(root) => {
                let ak = SigningKey::random(&mut OsRng);
                let spki = sig::public_key_to_spki(ak.verifying_key());
                let mut ext = CustomExtension::from_oid_content(
                    OID_FIDO_AAGUID,
                    der_octet_string(&self.aaguid),
                );
                ext.set_criticality(false);
                let chain = root.issue_chain_with(
                    "Pulse DEV WebAuthn Attestation Intermediate",
                    "Pulse DEV Soft Authenticator",
                    Some("Authenticator Attestation"),
                    &spki,
                    vec![ext],
                )?;
                let s: Signature = ak.sign(&signed);
                (
                    "packed",
                    vec![
                        (Cbor::Text("alg".into()), Cbor::Integer((-7).into())),
                        (
                            Cbor::Text("sig".into()),
                            Cbor::Bytes(s.to_der().as_bytes().to_vec()),
                        ),
                        (
                            Cbor::Text("x5c".into()),
                            Cbor::Array(chain.into_iter().map(Cbor::Bytes).collect()),
                        ),
                    ],
                )
            }
        };
        let obj = Cbor::Map(vec![
            (Cbor::Text("fmt".into()), Cbor::Text(fmt.into())),
            (Cbor::Text("attStmt".into()), Cbor::Map(stmt)),
            (Cbor::Text("authData".into()), Cbor::Bytes(ad)),
        ]);
        let mut out = Vec::new();
        ciborium::ser::into_writer(&obj, &mut out)
            .map_err(|e| SimError::Attestation(e.to_string()))?;
        Ok(Registration {
            credential_id: self.credential_id.clone(),
            attestation_object: out,
            client_data_json: cdj,
        })
    }

    /// `navigator.credentials.get({challenge, userVerification: "required"})`.
    pub fn get(&mut self, challenge: &[u8]) -> AssertionResponse {
        self.sign_count = self.sign_count.wrapping_add(self.counter_step);
        let mut ad = sha256(self.rp_id.as_bytes()).to_vec();
        ad.push(self.flags(false));
        ad.extend_from_slice(&self.sign_count.to_be_bytes());
        let cdj = self.client_data("webauthn.get", challenge);
        self.sign_raw(ad, cdj)
    }

    /// Sign arbitrary authenticator data and client data (negative tests).
    pub fn sign_raw(
        &self,
        authenticator_data: Vec<u8>,
        client_data_json: Vec<u8>,
    ) -> AssertionResponse {
        let msg = [authenticator_data.as_slice(), &sha256(&client_data_json)].concat();
        let s: Signature = self.key.sign(&msg);
        AssertionResponse {
            authenticator_data,
            client_data_json,
            signature: s.to_der().as_bytes().to_vec(),
        }
    }
}
