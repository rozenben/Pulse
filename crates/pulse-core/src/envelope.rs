//! The Action Assertion wire envelope (§11.2 outer fields, D-1).
//!
//! ```json
//! { "version": 1, "format": "pulse-native-v1" | "webauthn",
//!   "credential_id": "…", "challenge_id": "…",
//!   "signed_payload": { … }, "signature": "…",
//!   "authenticator_data": "…", "client_data_json": "…" }
//! ```

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::encoding::b64url_decode;
use crate::error::{malformed, CoreError, Result};
use crate::jcs;
use crate::payload::{GracePayload, SignedPayload};

/// Envelope version.
pub const ENVELOPE_VERSION: u32 = 1;

/// Signature format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Format {
    /// Secure Enclave / Android Keystore ASK (and the device simulator).
    #[serde(rename = "pulse-native-v1")]
    Native,
    /// WebAuthn / FIDO2.
    #[serde(rename = "webauthn")]
    WebAuthn,
}

/// Raw envelope as transmitted.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub version: u32,
    pub format: Format,
    pub credential_id: String,
    pub challenge_id: String,
    pub signed_payload: Value,
    pub signature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticator_data: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_data_json: Option<String>,
}

/// A structurally valid envelope with its typed payload and decoded bytes.
#[derive(Debug, Clone)]
pub struct ParsedEnvelope {
    pub envelope: Envelope,
    pub payload: SignedPayload,
    pub signature: Vec<u8>,
    pub authenticator_data: Option<Vec<u8>>,
    pub client_data_json: Option<Vec<u8>>,
}

impl Envelope {
    /// Parse untrusted JSON strictly and validate.
    pub fn parse_json(json: &str) -> Result<ParsedEnvelope> {
        let v = jcs::parse_strict(json)?;
        let env: Envelope =
            serde_json::from_value(v).map_err(|e| CoreError::Malformed(e.to_string()))?;
        env.validate()
    }

    /// Validate the envelope and its payload. Outer ids must equal the signed
    /// ones; native assertions carry `seq` and no WebAuthn fields; WebAuthn
    /// assertions carry both WebAuthn fields and no `seq` (D-5).
    pub fn validate(self) -> Result<ParsedEnvelope> {
        if self.version != ENVELOPE_VERSION {
            return malformed(format!("unsupported envelope version {}", self.version));
        }
        let payload = SignedPayload::from_value(&self.signed_payload)?;
        let c = payload.common();
        if c.credential_id != self.credential_id {
            return malformed("envelope credential_id differs from signed payload");
        }
        if c.challenge_id != self.challenge_id {
            return malformed("envelope challenge_id differs from signed payload");
        }
        let signature = b64url_decode(&self.signature)?;
        let (ad, cdj) = match self.format {
            Format::Native => {
                if self.authenticator_data.is_some() || self.client_data_json.is_some() {
                    return malformed("native assertion must not carry WebAuthn fields");
                }
                if c.seq.is_none() {
                    return malformed("native assertion requires seq");
                }
                (None, None)
            }
            Format::WebAuthn => {
                if c.seq.is_some() {
                    return malformed("WebAuthn assertion must omit seq (signCount is used)");
                }
                let ad = self
                    .authenticator_data
                    .as_deref()
                    .ok_or_else(|| CoreError::Malformed("authenticator_data required".into()))?;
                let cdj = self
                    .client_data_json
                    .as_deref()
                    .ok_or_else(|| CoreError::Malformed("client_data_json required".into()))?;
                (Some(b64url_decode(ad)?), Some(b64url_decode(cdj)?))
            }
        };
        Ok(ParsedEnvelope {
            envelope: self,
            payload,
            signature,
            authenticator_data: ad,
            client_data_json: cdj,
        })
    }
}

/// Grace message envelope (WebSocket `message.send_grace`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraceEnvelope {
    pub version: u32,
    pub signed_payload: Value,
    pub signature: String,
}

impl GraceEnvelope {
    /// Parse untrusted JSON strictly and validate; returns the typed payload
    /// and the decoded signature.
    pub fn parse_json(json: &str) -> Result<(GracePayload, Vec<u8>)> {
        let v = jcs::parse_strict(json)?;
        let env: GraceEnvelope =
            serde_json::from_value(v).map_err(|e| CoreError::Malformed(e.to_string()))?;
        if env.version != ENVELOPE_VERSION {
            return malformed(format!("unsupported envelope version {}", env.version));
        }
        let p = GracePayload::from_value(&env.signed_payload)?;
        Ok((p, b64url_decode(&env.signature)?))
    }
}
