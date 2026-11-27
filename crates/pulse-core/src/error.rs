//! Error type shared by every module of the core crate.
//!
//! Variants map onto the stable API error codes of DESIGN §11 / digest §11 so
//! that the BAV can translate them without string matching.

use thiserror::Error;

/// Errors produced by canonicalization, payload validation and verification.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CoreError {
    /// Input is not valid (I-JSON) JSON, or contains duplicate member names.
    #[error("invalid JSON: {0}")]
    Json(String),
    /// Payload or envelope violates the schema (`400 ASSERTION_MALFORMED`).
    #[error("malformed: {0}")]
    Malformed(String),
    /// A prefixed identifier is not in canonical form.
    #[error("invalid identifier: {0}")]
    InvalidId(String),
    /// A `sha256:` hash string is not in canonical form.
    #[error("invalid hash: {0}")]
    InvalidHash(String),
    /// Base64url decoding failed or was non-canonical.
    #[error("invalid base64url: {0}")]
    InvalidBase64(String),
    /// Batch has an illegal item count, item type or grace object.
    #[error("invalid batch: {0}")]
    InvalidBatch(String),
    /// Public key could not be parsed.
    #[error("invalid public key: {0}")]
    InvalidPublicKey(String),
    /// Signature is not strict DER, is high-S where forbidden, or does not
    /// verify (`403 ASSERTION_SIGNATURE_INVALID`).
    #[error("signature invalid: {0}")]
    SignatureInvalid(String),
    /// Sealed Content failed to open: AEAD tag, commitment or binding (§7.3).
    #[error("sealed content invalid: {0}")]
    SealedInvalid(String),
    /// The device ledger failed verification (hash chain, signatures or
    /// trust rules, §6.7).
    #[error("ledger invalid: {0}")]
    LedgerInvalid(String),
    /// A prekey bundle failed client-side verification against the device
    /// ledger (identity key not ledgered or not cross-signing the ASK).
    #[error("prekey bundle invalid: {0}")]
    BundleInvalid(String),
    /// X3DH / Double Ratchet failure (bad message, replay, missing session).
    #[error("ratchet: {0}")]
    Ratchet(String),
}

impl CoreError {
    /// Stable API error code (digest §11) a caller should surface.
    pub fn api_code(&self) -> &'static str {
        match self {
            CoreError::SignatureInvalid(_) => "ASSERTION_SIGNATURE_INVALID",
            CoreError::InvalidPublicKey(_) => "ASSERTION_SIGNATURE_INVALID",
            CoreError::SealedInvalid(_) => "SEALED_CONTENT_INVALID",
            CoreError::LedgerInvalid(_) => "LEDGER_INVALID",
            CoreError::BundleInvalid(_) => "PREKEY_BUNDLE_INVALID",
            CoreError::Ratchet(_) => "RATCHET_INVALID",
            _ => "ASSERTION_MALFORMED",
        }
    }
}

/// Convenience result alias.
pub type Result<T> = std::result::Result<T, CoreError>;

pub(crate) fn malformed<T>(msg: impl Into<String>) -> Result<T> {
    Err(CoreError::Malformed(msg.into()))
}
