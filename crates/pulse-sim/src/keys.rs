//! Software keystore primitives. In the simulator every private key is held
//! in process memory and persisted in the (gitignored, 0600) state file; a
//! real device holds the ASK and GK in the Secure Enclave / StrongBox.

use std::fmt;

use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use pulse_core::encoding::{b64url_decode_fixed, b64url_encode, sha256};
use pulse_core::{jcs, sig};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::json;
use zeroize::Zeroize;

use crate::error::{Result, SimError};

/// 32 secret bytes, serialized as b64url and redacted in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret32(pub [u8; 32]);

impl Secret32 {
    pub fn random() -> Self {
        let mut b = [0u8; 32];
        OsRng.fill_bytes(&mut b);
        Secret32(b)
    }
}

impl Drop for Secret32 {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for Secret32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret32(<redacted>)")
    }
}

impl Serialize for Secret32 {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&b64url_encode(&self.0))
    }
}

impl<'de> Deserialize<'de> for Secret32 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        b64url_decode_fixed::<32>(&s)
            .map(Secret32)
            .map_err(serde::de::Error::custom)
    }
}

/// A P-256 key pair held as its secret scalar.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct P256Key(Secret32);

impl P256Key {
    pub fn generate() -> Self {
        let sk = SigningKey::random(&mut OsRng);
        let mut b = [0u8; 32];
        b.copy_from_slice(&sk.to_bytes());
        P256Key(Secret32(b))
    }

    pub fn signing_key(&self) -> Result<SigningKey> {
        SigningKey::from_bytes((&self.0 .0).into())
            .map_err(|e| SimError::State(format!("bad P-256 scalar: {e}")))
    }

    pub fn verifying_key(&self) -> Result<VerifyingKey> {
        Ok(*self.signing_key()?.verifying_key())
    }

    /// SubjectPublicKeyInfo DER.
    pub fn spki(&self) -> Result<Vec<u8>> {
        Ok(sig::public_key_to_spki(&self.verifying_key()?))
    }

    /// Sign a 32-byte digest as the ECDSA message hash (low-S DER).
    pub fn sign_prehash(&self, digest: &[u8; 32]) -> Result<Vec<u8>> {
        Ok(sig::sign_prehash(&self.signing_key()?, digest))
    }

    /// Public JWK (RFC 7517) members.
    pub fn jwk(&self) -> Result<serde_json::Value> {
        let vk = self.verifying_key()?;
        let pt = vk.to_encoded_point(false);
        Ok(json!({
            "crv": "P-256",
            "kty": "EC",
            "x": b64url_encode(pt.x().expect("uncompressed")),
            "y": b64url_encode(pt.y().expect("uncompressed")),
        }))
    }

    /// RFC 7638 JWK thumbprint, b64url.
    pub fn jwk_thumbprint(&self) -> Result<String> {
        let canon = jcs::canonicalize(&self.jwk()?)?;
        Ok(b64url_encode(&sha256(&canon)))
    }
}

/// An Ed25519 key (E2EE identity, MLS signature key).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct Ed25519Key(Secret32);

impl Ed25519Key {
    pub fn generate() -> Self {
        Ed25519Key(Secret32::random())
    }
    fn key(&self) -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&self.0 .0)
    }
    pub fn public(&self) -> [u8; 32] {
        self.key().verifying_key().to_bytes()
    }
    pub(crate) fn seed(&self) -> [u8; 32] {
        self.0 .0
    }
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        use ed25519_dalek::Signer as _;
        self.key().sign(msg).to_bytes().to_vec()
    }
}

/// An X25519 static key (signed prekey).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct X25519Key(Secret32);

impl X25519Key {
    pub fn generate() -> Self {
        X25519Key(Secret32::random())
    }
    pub fn public(&self) -> [u8; 32] {
        let s = x25519_dalek::StaticSecret::from(self.0 .0);
        x25519_dalek::PublicKey::from(&s).to_bytes()
    }
    pub(crate) fn secret(&self) -> [u8; 32] {
        self.0 .0
    }
}

/// Build an RFC 9449 DPoP proof JWT signed by `key` (ES256).
pub fn dpop_proof(
    key: &P256Key,
    htm: &str,
    htu: &str,
    iat_s: i64,
    ath: Option<&str>,
    nonce: Option<&str>,
) -> Result<String> {
    let header = json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": key.jwk()?});
    let mut jti = [0u8; 16];
    OsRng.fill_bytes(&mut jti);
    let mut claims = json!({
        "htm": htm,
        "htu": htu,
        "iat": iat_s,
        "jti": b64url_encode(&jti),
    });
    if let Some(a) = ath {
        claims["ath"] = a.into();
    }
    if let Some(n) = nonce {
        claims["nonce"] = n.into();
    }
    let input = format!(
        "{}.{}",
        b64url_encode(&jcs::canonicalize(&header)?),
        b64url_encode(&jcs::canonicalize(&claims)?)
    );
    let s: Signature = key.signing_key()?.sign(input.as_bytes());
    Ok(format!("{input}.{}", b64url_encode(&s.to_bytes())))
}
