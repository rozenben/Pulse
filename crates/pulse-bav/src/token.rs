//! 5-second verification tokens (§4.6 defense in depth, INV-42).
//!
//! ```text
//! token  = b64url(claims) "." b64url(sig)
//! claims = JCS({"v":1,"aud":caller,"assertion_id","digest","user_id","device_id",
//!               "credential_id","action_type","batch_size","iat_ms","exp_ms"})
//! sig    = ECDSA-P256(bav-vtoken key, prehash = SHA-256("PULSE-BAV-VT-v1" ‖ 0x00 ‖ claims)), DER
//! ```
//!
//! Write services (Go `bavclient`) accept a BAV result only as such a token,
//! verified against the published `bav-vtoken` public key, unexpired, and
//! bound to the digest the service itself recomputed.

use p256::ecdsa::{SigningKey, VerifyingKey};
use pulse_core::digest::domain_digest;
use pulse_core::encoding::{b64url_decode, b64url_encode};
use pulse_core::jcs;
use pulse_core::receipt::DOMAIN_VTOKEN;
use pulse_core::sig;
use serde::{Deserialize, Serialize};

/// Token claims.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claims {
    pub v: u32,
    pub aud: String,
    pub assertion_id: String,
    pub digest: String,
    pub user_id: String,
    pub device_id: String,
    pub credential_id: String,
    pub action_type: String,
    pub batch_size: u32,
    pub iat_ms: i64,
    pub exp_ms: i64,
}

/// Mint a token.
pub fn mint(sk: &SigningKey, claims: &Claims) -> String {
    let v = serde_json::to_value(claims).expect("claims serialize");
    let body = jcs::canonicalize(&v).expect("claims canonicalize");
    let d = domain_digest(DOMAIN_VTOKEN, &body);
    let s = sig::sign_prehash(sk, d.as_bytes());
    format!("{}.{}", b64url_encode(&body), b64url_encode(&s))
}

/// Verify a token's signature and expiry (`now_ms < exp_ms`); returns claims.
/// Binding to the expected digest is the caller's check.
pub fn verify(vk: &VerifyingKey, token: &str, now_ms: i64) -> Result<Claims, String> {
    let (b, s) = token.split_once('.').ok_or("token: malformed")?;
    let body = b64url_decode(b).map_err(|_| "token: bad body")?;
    let der = b64url_decode(s).map_err(|_| "token: bad signature encoding")?;
    let d = domain_digest(DOMAIN_VTOKEN, &body);
    sig::verify_prehash_low_s(vk, d.as_bytes(), &der).map_err(|_| "token: bad signature")?;
    let claims: Claims = serde_json::from_slice(&body).map_err(|_| "token: bad claims")?;
    if claims.v != 1 {
        return Err("token: bad version".into());
    }
    if now_ms >= claims.exp_ms || claims.iat_ms > now_ms + 1_000 {
        return Err("token: expired".into());
    }
    Ok(claims)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    #[test]
    fn mint_verify_expiry() {
        let sk = SigningKey::random(&mut OsRng);
        let c = Claims {
            v: 1,
            aud: "pulsed".into(),
            assertion_id: "aa_x".into(),
            digest: "sha256:00".into(),
            user_id: "u".into(),
            device_id: "d".into(),
            credential_id: "c".into(),
            action_type: "POST_CREATE".into(),
            batch_size: 1,
            iat_ms: 1_000,
            exp_ms: 6_000,
        };
        let t = mint(&sk, &c);
        assert_eq!(verify(sk.verifying_key(), &t, 5_999).unwrap(), c);
        assert!(verify(sk.verifying_key(), &t, 6_000).is_err());
        let other = SigningKey::random(&mut OsRng);
        assert!(verify(other.verifying_key(), &t, 2_000).is_err());
        let mut tampered = t.clone();
        tampered.replace_range(0..1, if t.starts_with('e') { "f" } else { "e" });
        assert!(verify(sk.verifying_key(), &tampered, 2_000).is_err());
    }
}
