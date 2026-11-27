//! Evidence tuple (§17.9, D-26): everything a client keeps per message so
//! that `C` can be rebuilt byte-for-byte and the authorization re-verified
//! after the server has deleted the content (franking, backup import,
//! disputes).
//!
//! `{P, r, K_c, header(ver, commit, iv), assertion envelope, bav_receipt_sig}`
//! where the envelope is either an ASK envelope (§11.2) or a grace envelope.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::encoding::{b64url_decode, b64url_decode_fixed, b64url_encode, Sha256Hash};
use crate::error::{malformed, CoreError, Result};
use crate::jcs;
use crate::sealed::{self, Header, SealSecrets, Sealed, COMMIT_LEN, IV_LEN, KEY_LEN, R_LEN};

/// Wire/storage form of an evidence tuple (all binary as base64url).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceTuple {
    pub v: u32,
    /// Padded plaintext `P`.
    pub p: String,
    pub r: String,
    pub k_c: String,
    pub ver: u8,
    pub commit: String,
    pub iv: String,
    /// Full assertion envelope (ASK `Envelope` or `GraceEnvelope`) as received.
    pub assertion: Value,
    /// Item of a batch assertion this message is (offline outbox), if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_index: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bav_receipt_sig: Option<String>,
}

/// Binding fields extracted from the signed payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    pub conversation_id: String,
    pub sender_credential_id: String,
    pub content_hash: Sha256Hash,
}

fn s<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v.get(k)
        .and_then(Value::as_str)
        .ok_or_else(|| CoreError::Malformed(format!("assertion missing {k}")))
}

/// Extract `(target conversation, credential, content_hash)` from an envelope.
pub fn binding_of(envelope: &Value, batch_index: Option<u32>) -> Result<Binding> {
    let p = envelope
        .get("signed_payload")
        .ok_or_else(|| CoreError::Malformed("assertion missing signed_payload".into()))?;
    let item = match (p.get("actions"), batch_index) {
        (Some(a), Some(i)) => a
            .as_array()
            .and_then(|a| a.get(i as usize))
            .ok_or_else(|| CoreError::Malformed("batch_index out of range".into()))?,
        (None, None) => p,
        _ => return malformed("batch_index must be given exactly for batch assertions"),
    };
    let target = item
        .get("target")
        .ok_or_else(|| CoreError::Malformed("assertion missing target".into()))?;
    if s(target, "type")? != "conversation" {
        return malformed("assertion target is not a conversation");
    }
    Ok(Binding {
        conversation_id: s(target, "id")?.to_string(),
        sender_credential_id: s(p, "credential_id")?.to_string(),
        content_hash: Sha256Hash::parse(s(item, "content_hash")?)?,
    })
}

impl EvidenceTuple {
    /// Assemble from a seal and the assertion it was signed under.
    pub fn from_sealed(
        sealed: &Sealed,
        p: &[u8],
        assertion: Value,
        batch_index: Option<u32>,
        bav_receipt_sig: Option<String>,
    ) -> Self {
        EvidenceTuple {
            v: 1,
            p: b64url_encode(p),
            r: b64url_encode(&sealed.secrets.r),
            k_c: b64url_encode(&sealed.secrets.k_c),
            ver: sealed.header.ver,
            commit: b64url_encode(&sealed.header.commit),
            iv: b64url_encode(&sealed.header.iv),
            assertion,
            batch_index,
            bav_receipt_sig,
        }
    }

    /// Strict JSON parse.
    pub fn parse_json(json: &str) -> Result<Self> {
        let v = jcs::parse_strict(json)?;
        let t: EvidenceTuple =
            serde_json::from_value(v).map_err(|e| CoreError::Malformed(e.to_string()))?;
        if t.v != 1 {
            return malformed("unsupported evidence version");
        }
        Ok(t)
    }

    /// Header of `C` as recorded.
    pub fn header(&self) -> Result<Header> {
        Ok(Header {
            ver: self.ver,
            commit: b64url_decode_fixed::<COMMIT_LEN>(&self.commit)?,
            iv: b64url_decode_fixed::<IV_LEN>(&self.iv)?,
        })
    }

    /// Rebuild `C` from the tuple and check it is consistent with the recorded
    /// header and with the signed `content_hash` (§7.3 checks 1–2 offline).
    /// Returns `C` and its binding.
    pub fn rebuild(&self) -> Result<(Vec<u8>, Binding)> {
        let header = self.header()?;
        if header.ver != sealed::SEALED_VERSION {
            return malformed("unsupported sealed content version");
        }
        let p = b64url_decode(&self.p)?;
        let secrets = SealSecrets {
            k_c: b64url_decode_fixed::<KEY_LEN>(&self.k_c)?,
            r: b64url_decode_fixed::<R_LEN>(&self.r)?,
            iv: header.iv,
        };
        if !sealed::commitment_matches(&secrets.r, &p, &header.commit) {
            return Err(CoreError::SealedInvalid("commitment mismatch".into()));
        }
        let binding = binding_of(&self.assertion, self.batch_index)?;
        let rebuilt = sealed::seal_with(
            &p,
            &secrets,
            &binding.conversation_id,
            &binding.sender_credential_id,
        )?;
        if rebuilt.header != header {
            return Err(CoreError::SealedInvalid("header mismatch".into()));
        }
        if rebuilt.content_hash != binding.content_hash {
            return Err(CoreError::SealedInvalid(
                "rebuilt content_hash differs from the signed one".into(),
            ));
        }
        Ok((rebuilt.c, binding))
    }

    /// `evidence_id = SHA-256(assertion digest ‖ content_hash)` (§19.9).
    pub fn evidence_id(digest: &Sha256Hash, content_hash: &Sha256Hash) -> Sha256Hash {
        let mut b = Vec::with_capacity(64);
        b.extend_from_slice(digest.as_bytes());
        b.extend_from_slice(content_hash.as_bytes());
        Sha256Hash::of(&b)
    }
}
