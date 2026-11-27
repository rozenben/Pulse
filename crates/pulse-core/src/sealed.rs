//! Sealed Content `C` and Key Capsules (§7.2, D-19).
//!
//! ```text
//! P       = kind(1) ‖ len(u32 BE) ‖ body ‖ 0x00… (deterministic bucket padding)
//! commit  = HMAC-SHA256(key = r, msg = P)
//! C       = 0x01 ‖ commit(32) ‖ iv(24) ‖ XChaCha20-Poly1305(K_c, iv, P ‖ r,
//!                    aad = commit ‖ len8(conversation_id) ‖ len8(sender_credential_id))
//! content_hash = SHA-256(C)
//! capsule = { K_c, content_hash }
//! ```
//!
//! IDs enter the AAD as their wire-form UTF-8 strings, each prefixed by a
//! one-byte length. Every input that would be random in production
//! (`K_c`, `r`, `iv`) can be supplied explicitly so the evidence tuple
//! (§17.9) rebuilds `C` byte-for-byte.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use serde_json::{json, Value};
use sha2::Sha256;

use crate::encoding::{b64url_decode_fixed, b64url_encode, Sha256Hash};
use crate::error::{malformed, CoreError, Result};
use crate::ids::{IdKind, PulseId};
use crate::jcs;

/// `ver` byte of format-1 Sealed Content.
pub const SEALED_VERSION: u8 = 0x01;
/// XChaCha20 nonce length.
pub const IV_LEN: usize = 24;
/// Commitment length (HMAC-SHA256).
pub const COMMIT_LEN: usize = 32;
/// Commitment opening length.
pub const R_LEN: usize = 32;
/// Content key length.
pub const KEY_LEN: usize = 32;
/// Poly1305 tag length.
pub const TAG_LEN: usize = 16;
/// `ver ‖ commit ‖ iv`.
pub const HEADER_LEN: usize = 1 + COMMIT_LEN + IV_LEN;
/// Bytes before the body in `P` (kind + u32 length).
pub const P_PREFIX_LEN: usize = 5;
/// Smallest padding bucket.
pub const MIN_BUCKET: usize = 256;
/// Above this size buckets grow linearly in steps of this size.
pub const LINEAR_STEP: usize = 16 * 1024;
/// Largest accepted padded plaintext (media is never inline, §19.2).
pub const MAX_PADDED_LEN: usize = 1024 * 1024;
/// Grace messages: sealed content at most 4 KB (§5.6.1).
pub const GRACE_MAX_SEALED_LEN: usize = 4096;

/// What the plaintext body is. Recipients enforce "text only" for grace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyKind {
    /// UTF-8 text.
    Text = 0x01,
    /// Canonical JSON with media pointers, keys and blob digests (never bytes).
    Media = 0x02,
    /// E2EE control message (delete-for-everyone, message reaction, …).
    Control = 0x03,
}

impl BodyKind {
    fn from_byte(b: u8) -> Result<Self> {
        match b {
            0x01 => Ok(BodyKind::Text),
            0x02 => Ok(BodyKind::Media),
            0x03 => Ok(BodyKind::Control),
            _ => malformed(format!("unknown plaintext kind 0x{b:02x}")),
        }
    }
    /// Lower-case name used by the CLI and WASM.
    pub fn as_str(self) -> &'static str {
        match self {
            BodyKind::Text => "text",
            BodyKind::Media => "media",
            BodyKind::Control => "control",
        }
    }
    /// Parse a name.
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "text" => Ok(BodyKind::Text),
            "media" => Ok(BodyKind::Media),
            "control" => Ok(BodyKind::Control),
            _ => malformed(format!("unknown plaintext kind {s:?}")),
        }
    }
}

/// Padded length for an unpadded `P` of `n` bytes (prefix included):
/// powers of two from 256 B up to 16 KiB, then multiples of 16 KiB.
pub fn bucket_len(n: usize) -> usize {
    if n <= MIN_BUCKET {
        MIN_BUCKET
    } else if n <= LINEAR_STEP {
        n.next_power_of_two()
    } else {
        n.div_ceil(LINEAR_STEP) * LINEAR_STEP
    }
}

/// Build the deterministically padded plaintext `P`.
pub fn pad(kind: BodyKind, body: &[u8]) -> Result<Vec<u8>> {
    if kind == BodyKind::Text && std::str::from_utf8(body).is_err() {
        return malformed("text body is not UTF-8");
    }
    let n = P_PREFIX_LEN + body.len();
    let total = bucket_len(n);
    if total > MAX_PADDED_LEN {
        return malformed("plaintext too large");
    }
    let mut p = Vec::with_capacity(total);
    p.push(kind as u8);
    p.extend_from_slice(&(body.len() as u32).to_be_bytes());
    p.extend_from_slice(body);
    p.resize(total, 0);
    Ok(p)
}

/// Parse a padded `P`, rejecting anything non-canonical (wrong bucket,
/// non-zero padding, bad length or kind).
pub fn unpad(p: &[u8]) -> Result<(BodyKind, Vec<u8>)> {
    if p.len() < P_PREFIX_LEN {
        return malformed("padded plaintext too short");
    }
    let kind = BodyKind::from_byte(p[0])?;
    let len = u32::from_be_bytes([p[1], p[2], p[3], p[4]]) as usize;
    let end = P_PREFIX_LEN
        .checked_add(len)
        .filter(|e| *e <= p.len())
        .ok_or_else(|| CoreError::Malformed("plaintext length exceeds P".into()))?;
    if p.len() != bucket_len(end) {
        return malformed("plaintext padding is not canonical");
    }
    if p[end..].iter().any(|b| *b != 0) {
        return malformed("non-zero padding");
    }
    let body = p[P_PREFIX_LEN..end].to_vec();
    if kind == BodyKind::Text && std::str::from_utf8(&body).is_err() {
        return malformed("text body is not UTF-8");
    }
    Ok((kind, body))
}

/// `commit = HMAC-SHA256(key = r, msg = P)`.
pub fn commitment(r: &[u8; R_LEN], p: &[u8]) -> [u8; COMMIT_LEN] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(r).expect("any key length");
    mac.update(p);
    mac.finalize().into_bytes().into()
}

/// Constant-time commitment check.
pub fn commitment_matches(r: &[u8; R_LEN], p: &[u8], commit: &[u8; COMMIT_LEN]) -> bool {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(r).expect("any key length");
    mac.update(p);
    mac.verify_slice(commit).is_ok()
}

fn push_id(aad: &mut Vec<u8>, id: &str, kind: IdKind) -> Result<()> {
    PulseId::parse_kind(id, kind)?;
    let b = id.as_bytes();
    if b.len() > 255 {
        return malformed("id too long for AAD");
    }
    aad.push(b.len() as u8);
    aad.extend_from_slice(b);
    Ok(())
}

/// `aad = commit ‖ len8(conversation_id) ‖ conversation_id ‖ len8(cred) ‖ cred`.
pub fn aad(
    commit: &[u8; COMMIT_LEN],
    conversation_id: &str,
    sender_credential_id: &str,
) -> Result<Vec<u8>> {
    let mut a = Vec::with_capacity(COMMIT_LEN + 2 + 80);
    a.extend_from_slice(commit);
    push_id(&mut a, conversation_id, IdKind::Conversation)?;
    push_id(&mut a, sender_credential_id, IdKind::Credential)?;
    Ok(a)
}

/// Parsed plaintext header of `C`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub ver: u8,
    pub commit: [u8; COMMIT_LEN],
    pub iv: [u8; IV_LEN],
}

impl Header {
    /// Parse the header of `C` (does not authenticate anything).
    pub fn parse(c: &[u8]) -> Result<Self> {
        if c.len() < HEADER_LEN + R_LEN + TAG_LEN {
            return malformed("sealed content too short");
        }
        if c[0] != SEALED_VERSION {
            return malformed(format!("unsupported sealed content version {}", c[0]));
        }
        Ok(Header {
            ver: c[0],
            commit: c[1..1 + COMMIT_LEN].try_into().unwrap(),
            iv: c[1 + COMMIT_LEN..HEADER_LEN].try_into().unwrap(),
        })
    }
    /// `ver ‖ commit ‖ iv`.
    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[0] = self.ver;
        out[1..1 + COMMIT_LEN].copy_from_slice(&self.commit);
        out[1 + COMMIT_LEN..].copy_from_slice(&self.iv);
        out
    }
}

/// Secret inputs of a seal; random in production, explicit for rebuilds.
#[derive(Clone, PartialEq, Eq)]
pub struct SealSecrets {
    pub k_c: [u8; KEY_LEN],
    pub r: [u8; R_LEN],
    pub iv: [u8; IV_LEN],
}

impl std::fmt::Debug for SealSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SealSecrets{..}")
    }
}

impl SealSecrets {
    /// Fresh secrets from the OS RNG.
    pub fn random() -> Self {
        let mut s = SealSecrets {
            k_c: [0; KEY_LEN],
            r: [0; R_LEN],
            iv: [0; IV_LEN],
        };
        OsRng.fill_bytes(&mut s.k_c);
        OsRng.fill_bytes(&mut s.r);
        OsRng.fill_bytes(&mut s.iv);
        s
    }
}

/// Output of [`seal`].
#[derive(Debug, Clone)]
pub struct Sealed {
    pub c: Vec<u8>,
    pub header: Header,
    pub content_hash: Sha256Hash,
    pub secrets: SealSecrets,
}

impl Sealed {
    /// The capsule to encrypt per device after the signature exists.
    pub fn capsule(&self) -> Capsule {
        Capsule {
            k_c: self.secrets.k_c,
            content_hash: self.content_hash,
        }
    }
}

/// Seal an already padded `P` with explicit secrets (deterministic).
pub fn seal_with(
    p: &[u8],
    secrets: &SealSecrets,
    conversation_id: &str,
    sender_credential_id: &str,
) -> Result<Sealed> {
    unpad(p)?; // only canonical P may be sealed
    let commit = commitment(&secrets.r, p);
    let aad = aad(&commit, conversation_id, sender_credential_id)?;
    let mut msg = Vec::with_capacity(p.len() + R_LEN);
    msg.extend_from_slice(p);
    msg.extend_from_slice(&secrets.r);
    let ct = XChaCha20Poly1305::new((&secrets.k_c).into())
        .encrypt(
            &XNonce::from(secrets.iv),
            Payload {
                msg: &msg,
                aad: &aad,
            },
        )
        .map_err(|_| CoreError::Malformed("AEAD encryption failed".into()))?;
    let header = Header {
        ver: SEALED_VERSION,
        commit,
        iv: secrets.iv,
    };
    let mut c = Vec::with_capacity(HEADER_LEN + ct.len());
    c.extend_from_slice(&header.to_bytes());
    c.extend_from_slice(&ct);
    Ok(Sealed {
        content_hash: Sha256Hash::of(&c),
        c,
        header,
        secrets: secrets.clone(),
    })
}

/// Seal with fresh random secrets.
pub fn seal(p: &[u8], conversation_id: &str, sender_credential_id: &str) -> Result<Sealed> {
    seal_with(
        p,
        &SealSecrets::random(),
        conversation_id,
        sender_credential_id,
    )
}

/// Result of [`open`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    /// Padded plaintext `P`.
    pub p: Vec<u8>,
    pub r: [u8; R_LEN],
    pub header: Header,
    pub kind: BodyKind,
    /// Unpadded body.
    pub body: Vec<u8>,
}

fn sealed_err<T>(m: &str) -> Result<T> {
    Err(CoreError::SealedInvalid(m.into()))
}

/// Open `C` with `K_c` (§7.3 check 2): authenticates the AEAD under the
/// conversation/credential AAD, checks `commit = HMAC-SHA256(r, P)` and that
/// `P` is canonically padded.
pub fn open(
    c: &[u8],
    k_c: &[u8; KEY_LEN],
    conversation_id: &str,
    sender_credential_id: &str,
) -> Result<Opened> {
    let header = Header::parse(c)?;
    let aad = aad(&header.commit, conversation_id, sender_credential_id)?;
    let pt = XChaCha20Poly1305::new(k_c.into())
        .decrypt(
            &XNonce::from(header.iv),
            Payload {
                msg: &c[HEADER_LEN..],
                aad: &aad,
            },
        )
        .or_else(|_| sealed_err("AEAD authentication failed"))?;
    if pt.len() < R_LEN {
        return sealed_err("plaintext shorter than opening");
    }
    let (p, r) = pt.split_at(pt.len() - R_LEN);
    let r: [u8; R_LEN] = r.try_into().unwrap();
    if !commitment_matches(&r, p, &header.commit) {
        return sealed_err("commitment mismatch");
    }
    let (kind, body) = unpad(p).map_err(|e| CoreError::SealedInvalid(e.to_string()))?;
    Ok(Opened {
        p: p.to_vec(),
        r,
        header,
        kind,
        body,
    })
}

/// Key Capsule `{K_c, content_hash}`, carried inside a ratchet/MLS message.
#[derive(Clone, PartialEq, Eq)]
pub struct Capsule {
    pub k_c: [u8; KEY_LEN],
    pub content_hash: Sha256Hash,
}

impl std::fmt::Debug for Capsule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Capsule{{content_hash: {}}}",
            self.content_hash.to_wire()
        )
    }
}

impl Capsule {
    /// JSON form `{"v":1,"k_c":b64url,"content_hash":"sha256:…"}`.
    pub fn to_value(&self) -> Value {
        json!({"v": 1, "k_c": b64url_encode(&self.k_c), "content_hash": self.content_hash.to_wire()})
    }
    /// Canonical (JCS) bytes, the plaintext handed to the ratchet.
    pub fn to_bytes(&self) -> Vec<u8> {
        jcs::canonicalize(&self.to_value()).expect("capsule canonicalizes")
    }
    /// Strictly parse capsule bytes.
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let s = std::str::from_utf8(b).or_else(|_| malformed("capsule not UTF-8"))?;
        let v = jcs::parse_strict(s)?;
        let o = v
            .as_object()
            .ok_or_else(|| CoreError::Malformed("capsule not an object".into()))?;
        if o.len() != 3 || o.get("v") != Some(&json!(1)) {
            return malformed("capsule has unexpected fields or version");
        }
        let k = o.get("k_c").and_then(Value::as_str);
        let h = o.get("content_hash").and_then(Value::as_str);
        match (k, h) {
            (Some(k), Some(h)) => Ok(Capsule {
                k_c: b64url_decode_fixed::<KEY_LEN>(k)?,
                content_hash: Sha256Hash::parse(h)?,
            }),
            _ => malformed("capsule missing k_c or content_hash"),
        }
    }
}
