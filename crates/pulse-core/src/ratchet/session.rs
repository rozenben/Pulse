//! Double Ratchet (Signal Double Ratchet spec, §3) with header-in-clear,
//! bounded skipped message keys and transactional decryption.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::encoding::{b64url_decode, b64url_encode};
use crate::error::{CoreError, Result};
use crate::jcs;

use super::bundle::PeerIdentity;
use super::x3dh::{Initiated, PrekeyHeader};
use super::{
    dh, hkdf, parse_x, ratchet_err, x25519_public, x_tag, Key32, INFO_MK, INFO_RK, MAX_SKIP,
    MAX_SKIPPED_TOTAL, RATCHET_VERSION,
};

/// Cleartext ratchet header (authenticated as AEAD associated data).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RatchetHeader {
    /// Sender's current ratchet public key, `x25519:…`.
    pub dh: String,
    /// Length of the sender's previous sending chain.
    pub pn: u32,
    /// Message number in the current sending chain.
    pub n: u32,
}

/// A ratchet message as carried in a capsule slot (`recipient_envelopes[]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RatchetMessage {
    pub v: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prekey: Option<PrekeyHeader>,
    pub header: RatchetHeader,
    /// b64url XChaCha20-Poly1305 ciphertext.
    pub ct: String,
}

impl RatchetMessage {
    /// Canonical (JCS) bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let v = serde_json::to_value(self).expect("ratchet message serializes");
        jcs::canonicalize(&v).expect("ratchet message canonicalizes")
    }

    /// Strictly parse untrusted bytes.
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let s = std::str::from_utf8(b).map_err(|_| CoreError::Ratchet("not UTF-8".into()))?;
        let v = jcs::parse_strict(s)?;
        let m: RatchetMessage =
            serde_json::from_value(v).map_err(|e| CoreError::Ratchet(e.to_string()))?;
        if m.v != RATCHET_VERSION {
            return ratchet_err(format!("unsupported ratchet version {}", m.v));
        }
        Ok(m)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Skipped {
    dh: String,
    n: u32,
    mk: Key32,
}

/// One Double Ratchet session with a peer credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    pub peer: PeerIdentity,
    /// b64url associated data from X3DH.
    ad: String,
    rk: Key32,
    dhs: Key32,
    dhr: Option<String>,
    cks: Option<Key32>,
    ckr: Option<Key32>,
    ns: u32,
    nr: u32,
    pn: u32,
    skipped: Vec<Skipped>,
    /// X3DH base key (`x25519:…`) identifying this session's handshake.
    pub base_key: String,
    /// Initiator only: re-sent until the first reply decrypts.
    pending_prekey: Option<PrekeyHeader>,
}

type HmacSha256 = Hmac<Sha256>;

fn kdf_rk(rk: &Key32, dh_out: &[u8; 32]) -> (Key32, Key32) {
    let mut out = [0u8; 64];
    hkdf(&rk.0, dh_out, INFO_RK, &mut out);
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    a.copy_from_slice(&out[..32]);
    b.copy_from_slice(&out[32..]);
    zeroize::Zeroize::zeroize(&mut out);
    (Key32(a), Key32(b))
}

fn kdf_ck(ck: &Key32) -> (Key32, Key32) {
    let step = |c: u8| {
        let mut m = <HmacSha256 as Mac>::new_from_slice(&ck.0).expect("HMAC takes any key");
        m.update(&[c]);
        let mut o = [0u8; 32];
        o.copy_from_slice(&m.finalize().into_bytes());
        Key32(o)
    };
    (step(0x01), step(0x02))
}

fn message_cipher(mk: &Key32) -> (XChaCha20Poly1305, [u8; 24]) {
    let mut out = [0u8; 56];
    hkdf(&[0u8; 32], &mk.0, INFO_MK, &mut out);
    let cipher = XChaCha20Poly1305::new_from_slice(&out[..32]).expect("32-byte key");
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&out[32..]);
    zeroize::Zeroize::zeroize(&mut out);
    (cipher, nonce)
}

fn header_aad(ad: &[u8], h: &RatchetHeader) -> Vec<u8> {
    let v = serde_json::to_value(h).expect("header serializes");
    let mut aad = ad.to_vec();
    aad.extend_from_slice(&jcs::canonicalize(&v).expect("header canonicalizes"));
    aad
}

impl Session {
    /// Alice: after X3DH, perform the first DH ratchet step against the
    /// responder's signed prekey.
    pub fn new_initiator(peer: PeerIdentity, x: Initiated) -> Result<Self> {
        let dhs = Key32::random();
        let (rk, cks) = kdf_rk(&x.sk, &dh(&dhs.0, &x.spk_pub)?);
        Ok(Session {
            peer,
            ad: b64url_encode(&x.ad),
            rk,
            dhs,
            dhr: Some(x_tag(&x.spk_pub)),
            cks: Some(cks),
            ckr: None,
            ns: 0,
            nr: 0,
            pn: 0,
            skipped: Vec::new(),
            base_key: x.header.ek.clone(),
            pending_prekey: Some(x.header),
        })
    }

    /// Bob: the signed prekey is the first ratchet key pair.
    pub fn new_responder(
        peer: PeerIdentity,
        sk: Key32,
        ad: Vec<u8>,
        spk_secret: &[u8; 32],
        header: &PrekeyHeader,
    ) -> Self {
        Session {
            peer,
            ad: b64url_encode(&ad),
            rk: sk,
            dhs: Key32(*spk_secret),
            dhr: None,
            cks: None,
            ckr: None,
            ns: 0,
            nr: 0,
            pn: 0,
            skipped: Vec::new(),
            base_key: header.ek.clone(),
            pending_prekey: None,
        }
    }

    /// Whether the initiator still awaits a reply.
    pub fn awaiting_reply(&self) -> bool {
        self.pending_prekey.is_some()
    }

    /// Whether this side can send (a responder can only after receiving).
    pub fn can_send(&self) -> bool {
        self.cks.is_some()
    }

    /// Encrypt one plaintext, advancing the sending chain.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<RatchetMessage> {
        let Some(cks) = self.cks.as_ref() else {
            return ratchet_err("no sending chain yet");
        };
        let (mk, next) = kdf_ck(cks);
        let header = RatchetHeader {
            dh: x_tag(&x25519_public(&self.dhs.0)),
            pn: self.pn,
            n: self.ns,
        };
        let ad = b64url_decode(&self.ad)?;
        let (cipher, nonce) = message_cipher(&mk);
        let aad = header_aad(&ad, &header);
        let ct = cipher
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| CoreError::Ratchet("encryption failed".into()))?;
        self.cks = Some(next);
        self.ns = self
            .ns
            .checked_add(1)
            .ok_or_else(|| CoreError::Ratchet("sending chain exhausted".into()))?;
        Ok(RatchetMessage {
            v: RATCHET_VERSION,
            prekey: self.pending_prekey.clone(),
            header,
            ct: b64url_encode(&ct),
        })
    }

    /// Decrypt one message. All-or-nothing: on any failure `self` is
    /// unchanged, so forged or replayed messages consume no state.
    pub fn decrypt(&mut self, msg: &RatchetMessage) -> Result<Vec<u8>> {
        let mut next = self.clone();
        let pt = next.decrypt_in_place(msg)?;
        *self = next;
        Ok(pt)
    }

    fn decrypt_in_place(&mut self, msg: &RatchetMessage) -> Result<Vec<u8>> {
        let h = &msg.header;
        let their = parse_x(&h.dh)?;
        let mk = if let Some(i) = self.skipped.iter().position(|s| s.dh == h.dh && s.n == h.n) {
            self.skipped.remove(i).mk
        } else {
            if self.dhr.as_deref() != Some(h.dh.as_str()) {
                if self.ckr.is_some() {
                    self.skip_until(h.pn)?;
                }
                self.dh_ratchet(&h.dh, &their)?;
            }
            self.skip_until(h.n)?;
            let ckr = self
                .ckr
                .as_ref()
                .expect("receiving chain set by the ratchet");
            let (mk, next) = kdf_ck(ckr);
            self.ckr = Some(next);
            self.nr = h.n + 1;
            mk
        };
        let ad = b64url_decode(&self.ad)?;
        let (cipher, nonce) = message_cipher(&mk);
        let ct = b64url_decode(&msg.ct)?;
        let pt = cipher
            .decrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: &ct,
                    aad: &header_aad(&ad, h),
                },
            )
            .map_err(|_| CoreError::Ratchet("message authentication failed".into()))?;
        self.pending_prekey = None;
        Ok(pt)
    }

    fn skip_until(&mut self, until: u32) -> Result<()> {
        let Some(mut ck) = self.ckr.clone() else {
            return Ok(());
        };
        if until < self.nr {
            return ratchet_err("message number already used (replay)");
        }
        if until - self.nr > MAX_SKIP {
            return ratchet_err("too many skipped messages");
        }
        let dhr = self.dhr.clone().expect("receiving chain implies DHr");
        while self.nr < until {
            let (mk, next) = kdf_ck(&ck);
            self.skipped.push(Skipped {
                dh: dhr.clone(),
                n: self.nr,
                mk,
            });
            ck = next;
            self.nr += 1;
        }
        if self.skipped.len() > MAX_SKIPPED_TOTAL {
            let excess = self.skipped.len() - MAX_SKIPPED_TOTAL;
            self.skipped.drain(..excess);
        }
        self.ckr = Some(ck);
        Ok(())
    }

    fn dh_ratchet(&mut self, tag: &str, their: &[u8; 32]) -> Result<()> {
        self.pn = self.ns;
        self.ns = 0;
        self.nr = 0;
        self.dhr = Some(tag.to_string());
        let (rk, ckr) = kdf_rk(&self.rk, &dh(&self.dhs.0, their)?);
        self.ckr = Some(ckr);
        self.dhs = Key32::random();
        let (rk, cks) = kdf_rk(&rk, &dh(&self.dhs.0, their)?);
        self.rk = rk;
        self.cks = Some(cks);
        Ok(())
    }
}
