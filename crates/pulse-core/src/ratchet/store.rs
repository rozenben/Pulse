//! A device's E2EE session store: identity key, signed prekeys, one-time
//! prekeys and one Double Ratchet session per peer credential.

use std::collections::BTreeMap;

use p256::ecdsa::VerifyingKey;
use serde::{Deserialize, Serialize};

use crate::digest::verify_grace_assertion;
use crate::encoding::{b64url_encode, Sha256Hash};
use crate::enrollment::{signed_prekey_message, tagged_key, SignedPrekey};
use crate::envelope::ParsedEnvelope;
use crate::error::{CoreError, Result};
use crate::ledger::LedgerView;
use crate::payload::{GracePayload, SignedPayload};
use crate::sealed::Capsule;
use crate::verify::{check_assertion_signature, LiveWindow};

use super::bundle::{OneTimePrekey, PeerIdentity, PrekeyBundle};
use super::session::{RatchetMessage, Session};
use super::x3dh::{initiate, respond};
use super::{identity_public, parse_x, ratchet_err, x25519_public, x_tag, Key32};

/// Store format version.
pub const STORE_VERSION: u32 = 1;
/// Signed prekeys retained after rotation (for in-flight prekey messages).
pub const SPK_RETAINED: usize = 3;
/// Maximum one-time prekeys generated per call (matches the directory).
pub const MAX_OPK_BATCH: usize = 100;
/// Plaintext prefix of E2EE control messages (domain separation from capsules).
pub const CONTROL_PREFIX: &[u8] = b"PULSE-CTRL-v1\0";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StoredSpk {
    key_id: u32,
    secret: Key32,
}

/// Serializable per-device store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionStore {
    v: u32,
    credential_id: String,
    identity: Key32,
    spks: Vec<StoredSpk>,
    opks: BTreeMap<u32, Key32>,
    next_opk_id: u32,
    sessions: BTreeMap<String, Session>,
}

impl SessionStore {
    /// A store for `credential_id`'s device with its Ed25519 identity seed
    /// and the signed prekey published at enrollment.
    pub fn new(
        identity_seed: [u8; 32],
        credential_id: &str,
        spk_id: u32,
        spk_secret: [u8; 32],
    ) -> Self {
        SessionStore {
            v: STORE_VERSION,
            credential_id: credential_id.to_string(),
            identity: Key32(identity_seed),
            spks: vec![StoredSpk {
                key_id: spk_id,
                secret: Key32(spk_secret),
            }],
            opks: BTreeMap::new(),
            next_opk_id: 1,
            sessions: BTreeMap::new(),
        }
    }

    pub fn credential_id(&self) -> &str {
        &self.credential_id
    }

    /// `ed25519:…` identity public key.
    pub fn identity_key(&self) -> String {
        tagged_key("ed25519", &identity_public(&self.identity.0))
    }

    fn sign_spk(&self, s: &StoredSpk) -> SignedPrekey {
        use ed25519_dalek::Signer as _;
        let public = x25519_public(&s.secret.0);
        let sk = ed25519_dalek::SigningKey::from_bytes(&self.identity.0);
        let sig = sk.sign(&signed_prekey_message(s.key_id, &public));
        SignedPrekey {
            key_id: s.key_id,
            public: x_tag(&public),
            signature: b64url_encode(&sig.to_bytes()),
        }
    }

    /// The current signed prekey (for upload).
    pub fn signed_prekey(&self) -> SignedPrekey {
        self.sign_spk(self.spks.last().expect("at least one signed prekey"))
    }

    /// Generate a new signed prekey; the previous ones are retained briefly.
    pub fn rotate_signed_prekey(&mut self) -> SignedPrekey {
        let id = self.spks.last().map_or(1, |s| s.key_id.wrapping_add(1));
        self.spks.push(StoredSpk {
            key_id: id,
            secret: Key32::random(),
        });
        if self.spks.len() > SPK_RETAINED {
            self.spks.remove(0);
        }
        self.signed_prekey()
    }

    /// Generate `n` (1–100) one-time prekeys for upload.
    pub fn generate_one_time_prekeys(&mut self, n: usize) -> Result<Vec<OneTimePrekey>> {
        if n == 0 || n > MAX_OPK_BATCH {
            return ratchet_err(format!("one-time prekey batch must be 1-{MAX_OPK_BATCH}"));
        }
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            let id = self.next_opk_id;
            self.next_opk_id = id
                .checked_add(1)
                .ok_or_else(|| CoreError::Ratchet("prekey ids exhausted".into()))?;
            let k = Key32::random();
            out.push(OneTimePrekey {
                key_id: id,
                public: x_tag(&x25519_public(&k.0)),
            });
            self.opks.insert(id, k);
        }
        Ok(out)
    }

    /// Unused one-time prekeys held locally.
    pub fn one_time_prekey_count(&self) -> usize {
        self.opks.len()
    }

    pub fn session(&self, peer_credential_id: &str) -> Option<&Session> {
        self.sessions.get(peer_credential_id)
    }

    /// Peer credentials with a session.
    pub fn session_peers(&self) -> Vec<String> {
        self.sessions.keys().cloned().collect()
    }

    pub fn has_session(&self, peer_credential_id: &str) -> bool {
        self.sessions.contains_key(peer_credential_id)
    }

    /// Verify `bundle` against the owner's verified ledger and start a
    /// session (replacing any previous one with that credential). Nothing
    /// changes if verification fails.
    pub fn start_session(
        &mut self,
        bundle: &PrekeyBundle,
        view: &LedgerView,
    ) -> Result<PeerIdentity> {
        let peer = bundle.verify(view)?;
        if peer.credential_id == self.credential_id {
            return ratchet_err("cannot open a session with oneself");
        }
        let x = initiate(&self.identity.0, &self.credential_id, bundle, &peer)?;
        let s = Session::new_initiator(peer.clone(), x)?;
        self.sessions.insert(peer.credential_id.clone(), s);
        Ok(peer)
    }

    /// Encrypt a capsule for a peer. Allowed only once the device's own ASK
    /// has signed an assertion whose `content_hash` is the capsule's (§7.2:
    /// seal, sign, then encrypt capsules). `own_ask` is this device's ASK.
    pub fn encrypt_capsule(
        &mut self,
        peer_credential_id: &str,
        capsule: &Capsule,
        assertion: &ParsedEnvelope,
        own_ask: &VerifyingKey,
    ) -> Result<RatchetMessage> {
        let p = &assertion.payload;
        if p.common().credential_id != self.credential_id
            || assertion.envelope.credential_id != self.credential_id
        {
            return ratchet_err("assertion is not signed by this device's credential");
        }
        let window = LiveWindow {
            from_ms: i64::MIN,
            until_ms: None,
        };
        check_assertion_signature(assertion, own_ask, &window)
            .map_err(|e| CoreError::Ratchet(format!("no valid ASK signature: {e}")))?;
        let covers = match p {
            SignedPayload::Single(a) => Sha256Hash::parse(&a.content_hash)? == capsule.content_hash,
            SignedPayload::Batch(b) => b.actions.iter().any(|i| {
                Sha256Hash::parse(&i.content_hash).is_ok_and(|h| h == capsule.content_hash)
            }),
        };
        if !covers {
            return ratchet_err("assertion does not cover the capsule's content_hash");
        }
        self.encrypt_raw(peer_credential_id, capsule)
    }

    /// Encrypt a capsule for a grace message whose Grace Key signature
    /// exists (`gk` is the chain's Grace Key public key).
    pub fn encrypt_capsule_grace(
        &mut self,
        peer_credential_id: &str,
        capsule: &Capsule,
        grace: &GracePayload,
        signature: &[u8],
        gk: &VerifyingKey,
    ) -> Result<RatchetMessage> {
        if grace.credential_id != self.credential_id {
            return ratchet_err("grace assertion is not from this device's credential");
        }
        verify_grace_assertion(gk, grace, signature)
            .map_err(|e| CoreError::Ratchet(format!("no valid Grace Key signature: {e}")))?;
        if Sha256Hash::parse(&grace.content_hash)? != capsule.content_hash {
            return ratchet_err("grace assertion does not cover the capsule's content_hash");
        }
        self.encrypt_raw(peer_credential_id, capsule)
    }

    fn encrypt_raw(
        &mut self,
        peer_credential_id: &str,
        capsule: &Capsule,
    ) -> Result<RatchetMessage> {
        let Some(s) = self.sessions.get_mut(peer_credential_id) else {
            return ratchet_err(format!("no session with {peer_credential_id}"));
        };
        s.encrypt(&capsule.to_bytes())
    }

    /// Encrypt an E2EE control message (e.g. delete-for-everyone) for a
    /// peer. The plaintext is domain-separated from capsules with
    /// [`CONTROL_PREFIX`], so a control can never be accepted as a capsule
    /// and vice versa.
    pub fn encrypt_control(
        &mut self,
        peer_credential_id: &str,
        body: &[u8],
    ) -> Result<RatchetMessage> {
        let Some(s) = self.sessions.get_mut(peer_credential_id) else {
            return ratchet_err(format!("no session with {peer_credential_id}"));
        };
        let mut pt = CONTROL_PREFIX.to_vec();
        pt.extend_from_slice(body);
        s.encrypt(&pt)
    }

    /// Decrypt a control message from `peer`; same all-or-nothing rules as
    /// [`decrypt_capsule`](Self::decrypt_capsule).
    pub fn decrypt_control(
        &mut self,
        peer: &PeerIdentity,
        msg: &RatchetMessage,
    ) -> Result<Vec<u8>> {
        self.decrypt_with(peer, msg, |pt| match pt.strip_prefix(CONTROL_PREFIX) {
            Some(b) => Ok(b.to_vec()),
            None => ratchet_err("not a control message"),
        })
    }

    /// Decrypt a capsule from `peer` (taken from the sender's verified
    /// ledger). All-or-nothing: on failure no session, prekey or chain
    /// state changes; a one-time prekey is deleted only once a message
    /// built on it decrypts.
    pub fn decrypt_capsule(
        &mut self,
        peer: &PeerIdentity,
        msg: &RatchetMessage,
    ) -> Result<Capsule> {
        self.decrypt_with(peer, msg, |pt| {
            if pt.starts_with(CONTROL_PREFIX) {
                return ratchet_err("control message where capsule expected");
            }
            Capsule::from_bytes(pt)
        })
    }

    fn decrypt_with<T>(
        &mut self,
        peer: &PeerIdentity,
        msg: &RatchetMessage,
        parse: impl Fn(&[u8]) -> Result<T>,
    ) -> Result<T> {
        if let Some(pk) = &msg.prekey {
            let existing = self
                .sessions
                .get(&peer.credential_id)
                .filter(|s| s.base_key == pk.ek);
            if existing.is_none() {
                return self.accept_prekey_message(peer, msg, parse);
            }
        }
        let Some(s) = self.sessions.get(&peer.credential_id) else {
            return ratchet_err(format!("no session with {}", peer.credential_id));
        };
        if s.peer.user_id != peer.user_id || s.peer.identity_key != peer.identity_key {
            return ratchet_err("session is bound to another identity");
        }
        let mut next = s.clone();
        let out = parse(&next.decrypt(msg)?)?;
        self.sessions.insert(peer.credential_id.clone(), next);
        Ok(out)
    }

    fn accept_prekey_message<T>(
        &mut self,
        peer: &PeerIdentity,
        msg: &RatchetMessage,
        parse: impl Fn(&[u8]) -> Result<T>,
    ) -> Result<T> {
        let pk = msg.prekey.as_ref().expect("prekey message");
        parse_x(&pk.ek)?;
        let Some(spk) = self.spks.iter().find(|s| s.key_id == pk.spk_id) else {
            return ratchet_err("unknown signed prekey");
        };
        let opk = match pk.opk_id {
            Some(id) => Some(self.opks.get(&id).ok_or_else(|| {
                CoreError::Ratchet("one-time prekey unknown or already used".into())
            })?),
            None => None,
        };
        let (sk, ad) = respond(
            &self.identity.0,
            &self.credential_id,
            &spk.secret.0,
            opk.map(|k| &k.0),
            pk,
            peer,
        )?;
        let mut s = Session::new_responder(peer.clone(), sk, ad, &spk.secret.0, pk);
        let out = parse(&s.decrypt(msg)?)?;
        if let Some(id) = pk.opk_id {
            self.opks.remove(&id);
        }
        self.sessions.insert(peer.credential_id.clone(), s);
        Ok(out)
    }
}
