//! E2EE session layer of the simulated device (§7.1, §7.2, §7.4): prekey
//! publication, X3DH session start from a fetched bundle verified against
//! the owner's device ledger, and per-device Key Capsule transport over the
//! Double Ratchet.
//!
//! Order on send is enforced here as on a phone: seal `C`, obtain the ASK
//! signature (biometric prompt), and only then encrypt capsules. A failed
//! or cancelled prompt returns before any ratchet state is touched.

use pulse_core::encoding::{b64url_decode, b64url_encode};
use pulse_core::enrollment::{identity_xsig_message, SignedPrekey};
use pulse_core::envelope::{Envelope, ParsedEnvelope};
use pulse_core::ledger::{verify_credentials_response, LedgerView};
use pulse_core::ratchet::{
    OneTimePrekey, PeerIdentity, PrekeyBundle, RatchetMessage, SessionStore,
};
use pulse_core::sealed::{self, BodyKind, Capsule};
use pulse_core::sig::public_key_from_spki;
use pulse_core::types::{ActionType, Target, TargetType};
use pulse_core::VerifyingKey;
use serde::{Deserialize, Serialize};

use crate::device::Device;
use crate::error::{invalid, Result, SimError};
use crate::requests::{SignedAssertion, SingleRequest};

/// Body of `PUT /v1/keys/signed-prekey` + `POST /v1/keys/one-time-prekeys`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrekeyUpload {
    pub signed_prekey: SignedPrekey,
    pub one_time_prekeys: Vec<OneTimePrekey>,
}

/// `send-message` input: a 1:1 text message to the listed peer credentials.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SendMessageRequest {
    pub conversation_id: String,
    pub text: String,
    pub challenge_id: String,
    pub challenge: String,
    /// Peer credentials (delivery set) that need a capsule.
    pub recipients: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_action_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_ts: Option<i64>,
    /// Ask for a grace grant: this message becomes an anchor (§5.6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grace: Option<crate::requests::GraceAsk>,
}

/// One per-device capsule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceCapsule {
    pub credential_id: String,
    pub message: RatchetMessage,
}

/// `send-message` output: `{C, assertion, capsules[]}` (§7.2 order).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SentMessage {
    /// b64url Sealed Content `C`.
    pub sealed_content: String,
    pub content_hash: String,
    pub assertion: SignedAssertion,
    pub capsules: Vec<DeviceCapsule>,
}

/// A message opened by a recipient (capsule decrypted, `C` opened).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenedMessage {
    pub sender_credential_id: String,
    pub content_hash: String,
    pub text: String,
}

impl Device {
    /// The session store, created on first use for the bound credential
    /// from the enrollment identity key and signed prekey. A re-bind to a
    /// different credential starts a fresh store.
    pub(crate) fn e2ee_store(&mut self) -> Result<&mut SessionStore> {
        let cred = self
            .identity_ids
            .as_ref()
            .ok_or(SimError::NotBound)?
            .credential_id
            .clone();
        let stale = self
            .e2ee
            .as_ref()
            .is_some_and(|s| s.credential_id() != cred);
        if self.e2ee.is_none() || stale {
            self.e2ee = Some(SessionStore::new(
                self.e2ee_identity.seed(),
                &cred,
                self.signed_prekey_id,
                self.signed_prekey.secret(),
            ));
        }
        Ok(self.e2ee.as_mut().expect("store set above"))
    }

    /// The store, created if needed (requires a bound identity).
    pub fn e2ee_store_mut(&mut self) -> Result<&mut SessionStore> {
        self.e2ee_store()
    }

    /// Read-only view of the store (for tests and status).
    pub fn e2ee_store_ref(&self) -> Option<&SessionStore> {
        self.e2ee.as_ref()
    }

    /// b64url Ed25519 counter-signature of the E2EE identity key over the
    /// ASK SPKI (§6.8), as sent at enrollment.
    pub fn identity_xsig(&self) -> Result<String> {
        let spki = b64url_decode(&self.ask_spki)?;
        Ok(b64url_encode(
            &self.e2ee_identity.sign(&identity_xsig_message(&spki)),
        ))
    }

    /// The bundle the directory would serve for this device (tests and
    /// offline use); `with_opk` generates and includes one one-time prekey.
    pub fn local_bundle(&mut self, with_opk: bool) -> Result<PrekeyBundle> {
        let ids = self.identity_ids.clone().ok_or(SimError::NotBound)?;
        let device_id = ids.device_id.clone().ok_or(SimError::NotBound)?;
        let identity_xsig = self.identity_xsig()?;
        let store = self.e2ee_store()?;
        let one_time_prekey = if with_opk {
            store.generate_one_time_prekeys(1)?.pop()
        } else {
            None
        };
        Ok(PrekeyBundle {
            user_id: ids.user_id,
            device_id,
            credential_id: ids.credential_id,
            identity_key: store.identity_key(),
            identity_xsig,
            signed_prekey: store.signed_prekey(),
            one_time_prekey,
        })
    }

    fn own_ask(&self) -> Result<VerifyingKey> {
        Ok(public_key_from_spki(&b64url_decode(&self.ask_spki)?)?)
    }

    /// Current signed prekey plus `n` (0–100) fresh one-time prekeys.
    pub fn prekeys(&mut self, n: usize) -> Result<PrekeyUpload> {
        let store = self.e2ee_store()?;
        let one_time_prekeys = if n == 0 {
            vec![]
        } else {
            store.generate_one_time_prekeys(n)?
        };
        Ok(PrekeyUpload {
            signed_prekey: store.signed_prekey(),
            one_time_prekeys,
        })
    }

    /// Rotate the signed prekey (previous ones are retained briefly).
    pub fn rotate_signed_prekey(&mut self) -> Result<SignedPrekey> {
        Ok(self.e2ee_store()?.rotate_signed_prekey())
    }

    /// Start a session from a bundle verified against `view` (the owner's
    /// verified ledger).
    pub fn session_init_with_view(
        &mut self,
        bundle: &PrekeyBundle,
        view: &LedgerView,
    ) -> Result<PeerIdentity> {
        Ok(self.e2ee_store()?.start_session(bundle, view)?)
    }

    /// Start a session from a fetched bundle and the owner's
    /// `GET /v1/users/{id}/credentials` response (ledger verified here).
    pub fn session_init(
        &mut self,
        bundle_json: &str,
        credentials_json: &str,
    ) -> Result<PeerIdentity> {
        let bundle = PrekeyBundle::parse_json(bundle_json)?;
        let view = parse_view(credentials_json)?;
        if view.user_id != bundle.user_id {
            return Err(
                pulse_core::CoreError::BundleInvalid("ledger is for another user".into()).into(),
            );
        }
        self.session_init_with_view(&bundle, &view)
    }

    /// Encrypt `capsule` for each peer. Refused unless `assertion` is this
    /// device's own valid ASK signature covering the capsule.
    pub fn encrypt_capsules(
        &mut self,
        assertion: &ParsedEnvelope,
        capsule: &Capsule,
        peers: &[String],
    ) -> Result<Vec<DeviceCapsule>> {
        let ask = self.own_ask()?;
        let store = self.e2ee_store()?;
        if let Some(p) = peers.iter().find(|p| !store.has_session(p)) {
            return invalid(format!("no E2EE session with {p}"));
        }
        let mut out = Vec::with_capacity(peers.len());
        for p in peers {
            let message = store.encrypt_capsule(p, capsule, assertion, &ask)?;
            out.push(DeviceCapsule {
                credential_id: p.clone(),
                message,
            });
        }
        Ok(out)
    }

    /// Decrypt a capsule from `peer` (resolved from the sender's ledger).
    pub fn decrypt_capsule_with_view(
        &mut self,
        view: &LedgerView,
        from_credential: &str,
        msg: &RatchetMessage,
    ) -> Result<Capsule> {
        let peer = PeerIdentity::from_ledger(view, from_credential)?;
        Ok(self.e2ee_store()?.decrypt_capsule(&peer, msg)?)
    }

    /// Decrypt a capsule given the sender's credentials response JSON.
    pub fn decrypt_capsule(
        &mut self,
        credentials_json: &str,
        from_credential: &str,
        msg: &RatchetMessage,
    ) -> Result<Capsule> {
        let view = parse_view(credentials_json)?;
        self.decrypt_capsule_with_view(&view, from_credential, msg)
    }

    /// Seal a text message, sign `MESSAGE_SEND` (one biometric prompt) and
    /// only then encrypt the capsule for every recipient. Sessions are
    /// checked up front; a failed prompt changes no ratchet state.
    pub fn send_message(
        &mut self,
        req: &SendMessageRequest,
        biometric_ok: bool,
        now_ms: i64,
    ) -> Result<SentMessage> {
        let ids = self.identity_ids.clone().ok_or(SimError::NotBound)?;
        {
            let store = self.e2ee_store()?;
            if let Some(p) = req.recipients.iter().find(|p| !store.has_session(p)) {
                return invalid(format!("no E2EE session with {p}"));
            }
        }
        let p = sealed::pad(BodyKind::Text, req.text.as_bytes())?;
        let s = sealed::seal(&p, &req.conversation_id, &ids.credential_id)?;
        let content_hash = s.content_hash.to_wire();
        let signed = self.sign_action(
            &SingleRequest {
                action_type: Some(ActionType::MessageSend),
                mgmt_type: None,
                target: Target::new(TargetType::Conversation, req.conversation_id.clone())?,
                content_hash: content_hash.clone(),
                challenge_id: req.challenge_id.clone(),
                challenge: req.challenge.clone(),
                client_action_id: req.client_action_id.clone(),
                client_ts: req.client_ts,
                grace: req.grace,
                force_seq: None,
            },
            biometric_ok,
            now_ms,
        )?;
        let parsed = signed.envelope.clone().validate()?;
        let capsules = self.encrypt_capsules(&parsed, &s.capsule(), &req.recipients)?;
        Ok(SentMessage {
            sealed_content: b64url_encode(&s.c),
            content_hash,
            assertion: signed,
            capsules,
        })
    }

    /// Recipient side for a capsule + `C`: decrypt the capsule, check
    /// `SHA-256(C)` against it and open `C` (§7.3 checks 1–2; the full
    /// verifier is the client messaging engine).
    pub fn open_message(
        &mut self,
        view: &LedgerView,
        from_credential: &str,
        conversation_id: &str,
        c: &[u8],
        msg: &RatchetMessage,
    ) -> Result<OpenedMessage> {
        // Check C before the ratchet: a mismatched C must not consume state.
        let mut probe = self.e2ee.clone();
        let capsule = self.decrypt_capsule_with_view(view, from_credential, msg)?;
        let mut fail = |d: &mut Device, m: &str| -> Result<OpenedMessage> {
            d.e2ee = probe.take();
            Err(SimError::Core(pulse_core::CoreError::SealedInvalid(
                m.into(),
            )))
        };
        if pulse_core::Sha256Hash::of(c) != capsule.content_hash {
            return fail(self, "SHA-256(C) differs from the capsule's content_hash");
        }
        let opened = match sealed::open(c, &capsule.k_c, conversation_id, from_credential) {
            Ok(o) => o,
            Err(e) => return fail(self, &e.to_string()),
        };
        if opened.kind != BodyKind::Text {
            return fail(self, "not a text message");
        }
        let text = match String::from_utf8(opened.body) {
            Ok(t) => t,
            Err(_) => return fail(self, "text not UTF-8"),
        };
        Ok(OpenedMessage {
            sender_credential_id: from_credential.into(),
            content_hash: capsule.content_hash.to_wire(),
            text,
        })
    }
}

/// Verify a credentials response and return its ledger view.
pub fn parse_view(credentials_json: &str) -> Result<LedgerView> {
    let v = pulse_core::jcs::parse_strict(credentials_json)?;
    Ok(verify_credentials_response(&v)?)
}

/// Parse an envelope JSON (as returned by `sign-action`).
pub fn parse_envelope(json: &str) -> Result<ParsedEnvelope> {
    Ok(Envelope::parse_json(json)?)
}
