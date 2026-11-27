//! The simulated device: keystore, biometric gate, `seq` counter, lock
//! state, Grace Key lifecycle and persistence.

use std::io::Write;
use std::path::Path;

use pulse_core::digest::{assertion_digest, grace_digest};
use pulse_core::encoding::{b64url_decode, b64url_decode_fixed, b64url_encode};
use pulse_core::enrollment::{
    identity_xsig_message, signed_prekey_message, tagged_key, DeviceMetadata, E2eeKeys,
    EnrollmentBinding, Platform, SignedPrekey, BINDING_VERSION,
};
use pulse_core::envelope::{Envelope, Format, GraceEnvelope, ENVELOPE_VERSION};
use pulse_core::ids::{uuid_v7, IdKind, PulseId};
use pulse_core::payload::{
    ActionPayload, AssertionKind, BatchItem, BatchPayload, CommonFields, GraceGrant, GracePayload,
    SignedPayload, PAYLOAD_VERSION,
};
use pulse_core::ratchet::SessionStore;
use pulse_core::types::{ActionType, Target, TargetType};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};

use crate::attest::{self, TestRoot, Variant};
use crate::error::{invalid, Result, SimError};
use crate::gate::BiometricGate;
use crate::keys::{Ed25519Key, P256Key, X25519Key};
use crate::requests::*;

/// State-file format version.
pub const STATE_VERSION: u32 = 1;
/// The client stops offering grace this long before expiry (§5.6.6).
pub const GRACE_CLIENT_MARGIN_MS: i64 = 2_000;
/// Grace content limit, sealed bytes (§5.6.1).
pub const GRACE_MAX_CONTENT: usize = 4096;

/// Server identity assigned at enrollment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    pub user_id: String,
    pub credential_id: String,
    #[serde(default)]
    pub device_id: Option<String>,
}

/// Local view of the ASK.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AskStatus {
    Valid,
    /// Permanently unusable after a biometric-set change (INV-18).
    Invalidated,
}

/// A live grace chain held by the client.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct GraceChain {
    gk: P256Key,
    gk_pub: String,
    conversation_id: String,
    anchor_digest: String,
    anchor_client_ts: i64,
    x_s: u32,
    y_max: u32,
    anchor_assertion_id: Option<String>,
    next_index: u32,
    last_digest: String,
}

impl GraceChain {
    fn client_expires_at(&self) -> i64 {
        self.anchor_client_ts + self.x_s as i64 * 1000 - GRACE_CLIENT_MARGIN_MS
    }
}

/// A software device. Serializable so the CLI can persist it between calls.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Device {
    v: u32,
    pub platform: Platform,
    pub metadata: DeviceMetadata,
    pub(crate) identity_ids: Option<Identity>,
    /// `None` once invalidated: the keystore destroyed the key.
    ask: Option<P256Key>,
    pub(crate) ask_spki: String,
    ask_status: AskStatus,
    /// Biometric-set generation the ASK was created under.
    ask_bound_set: u32,
    seq: u64,
    gate: BiometricGate,
    locked: bool,
    dpop: P256Key,
    pub(crate) e2ee_identity: Ed25519Key,
    pub(crate) signed_prekey: X25519Key,
    pub(crate) signed_prekey_id: u32,
    mls_signature: Ed25519Key,
    app_attest: Option<P256Key>,
    app_attest_counter: u32,
    pending_gk: Option<P256Key>,
    chain: Option<GraceChain>,
    /// X3DH / Double Ratchet session store (created on first E2EE use).
    #[serde(default)]
    pub(crate) e2ee: Option<SessionStore>,
    /// Offline outbox: frozen MESSAGE_SEND items awaiting one batch prompt.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) outbox: Vec<crate::outbox::OutboxItem>,
}

fn new_uuid7(now_ms: i64) -> String {
    let mut r = [0u8; 10];
    OsRng.fill_bytes(&mut r);
    uuid_v7(now_ms.max(0) as u64, r).to_string()
}

impl Device {
    /// Create a device with a fresh ASK (bound to the current biometric
    /// set), DPoP key and E2EE keys. Starts unlocked.
    pub fn new(platform: Platform, metadata: DeviceMetadata) -> Result<Self> {
        let ask = P256Key::generate();
        let ask_spki = b64url_encode(&ask.spki()?);
        Ok(Device {
            v: STATE_VERSION,
            platform,
            metadata,
            identity_ids: None,
            ask: Some(ask),
            ask_spki,
            ask_status: AskStatus::Valid,
            ask_bound_set: 0,
            seq: 0,
            gate: BiometricGate::default(),
            locked: false,
            dpop: P256Key::generate(),
            e2ee_identity: Ed25519Key::generate(),
            signed_prekey: X25519Key::generate(),
            signed_prekey_id: 1,
            mls_signature: Ed25519Key::generate(),
            app_attest: (platform == Platform::IosSe).then(P256Key::generate),
            app_attest_counter: 0,
            pending_gk: None,
            chain: None,
            e2ee: None,
            outbox: Vec::new(),
        })
    }

    /// Default metadata for a platform.
    pub fn default_metadata(platform: Platform) -> DeviceMetadata {
        let (model, os) = match platform {
            Platform::AndroidKeystore => ("Pulse Sim Pixel", "Android 15"),
            Platform::IosSe => ("Pulse Sim iPhone", "iOS 18.2"),
        };
        DeviceMetadata {
            model: model.into(),
            os_version: os.into(),
            app_version: env!("CARGO_PKG_VERSION").into(),
            name: "pulse-sim".into(),
        }
    }

    // ---------- persistence ----------

    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| SimError::State(format!("{}: {e}", path.display())))?;
        let d: Device = serde_json::from_str(&text)
            .map_err(|e| SimError::State(format!("{}: {e}", path.display())))?;
        if d.v != STATE_VERSION {
            return Err(SimError::State(format!(
                "unsupported state version {}",
                d.v
            )));
        }
        Ok(d)
    }

    /// Atomic write with mode 0600 (the file holds private keys).
    pub fn save(&self, path: &Path) -> Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        let tmp = path.with_extension("tmp");
        let json = serde_json::to_vec_pretty(self).map_err(|e| SimError::State(e.to_string()))?;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| SimError::State(format!("{}: {e}", tmp.display())))?;
        f.write_all(&json)
            .and_then(|_| f.sync_all())
            .map_err(|e| SimError::State(e.to_string()))?;
        std::fs::rename(&tmp, path).map_err(|e| SimError::State(e.to_string()))
    }

    // ---------- device controls ----------

    /// Record the server-assigned identity.
    pub fn bind(
        &mut self,
        user_id: &str,
        credential_id: &str,
        device_id: Option<&str>,
    ) -> Result<()> {
        PulseId::parse_kind(user_id, IdKind::User)?;
        PulseId::parse_kind(credential_id, IdKind::Credential)?;
        if let Some(d) = device_id {
            PulseId::parse_kind(d, IdKind::Device)?;
        }
        self.identity_ids = Some(Identity {
            user_id: user_id.into(),
            credential_id: credential_id.into(),
            device_id: device_id.map(Into::into),
        });
        Ok(())
    }

    pub fn identity(&self) -> Option<&Identity> {
        self.identity_ids.as_ref()
    }

    pub fn lock(&mut self) {
        self.locked = true;
    }

    /// Unlock with the device passcode. Re-enables biometry after a lockout;
    /// never authorizes a signature on its own.
    pub fn unlock(&mut self) {
        self.locked = false;
        self.gate.passcode_entered();
    }

    /// A biometric was added or re-enrolled: the ASK is destroyed and the
    /// credential is permanently `INVALIDATED`. A live grace chain dies too.
    pub fn biometric_set_changed(&mut self) {
        self.gate.set_changed();
        if self.gate.enrolled_set != self.ask_bound_set {
            self.ask = None;
            self.ask_status = AskStatus::Invalidated;
        }
        self.end_grace();
        self.pending_gk = None;
    }

    /// App backgrounded or chat left: client-only chain ender (§5.6.5).
    pub fn background(&mut self) {
        self.end_grace();
    }

    /// End the grace chain and destroy its GK (also on `grace: null` acks).
    pub fn end_grace(&mut self) {
        self.chain = None;
    }

    /// Pre-generate one unused GK when a 1:1 chat opens.
    pub fn pregen_gk(&mut self) {
        if self.pending_gk.is_none() {
            self.pending_gk = Some(P256Key::generate());
        }
    }

    pub fn ask_status(&self) -> AskStatus {
        self.ask_status
    }

    pub fn ask_public_key_spki(&self) -> Result<Vec<u8>> {
        Ok(b64url_decode(&self.ask_spki)?)
    }

    pub fn seq(&self) -> u64 {
        self.seq
    }

    pub fn dpop_key(&self) -> &P256Key {
        &self.dpop
    }
}

// ---------- signing ----------

impl Device {
    fn ids(&self) -> Result<Identity> {
        self.identity_ids.clone().ok_or(SimError::NotBound)
    }

    /// Use the ASK: the keystore refuses an invalidated key, a locked
    /// device, a locked-out gate and a failed match, in that order. Nothing
    /// is signed and `seq` does not move unless this returns the key.
    fn unlock_ask(&mut self, biometric_ok: bool) -> Result<P256Key> {
        if self.gate.enrolled_set != self.ask_bound_set {
            self.ask = None;
            self.ask_status = AskStatus::Invalidated;
        }
        let key = match (&self.ask, self.ask_status) {
            (Some(k), AskStatus::Valid) => k.clone(),
            _ => return Err(SimError::KeyInvalidated),
        };
        if self.locked {
            return Err(SimError::DeviceLocked);
        }
        self.gate.prompt(biometric_ok)?;
        Ok(key)
    }

    fn next_seq(&self, force: Option<u64>) -> Result<u64> {
        match force {
            Some(s) => Ok(s),
            None => self
                .seq
                .checked_add(1)
                .ok_or_else(|| SimError::State("seq overflow".into())),
        }
    }

    // Private helper that assembles the §3.2 common fields; each argument is
    // one signed field, so a parameter struct would only rename them.
    #[allow(clippy::too_many_arguments)]
    fn common(
        &self,
        ids: &Identity,
        challenge_id: &str,
        challenge: &str,
        client_action_id: Option<&str>,
        client_ts: Option<i64>,
        seq: u64,
        now_ms: i64,
    ) -> CommonFields {
        let ts = client_ts.unwrap_or(now_ms);
        CommonFields {
            actor_id: ids.user_id.clone(),
            credential_id: ids.credential_id.clone(),
            challenge_id: challenge_id.into(),
            challenge: challenge.into(),
            client_action_id: client_action_id
                .map(Into::into)
                .unwrap_or_else(|| new_uuid7(ts)),
            client_ts: ts,
            seq: Some(seq),
        }
    }

    fn envelope(&self, payload: &SignedPayload, sig: &[u8]) -> Envelope {
        let c = payload.common();
        Envelope {
            version: ENVELOPE_VERSION,
            format: Format::Native,
            credential_id: c.credential_id.clone(),
            challenge_id: c.challenge_id.clone(),
            signed_payload: payload.to_value(),
            signature: b64url_encode(sig),
            authenticator_data: None,
            client_data_json: None,
        }
    }

    /// Sign a gated action (`action_type`). With `req.grace`, the anchor
    /// carries a grant for a fresh (or pre-generated) Grace Key.
    pub fn sign_action(
        &mut self,
        req: &SingleRequest,
        biometric_ok: bool,
        now_ms: i64,
    ) -> Result<SignedAssertion> {
        let at = match (req.action_type, req.mgmt_type) {
            (Some(a), None) => a,
            _ => return invalid("sign-action needs action_type and no mgmt_type"),
        };
        if at == ActionType::MessageSendGrace {
            return invalid("MESSAGE_SEND_GRACE is signed by the Grace Key (sign-grace)");
        }
        self.sign_single(req, AssertionKind::Action(at), biometric_ok, now_ms)
    }

    /// Sign a management assertion (`mgmt_type`).
    pub fn sign_mgmt(
        &mut self,
        req: &SingleRequest,
        biometric_ok: bool,
        now_ms: i64,
    ) -> Result<SignedAssertion> {
        let mt = match (req.action_type, req.mgmt_type) {
            (None, Some(m)) => m,
            _ => return invalid("sign-mgmt needs mgmt_type and no action_type"),
        };
        if req.grace.is_some() {
            return Err(SimError::GraceNotAllowed("management assertion".into()));
        }
        self.sign_single(req, AssertionKind::Mgmt(mt), biometric_ok, now_ms)
    }

    fn sign_single(
        &mut self,
        req: &SingleRequest,
        kind: AssertionKind,
        biometric_ok: bool,
        now_ms: i64,
    ) -> Result<SignedAssertion> {
        let ids = self.ids()?;
        let seq = self.next_seq(req.force_seq)?;
        // Grace Key for an anchor: take the pre-generated one or make one.
        let gk = match &req.grace {
            None => None,
            Some(_) if kind != AssertionKind::Action(ActionType::MessageSend) => {
                return Err(SimError::GraceNotAllowed(
                    "only MESSAGE_SEND anchors".into(),
                ))
            }
            Some(_) if req.target.kind != TargetType::Conversation => {
                return Err(SimError::GraceNotAllowed(
                    "target is not a conversation".into(),
                ))
            }
            Some(_) => Some(self.pending_gk.clone().unwrap_or_else(P256Key::generate)),
        };
        let grant = match (&req.grace, &gk) {
            (Some(g), Some(k)) => {
                let grant = GraceGrant {
                    gk_pub: b64url_encode(&k.spki()?),
                    x_s: g.x_s,
                    y_max: g.y_max,
                    policy_version: g.policy_version,
                };
                grant.check_structure()?;
                Some(grant)
            }
            _ => None,
        };
        let common = self.common(
            &ids,
            &req.challenge_id,
            &req.challenge,
            req.client_action_id.as_deref(),
            req.client_ts,
            seq,
            now_ms,
        );
        let client_ts = common.client_ts;
        let payload = SignedPayload::Single(ActionPayload::new(
            kind,
            common,
            req.target.clone(),
            req.content_hash.clone(),
            grant.clone(),
        )?);
        // Everything is validated: now the biometric prompt.
        let ask = self.unlock_ask(biometric_ok)?;
        let digest = assertion_digest(&payload);
        let sig = ask.sign_prehash(digest.as_bytes())?;
        self.seq = seq;
        if kind == AssertionKind::Action(ActionType::MessageSend) {
            // Any new anchor ends the previous chain (§5.6.1).
            self.end_grace();
        }
        if let (Some(g), Some(k)) = (&grant, gk) {
            self.pending_gk = None;
            self.chain = Some(GraceChain {
                gk: k,
                gk_pub: g.gk_pub.clone(),
                conversation_id: req.target.id.clone(),
                anchor_digest: digest.to_wire(),
                anchor_client_ts: client_ts,
                x_s: g.x_s,
                y_max: g.y_max,
                anchor_assertion_id: None,
                next_index: 1,
                last_digest: digest.to_wire(),
            });
        }
        Ok(SignedAssertion {
            envelope: self.envelope(&payload, &sig),
            digest: digest.to_wire(),
            seq,
            grace: grant.map(|g| GraceOffer {
                gk_pub: g.gk_pub,
                x_s: g.x_s,
                y_max: g.y_max,
                policy_version: g.policy_version,
            }),
        })
    }

    /// Sign a frozen batch of 1–10 items under one prompt (§5.4).
    pub fn sign_batch(
        &mut self,
        req: &BatchRequest,
        biometric_ok: bool,
        now_ms: i64,
    ) -> Result<SignedAssertion> {
        let ids = self.ids()?;
        let seq = self.next_seq(req.force_seq)?;
        let common = self.common(
            &ids,
            &req.challenge_id,
            &req.challenge,
            req.client_action_id.as_deref(),
            req.client_ts,
            seq,
            now_ms,
        );
        let items = req
            .actions
            .iter()
            .map(|a| BatchItem {
                action_type: a.action_type,
                target: a.target.clone(),
                content_hash: a.content_hash.clone(),
                nonce: a.nonce.clone().unwrap_or_else(|| new_uuid7(now_ms)),
            })
            .collect();
        let payload = SignedPayload::Batch(BatchPayload::new(common, items)?);
        let ask = self.unlock_ask(biometric_ok)?;
        let digest = assertion_digest(&payload);
        let sig = ask.sign_prehash(digest.as_bytes())?;
        self.seq = seq;
        Ok(SignedAssertion {
            envelope: self.envelope(&payload, &sig),
            digest: digest.to_wire(),
            seq,
            grace: None,
        })
    }
}

// ---------- grace, enrollment, status ----------

impl Device {
    /// Sign the next grace message with the chain's Grace Key. No biometric
    /// is needed, but the GK is unusable while the device is locked.
    pub fn sign_grace(&mut self, req: &GraceRequest, now_ms: i64) -> Result<SignedGrace> {
        let ids = self.ids()?;
        if self.locked {
            return Err(SimError::DeviceLocked);
        }
        let ts = req.client_ts.unwrap_or(now_ms);
        let chain = self.chain.as_mut().ok_or(SimError::GraceNotActive)?;
        match (&chain.anchor_assertion_id, &req.anchor_assertion_id) {
            (None, None) => return invalid("first grace message needs anchor_assertion_id"),
            (None, Some(a)) => {
                PulseId::parse_kind(a, IdKind::Assertion)?;
                chain.anchor_assertion_id = Some(a.clone());
            }
            (Some(have), Some(a)) if have != a => {
                return invalid("anchor_assertion_id does not match the live chain")
            }
            _ => {}
        }
        if req.content_len.is_some_and(|n| n > GRACE_MAX_CONTENT) {
            return Err(SimError::GraceNotAllowed("sealed content over 4 KB".into()));
        }
        if ts > chain.client_expires_at() || now_ms > chain.client_expires_at() {
            self.chain = None;
            return Err(SimError::GraceExpired);
        }
        if chain.next_index > chain.y_max {
            self.chain = None;
            return Err(SimError::GraceLimitReached);
        }
        let payload = GracePayload {
            v: PAYLOAD_VERSION,
            action_type: ActionType::MessageSendGrace,
            actor_id: ids.user_id.clone(),
            credential_id: ids.credential_id.clone(),
            target: Target::new(TargetType::Conversation, chain.conversation_id.clone())?,
            content_hash: req.content_hash.clone(),
            anchor_assertion_id: chain.anchor_assertion_id.clone().expect("set above"),
            grace_index: chain.next_index,
            prev_digest: chain.last_digest.clone(),
            client_action_id: req
                .client_action_id
                .clone()
                .unwrap_or_else(|| new_uuid7(ts)),
            client_ts: ts,
        };
        payload.validate()?;
        let digest = grace_digest(&payload);
        let sig = chain.gk.sign_prehash(digest.as_bytes())?;
        let index = chain.next_index;
        chain.next_index += 1;
        chain.last_digest = digest.to_wire();
        let ended = chain.next_index > chain.y_max;
        if ended {
            // Y used: the GK is destroyed with the chain.
            self.chain = None;
        }
        Ok(SignedGrace {
            envelope: GraceEnvelope {
                version: ENVELOPE_VERSION,
                signed_payload: payload.to_value(),
                signature: b64url_encode(&sig),
            },
            digest: digest.to_wire(),
            grace_index: index,
            chain_ended: ended,
        })
    }

    /// Produce enrollment material for `/devices/enrollment/verify`: one
    /// biometric prompt, the binding signed by the ASK, the identity key's
    /// counter-signature and the platform attestation under `root`.
    pub fn enrollment_material(
        &mut self,
        root: &TestRoot,
        challenge: &[u8; 32],
        variant: Variant,
        biometric_ok: bool,
    ) -> Result<EnrollmentMaterial> {
        let spki = self.ask_public_key_spki()?;
        let spk_pub = self.signed_prekey.public();
        let e2ee = E2eeKeys {
            identity_key: tagged_key("ed25519", &self.e2ee_identity.public()),
            signed_prekey: SignedPrekey {
                key_id: self.signed_prekey_id,
                public: tagged_key("x25519", &spk_pub),
                signature: b64url_encode(
                    &self
                        .e2ee_identity
                        .sign(&signed_prekey_message(self.signed_prekey_id, &spk_pub)),
                ),
            },
            mls_signature_key: tagged_key("ed25519", &self.mls_signature.public()),
        };
        let binding = EnrollmentBinding {
            v: BINDING_VERSION,
            enrollment_challenge: b64url_encode(challenge),
            platform: self.platform,
            credential_public_key: self.ask_spki.clone(),
            e2ee: e2ee.clone(),
            device: self.metadata.clone(),
            dpop_jkt: self.dpop.jwk_thumbprint()?,
        };
        binding.validate()?;
        let attestation = match self.platform {
            Platform::AndroidKeystore => attest::issue_android(root, &spki, challenge, variant)?,
            Platform::IosSe => {
                let aa = self
                    .app_attest
                    .as_ref()
                    .ok_or_else(|| SimError::State("missing App Attest key".into()))?;
                attest::issue_ios(
                    root,
                    &aa.spki()?,
                    &spki,
                    challenge,
                    self.app_attest_counter,
                    variant,
                )?
            }
        };
        let ask = self.unlock_ask(biometric_ok)?;
        let binding_signature = ask.sign_prehash(binding.digest().as_bytes())?;
        let identity_xsig = self.e2ee_identity.sign(&identity_xsig_message(&spki));
        Ok(EnrollmentMaterial {
            platform: self.platform,
            credential_public_key: self.ask_spki.clone(),
            attestation,
            dpop_jkt: binding.dpop_jkt.clone(),
            binding,
            binding_signature: b64url_encode(&binding_signature),
            identity_xsig: b64url_encode(&identity_xsig),
            e2ee,
            dpop_jwk: self.dpop.jwk()?,
        })
    }

    pub fn status(&self) -> Status {
        let ids = self.identity_ids.as_ref();
        Status {
            platform: self.platform,
            ask_status: match self.ask_status {
                AskStatus::Valid => "VALID",
                AskStatus::Invalidated => "INVALIDATED",
            }
            .into(),
            ask_public_key: self.ask_spki.clone(),
            seq: self.seq,
            locked: self.locked,
            biometric_locked_out: self.gate.locked_out,
            failed_attempts: self.gate.failed_attempts,
            user_id: ids.map(|i| i.user_id.clone()),
            credential_id: ids.map(|i| i.credential_id.clone()),
            device_id: ids.and_then(|i| i.device_id.clone()),
            pending_gk: self.pending_gk.is_some(),
            grace: self.chain.as_ref().map(|c| ChainStatus {
                conversation_id: c.conversation_id.clone(),
                anchor_digest: c.anchor_digest.clone(),
                anchor_assertion_id: c.anchor_assertion_id.clone(),
                gk_pub: c.gk_pub.clone(),
                x_s: c.x_s,
                y_max: c.y_max,
                next_index: c.next_index,
                client_expires_at: c.client_expires_at(),
            }),
        }
    }
}

/// Decode a b64url 32-byte enrollment challenge.
pub fn parse_challenge(s: &str) -> Result<[u8; 32]> {
    Ok(b64url_decode_fixed::<32>(s)?)
}
