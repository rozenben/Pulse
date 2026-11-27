//! The messaging engine: send and receive pipelines over an [`Api`].
//!
//! Receive order for one `message.new` item (§7.3, §17.6, INV-27, INV-34):
//!
//! 1. parse the forwarded assertion envelope (malformed → drop);
//! 2. check 4 first (cheap): a single `MESSAGE_SEND` whose target is the
//!    conversation the item is routed to;
//! 3. resolve the sender from the *verified* ledger of `actor_id` (which
//!    must be the routed sender); the credential must be ledgered and its
//!    device must be the routed sender device;
//! 4. check 5 + capsule: decrypt the capsule on the Double Ratchet session
//!    bound to that credential's ledgered identity key — a capsule carried
//!    by any other session does not decrypt;
//! 5. checks 1–3: `SHA-256(C)` against the capsule and the assertion, open
//!    `C` (AEAD + commitment), ASK signature against the ledgered key and
//!    the credential's live window at `client_ts`;
//! 6. persist the message with its evidence tuple and the ratchet state,
//!    and only then ack.
//!
//! Any failure rolls the ratchet state back, records a report, and the
//! item is neither rendered nor acked. Transport errors (e.g. the ledger is
//! unreachable) leave the item pending: it is neither dropped nor acked.

use std::path::PathBuf;

use pulse_core::encoding::{b64url_decode, b64url_encode, Sha256Hash};
use pulse_core::envelope::{Envelope, ParsedEnvelope};
use pulse_core::evidence::EvidenceTuple;
use pulse_core::ledger::{LedgerCredential, LedgerView};
use pulse_core::ratchet::{PeerIdentity, RatchetMessage};
use pulse_core::sealed::{self, BodyKind};
use pulse_core::types::{ActionType, Target, TargetType};
use pulse_core::verify::{self, LiveWindow};
use pulse_sim::requests::SingleRequest;
use pulse_sim::Device;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::api::{Api, ControlItem, InboxItem, Incoming};
use crate::error::{invalid, ClientError, Result};
use crate::ledger::LedgerCache;
use crate::store::{Direction, MessageStatus, Report, Sealed, Store, StoredMessage, Tombstone};
use crate::timeline::{self, Entry};

/// Result of processing one delivered item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ItemOutcome {
    /// All checks passed; stored with its evidence tuple, then acked.
    Accepted { message_id: String, acked: bool },
    /// Already stored earlier (same digest); acked again.
    Duplicate { message_id: String, acked: bool },
    /// A check failed: reported, never rendered, never acked.
    Dropped { report: Report },
    /// An E2EE control message was processed.
    Control { control_id: String, applied: bool },
    /// A notice the engine does not act on (left queued).
    Ignored { item_id: String, kind: String },
}

/// What the sender keeps after `POST /v1/messages`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SentRecord {
    pub message_id: String,
    pub conversation_id: String,
    pub conversation_seq: i64,
    pub assertion_id: String,
    pub digest: String,
    pub missing_capsules: Vec<String>,
}

/// Body of a delete-for-everyone control (inside the ratchet).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlBody {
    pub v: u32,
    #[serde(rename = "type")]
    pub kind: String,
    pub conversation_id: String,
    pub control_id: String,
    /// Digest (`action_hash`) of the message to delete.
    pub target_digest: String,
}

/// A recipient device of a send (from the verified ledgers).
#[derive(Debug, Clone)]
pub(crate) struct Target1 {
    pub(crate) credential_id: String,
    pub(crate) device_id: String,
}

/// A verification failure: stable code + detail.
pub(crate) struct Drop(pub(crate) String, pub(crate) String);

impl Drop {
    pub(crate) fn new(code: &str, detail: impl Into<String>) -> Self {
        Drop(code.into(), detail.into())
    }
}

impl From<verify::VerifyError> for Drop {
    fn from(e: verify::VerifyError) -> Self {
        Drop(e.code().into(), e.to_string())
    }
}

/// Either a drop (report) or a hard error (leave pending).
pub(crate) enum Fail {
    Drop(Drop),
    Hard(ClientError),
}

impl From<Drop> for Fail {
    fn from(d: Drop) -> Self {
        Fail::Drop(d)
    }
}

/// Successful verification of an inbox item.
struct Verified {
    digest: Sha256Hash,
    content_hash: Sha256Hash,
    credential_id: String,
    client_ts: i64,
    text: String,
    evidence: EvidenceTuple,
    /// A grace grant on a native single `MESSAGE_SEND` (a candidate anchor).
    grant: Option<pulse_core::payload::GraceGrant>,
}

/// The client: one simulated device, its local store and a transport.
pub struct Client<A: Api> {
    pub api: A,
    pub device: Device,
    device_path: Option<PathBuf>,
    pub store: Store,
    ledgers: LedgerCache,
    /// Sender-side quick-send state (§5.6.5, §5.6.7).
    pub(crate) grace: crate::grace::GraceState,
}

pub(crate) fn new_uuid7(now_ms: i64) -> String {
    let mut r = [0u8; 10];
    OsRng.fill_bytes(&mut r);
    pulse_core::ids::uuid_v7(now_ms.max(0) as u64, r).to_string()
}

/// Liveness window of a ledgered credential.
pub fn live_window(c: &LedgerCredential) -> LiveWindow {
    LiveWindow {
        from_ms: c.added_ts,
        until_ms: c.ended_ts,
    }
}

/// Peer identity of a ledgered credential (whether or not still live; the
/// liveness at the assertion time is check 3's business).
pub(crate) fn peer_of(view: &LedgerView, c: &LedgerCredential) -> Option<PeerIdentity> {
    Some(PeerIdentity {
        user_id: view.user_id.clone(),
        device_id: c.device_id.clone(),
        credential_id: c.credential_id.clone(),
        identity_key: c.identity_key.clone()?,
    })
}

impl<A: Api> Client<A> {
    /// A client for a bound simulated device. `device_path`, if given, is
    /// where the device (ASK counter, ratchet state) is persisted after
    /// every state change, always before an ack or a submit.
    pub fn new(api: A, device: Device, device_path: Option<PathBuf>, store: Store) -> Result<Self> {
        if device
            .identity()
            .and_then(|i| i.device_id.as_ref())
            .is_none()
        {
            return invalid("device is not bound to a server identity (user, credential, device)");
        }
        let mut device = device;
        // App start: a chain from a previous run is dead (the app was
        // killed and its socket is gone, §5.6.5). Destroy its GK.
        device.end_grace();
        Ok(Client {
            api,
            device,
            device_path,
            store,
            ledgers: LedgerCache::new(),
            grace: crate::grace::GraceState::default(),
        })
    }

    pub(crate) fn me(&self) -> (String, String, String) {
        let i = self.device.identity().expect("checked in new");
        (
            i.user_id.clone(),
            i.credential_id.clone(),
            i.device_id.clone().expect("checked in new"),
        )
    }

    pub(crate) fn persist_device(&self) -> Result<()> {
        if let Some(p) = &self.device_path {
            self.device.save(p)?;
        }
        Ok(())
    }

    /// The local message store.
    pub fn store(&self) -> &Store {
        &self.store
    }

    /// Drop cached ledger views (pins stay).
    pub fn refresh_ledgers(&mut self) {
        self.ledgers.invalidate();
    }

    pub(crate) fn ledger(&mut self, user_id: &str, need: Option<&str>) -> Result<LedgerView> {
        self.ledgers.get(&mut self.api, &self.store, user_id, need)
    }

    /// Every live credential of every member (from verified ledgers),
    /// except this one, with an E2EE session established from a bundle
    /// verified against the same ledger. Credentials without a bundle are
    /// left out (the server reports them as missing capsules).
    pub(crate) fn delivery_targets(&mut self, conversation_id: &str) -> Result<Vec<Target1>> {
        let (me_user, me_cred, _) = self.me();
        let info = self.api.conversation(conversation_id)?;
        if !info.members.contains(&me_user) {
            return invalid("not a member of this conversation");
        }
        let mut out = Vec::new();
        for user in &info.members {
            let view = self.ledger(user, None)?;
            let live: Vec<&LedgerCredential> = view
                .credentials
                .iter()
                .filter(|c| {
                    c.is_live()
                        && c.credential_id != me_cred
                        && c.device_id.is_some()
                        && c.identity_key.is_some()
                })
                .collect();
            let need_session = live.iter().any(|c| {
                !self
                    .device
                    .e2ee_store_mut()
                    .map(|s| s.has_session(&c.credential_id))
                    .unwrap_or(false)
            });
            if need_session {
                for b in self.api.prekey_bundles(user)? {
                    let has = self.device.e2ee_store_mut()?.has_session(&b.credential_id);
                    if !has && live.iter().any(|c| c.credential_id == b.credential_id) {
                        // A bundle that does not verify against the ledger is skipped.
                        let _ = self.device.session_init_with_view(&b, &view);
                    }
                }
            }
            for c in live {
                if self.device.e2ee_store_mut()?.has_session(&c.credential_id) {
                    out.push(Target1 {
                        credential_id: c.credential_id.clone(),
                        device_id: c.device_id.clone().expect("filtered"),
                    });
                }
            }
        }
        Ok(out)
    }

    /// Send a text message: seal `C`, sign `MESSAGE_SEND` (one biometric
    /// prompt), only then encrypt capsules, submit, keep the evidence tuple.
    pub fn send_text(
        &mut self,
        conversation_id: &str,
        text: &str,
        biometric_ok: bool,
    ) -> Result<SentRecord> {
        let (me_user, me_cred, me_dev) = self.me();
        let targets = self.delivery_targets(conversation_id)?;
        let ch = self.api.challenge(ActionType::MessageSend.as_str())?;
        let p = sealed::pad(BodyKind::Text, text.as_bytes())?;
        let s = sealed::seal(&p, conversation_id, &me_cred)?;
        let now = self.api.now_ms();
        let signed = self.device.sign_action(
            &SingleRequest {
                action_type: Some(ActionType::MessageSend),
                mgmt_type: None,
                target: Target::new(TargetType::Conversation, conversation_id)?,
                content_hash: s.content_hash.to_wire(),
                challenge_id: ch.challenge_id,
                challenge: ch.challenge,
                client_action_id: None,
                client_ts: Some(now),
                grace: None,
                force_seq: None,
            },
            biometric_ok,
            now,
        )?;
        let parsed = signed.envelope.clone().validate()?;
        let creds: Vec<String> = targets.iter().map(|t| t.credential_id.clone()).collect();
        let capsules = self
            .device
            .encrypt_capsules(&parsed, &s.capsule(), &creds)?;
        // Counter and ratchet state are durable before anything leaves.
        self.persist_device()?;
        let envelope = serde_json::to_value(&signed.envelope)?;
        let envs: Vec<Value> = capsules
            .iter()
            .zip(&targets)
            .map(|(c, t)| json!({"device_id": t.device_id, "capsule": c.message}))
            .collect();
        let body = json!({
            "conversation_id": conversation_id,
            "ciphertext": b64url_encode(&s.c),
            "recipient_envelopes": envs,
            "action_assertion": envelope,
        });
        let ack = self.api.submit_message(&body)?;
        if ack.conversation_id != conversation_id {
            return invalid("server acknowledged another conversation");
        }
        let evidence =
            EvidenceTuple::from_sealed(&s, &p, envelope, None, ack.bav_receipt_sig.clone());
        let digest = Sha256Hash::parse(&signed.digest)?;
        let rec = StoredMessage {
            message_id: ack.message_id.clone(),
            conversation_id: conversation_id.into(),
            conversation_seq: Some(ack.conversation_seq),
            direction: Direction::Out,
            sender_user_id: me_user,
            sender_device_id: me_dev,
            sender_credential_id: me_cred,
            assertion_id: ack.assertion_id.clone(),
            digest: digest.to_wire(),
            evidence_id: EvidenceTuple::evidence_id(&digest, &s.content_hash).to_wire(),
            status: MessageStatus::Verified,
            client_ts: now,
            server_ts: ack.server_ts,
            deleted_at: None,
            content: Some(Sealed {
                text: text.into(),
                evidence,
                grace: None,
            }),
        };
        // An idempotent retry returns the original message: keep one row.
        if self.store.message_by_digest(&rec.digest)?.is_none() {
            self.store.insert_message(&rec)?;
        }
        Ok(SentRecord {
            message_id: ack.message_id,
            conversation_id: conversation_id.into(),
            conversation_seq: ack.conversation_seq,
            assertion_id: ack.assertion_id,
            digest: rec.digest,
            missing_capsules: ack.missing_capsules,
        })
    }

    /// Fetch everything queued for this device and process it.
    pub fn sync(&mut self) -> Result<Vec<ItemOutcome>> {
        let items = self.api.fetch()?;
        let mut out = Vec::with_capacity(items.len());
        for it in items {
            out.push(match it {
                Incoming::Message(m) => self.process_message(&m)?,
                Incoming::Notice(n) if n.kind == "message.control" => {
                    let mut c: ControlItem = serde_json::from_value(n.body.clone())
                        .map_err(|e| ClientError::Invalid(format!("control item: {e}")))?;
                    c.item_id = n.item_id.clone();
                    self.process_control(&c)?
                }
                Incoming::Notice(n) => ItemOutcome::Ignored {
                    item_id: n.item_id,
                    kind: n.kind,
                },
            });
        }
        Ok(out)
    }

    pub(crate) fn report(&mut self, item: &InboxItem, d: Drop) -> Result<ItemOutcome> {
        let r = Report {
            message_id: item.message_id.clone(),
            conversation_id: item.conversation_id.clone(),
            conversation_seq: Some(item.conversation_seq),
            sender_user_id: item.sender_user_id.clone(),
            sender_device_id: item.sender_device_id.clone(),
            assertion_id: item.assertion_id.clone(),
            code: d.0,
            detail: d.1,
            reported_at: self.api.now_ms(),
        };
        self.store.add_report(&r)?;
        Ok(ItemOutcome::Dropped { report: r })
    }

    pub(crate) fn ack(&mut self, message_id: &str) -> bool {
        // A failed ack is retried at the next sync (the item is redelivered
        // and recognised as a duplicate of a verified, stored message).
        self.api.ack(message_id).is_ok()
    }

    /// Process one `message.new` item: verify, persist, then ack.
    pub fn process_message(&mut self, item: &InboxItem) -> Result<ItemOutcome> {
        if let Some(r) = self
            .store
            .reports()?
            .into_iter()
            .find(|r| r.message_id == item.message_id)
        {
            return Ok(ItemOutcome::Dropped { report: r });
        }
        if let Some(m) = self.store.message(&item.message_id)? {
            // Same message id: only a byte-identical assertion is the same message.
            let same = Envelope::parse_json(&item.assertion.to_string())
                .map(|e| pulse_core::digest::assertion_digest(&e.payload).to_wire() == m.digest)
                .unwrap_or(false);
            if !same {
                return self.report(
                    item,
                    Drop::new(
                        "MESSAGE_ID_REUSED",
                        "a stored message id arrived with another assertion",
                    ),
                );
            }
            let acked = self.ack(&item.message_id);
            return Ok(ItemOutcome::Duplicate {
                message_id: m.message_id,
                acked,
            });
        }
        if crate::grace_recv::is_grace_item(item) {
            return self.process_grace(item);
        }
        let snapshot = self.device.e2ee_store_ref().cloned();
        match self.verify(item) {
            Ok(v) => self.accept(item, v),
            Err(f) => {
                if let Some(s) = snapshot {
                    *self.device.e2ee_store_mut()? = s;
                }
                match f {
                    Fail::Drop(d) => self.report(item, d),
                    Fail::Hard(e) => Err(e),
                }
            }
        }
    }

    fn verify(&mut self, item: &InboxItem) -> std::result::Result<Verified, Fail> {
        let env: ParsedEnvelope = Envelope::parse_json(&item.assertion.to_string())
            .map_err(|e| Drop::new("ASSERTION_MALFORMED", e.to_string()))?;
        // Check 4 (target and action type) first: it needs no keys.
        verify::check_target(&env.payload, ActionType::MessageSend, &item.conversation_id)
            .map_err(Drop::from)?;
        let common = env.payload.common().clone();
        if common.actor_id != item.sender_user_id {
            return Err(Drop::new(
                "SENDER_MISMATCH",
                "assertion actor is not the routed sender",
            )
            .into());
        }
        let view = match self.ledger(&common.actor_id, Some(&common.credential_id)) {
            Ok(v) => v,
            Err(e @ ClientError::Ledger { .. }) => {
                return Err(Drop::new(&e.code(), e.to_string()).into())
            }
            Err(e) => return Err(Fail::Hard(e)),
        };
        // Check 3 (part): the signing credential must be in the sender's ledger.
        let Some(cred) = view.credential(&common.credential_id).cloned() else {
            return Err(Drop::new(
                "CREDENTIAL_NOT_LEDGERED",
                "signing credential is not in the sender's device ledger",
            )
            .into());
        };
        if cred.device_id.as_deref() != Some(item.sender_device_id.as_str()) {
            return Err(Drop::new(
                "SENDER_MISMATCH",
                "routed sender device is not the credential's device",
            )
            .into());
        }
        let Some(peer) = peer_of(&view, &cred) else {
            return Err(Drop::new(
                "CREDENTIAL_NOT_LEDGERED",
                "credential has no ledgered identity key",
            )
            .into());
        };
        // Check 5: the capsule must decrypt on the session cross-bound to
        // this credential's ledgered identity key.
        let rm: RatchetMessage = serde_json::from_value(item.capsule.clone())
            .map_err(|e| Drop::new("CAPSULE_MALFORMED", e.to_string()))?;
        let store = self
            .device
            .e2ee_store_mut()
            .map_err(|e| Fail::Hard(e.into()))?;
        let capsule = store.decrypt_capsule(&peer, &rm).map_err(|e| {
            Drop::new(
                "CAPSULE_SESSION_MISMATCH",
                format!("capsule is not from the signing credential's session: {e}"),
            )
        })?;
        // Checks 1, 2 and 3 (signature + live window at client_ts).
        let c = b64url_decode(&item.sealed_content)
            .map_err(|_| Drop::new("SEALED_CONTENT_INVALID", "sealed content encoding"))?;
        let ask = b64url_decode(&cred.public_key)
            .ok()
            .and_then(|d| pulse_core::sig::public_key_from_spki(&d).ok())
            .ok_or_else(|| Drop::new("CREDENTIAL_NOT_LEDGERED", "ledgered public key invalid"))?;
        let (opened, digest) = verify::verify_message(
            &c,
            &capsule,
            &env,
            &ask,
            &live_window(&cred),
            &item.conversation_id,
        )
        .map_err(Drop::from)?;
        let text = match (opened.kind, String::from_utf8(opened.body.clone())) {
            (BodyKind::Text, Ok(t)) => t,
            (BodyKind::Text, Err(_)) => {
                return Err(Drop::new("SEALED_CONTENT_INVALID", "text is not UTF-8").into())
            }
            _ => "[attachment]".into(),
        };
        let evidence = EvidenceTuple {
            v: 1,
            p: b64url_encode(&opened.p),
            r: b64url_encode(&opened.r),
            k_c: b64url_encode(&capsule.k_c),
            ver: opened.header.ver,
            commit: b64url_encode(&opened.header.commit),
            iv: b64url_encode(&opened.header.iv),
            assertion: item.assertion.clone(),
            batch_index: None,
            bav_receipt_sig: (!item.bav_receipt_sig.is_empty())
                .then(|| item.bav_receipt_sig.clone()),
        };
        // Only a native credential can anchor grace (web/WebAuthn cannot).
        let grant = match (&env.envelope.format, &env.payload) {
            (
                pulse_core::envelope::Format::Native,
                pulse_core::payload::SignedPayload::Single(a),
            ) => a.grace.clone(),
            _ => None,
        };
        Ok(Verified {
            digest,
            content_hash: capsule.content_hash,
            credential_id: cred.credential_id,
            client_ts: common.client_ts,
            text,
            evidence,
            grant,
        })
    }

    fn accept(&mut self, item: &InboxItem, v: Verified) -> Result<ItemOutcome> {
        if self.store.message_by_digest(&v.digest.to_wire())?.is_some() {
            // A verified assertion replayed under a new message id.
            return self.report(
                item,
                Drop::new(
                    "DUPLICATE_ASSERTION",
                    "assertion already delivered under another message id",
                ),
            );
        }
        let deleted = self
            .store
            .tombstone(&item.conversation_id, &v.digest.to_wire())?
            .is_some_and(|t| t.sender_user_id == item.sender_user_id);
        let (my_user, _, _) = self.me();
        let now = self.api.now_ms();
        let grant = v.grant.clone();
        let rec = StoredMessage {
            message_id: item.message_id.clone(),
            conversation_id: item.conversation_id.clone(),
            conversation_seq: Some(item.conversation_seq),
            direction: if item.sender_user_id == my_user {
                Direction::Out
            } else {
                Direction::In
            },
            sender_user_id: item.sender_user_id.clone(),
            sender_device_id: item.sender_device_id.clone(),
            sender_credential_id: v.credential_id,
            assertion_id: item.assertion_id.clone(),
            digest: v.digest.to_wire(),
            evidence_id: EvidenceTuple::evidence_id(&v.digest, &v.content_hash).to_wire(),
            status: MessageStatus::Verified,
            client_ts: v.client_ts,
            server_ts: item.server_ts,
            deleted_at: deleted.then_some(now),
            content: (!deleted).then_some(Sealed {
                text: v.text,
                evidence: v.evidence,
                grace: None,
            }),
        };
        // Evidence and ratchet state are durable before the ack (INV-34).
        self.store.insert_message(&rec)?;
        if let Some(g) = grant {
            self.record_anchor(&rec, &item.assertion, g)?;
        }
        self.persist_device()?;
        let acked = self.ack(&item.message_id);
        Ok(ItemOutcome::Accepted {
            message_id: rec.message_id,
            acked,
        })
    }

    /// Process a `message.control` item (delete for everyone, §17.9). The
    /// control is authentic only if it decrypts on the session bound to a
    /// ledgered credential of the routed sender device.
    pub fn process_control(&mut self, item: &ControlItem) -> Result<ItemOutcome> {
        let view = self.ledger(&item.sender_user_id, None)?;
        let peer = view
            .credentials
            .iter()
            .filter(|c| c.device_id.as_deref() == Some(item.sender_device_id.as_str()))
            .find_map(|c| peer_of(&view, c));
        let now = self.api.now_ms();
        let Some(peer) = peer else {
            return self.drop_control(item, "control sender device is not in the sender's ledger");
        };
        let snapshot = self.device.e2ee_store_ref().cloned();
        let body = self
            .device
            .e2ee_store_mut()?
            .decrypt_control(&peer, &item.capsule)
            .ok()
            .and_then(|b| serde_json::from_slice::<ControlBody>(&b).ok())
            .filter(|b| {
                b.v == 1
                    && b.kind == "DELETE_FOR_EVERYONE"
                    && b.conversation_id == item.conversation_id
                    && b.control_id == item.control_id
            });
        let Some(body) = body else {
            if let Some(s) = snapshot {
                *self.device.e2ee_store_mut()? = s;
            }
            return self.drop_control(
                item,
                "control message failed to decrypt or does not match its routing",
            );
        };
        let mut applied = false;
        if self.store.see_control(&body.control_id, now)? {
            match self.store.message_by_digest(&body.target_digest)? {
                Some(m)
                    if m.sender_user_id == item.sender_user_id
                        && m.conversation_id == body.conversation_id =>
                {
                    applied = self.store.mark_deleted(&m.message_id, now)?;
                }
                Some(_) => {}
                None => {
                    // The message may arrive later: it is then stored deleted.
                    let t = Tombstone {
                        sender_user_id: item.sender_user_id.clone(),
                        control_id: body.control_id.clone(),
                    };
                    self.store.add_tombstone(
                        &body.conversation_id,
                        &body.target_digest,
                        &t,
                        now,
                    )?;
                    applied = true;
                }
            }
        }
        self.persist_device()?;
        let _ = self.api.ack_notice(&item.item_id);
        Ok(ItemOutcome::Control {
            control_id: body.control_id,
            applied,
        })
    }

    fn drop_control(&mut self, item: &ControlItem, detail: &str) -> Result<ItemOutcome> {
        let r = Report {
            message_id: format!("control:{}", item.control_id),
            conversation_id: item.conversation_id.clone(),
            conversation_seq: None,
            sender_user_id: item.sender_user_id.clone(),
            sender_device_id: item.sender_device_id.clone(),
            assertion_id: String::new(),
            code: "CONTROL_INVALID".into(),
            detail: detail.into(),
            reported_at: self.api.now_ms(),
        };
        self.store.add_report(&r)?;
        // A forged control is dropped from the queue (it can never become valid).
        let _ = self.api.ack_notice(&item.item_id);
        Ok(ItemOutcome::Dropped { report: r })
    }

    /// Delete one of our own messages for everyone: an E2EE control to
    /// every delivery target, and the server drops it if still queued.
    pub fn delete_for_everyone(&mut self, message_id: &str) -> Result<String> {
        let (me_user, _, _) = self.me();
        let Some(m) = self.store.message(message_id)? else {
            return invalid("unknown message");
        };
        if m.direction != Direction::Out || m.sender_user_id != me_user {
            return invalid("only your own messages can be deleted for everyone");
        }
        let targets = self.delivery_targets(&m.conversation_id)?;
        let now = self.api.now_ms();
        let control_id = new_uuid7(now);
        let body = serde_json::to_vec(&ControlBody {
            v: 1,
            kind: "DELETE_FOR_EVERYONE".into(),
            conversation_id: m.conversation_id.clone(),
            control_id: control_id.clone(),
            target_digest: m.digest.clone(),
        })?;
        let mut envs = Vec::with_capacity(targets.len());
        for t in &targets {
            let rm = self
                .device
                .e2ee_store_mut()?
                .encrypt_control(&t.credential_id, &body)?;
            envs.push(json!({"device_id": t.device_id, "capsule": rm}));
        }
        self.persist_device()?;
        self.api.submit_control(
            &m.conversation_id,
            &json!({"control_id": control_id, "drop_message_id": m.message_id, "recipient_envelopes": envs}),
        )?;
        self.store.see_control(&control_id, now)?;
        self.store.mark_deleted(&m.message_id, now)?;
        Ok(control_id)
    }

    /// The rendered timeline of a conversation (verified messages,
    /// deletions and "N messages were not delivered" gaps).
    pub fn timeline(&self, conversation_id: &str) -> Result<Vec<Entry>> {
        let rows = self.store.messages(conversation_id)?;
        let mut links = std::collections::HashMap::new();
        for m in rows.iter().filter(|m| m.status == MessageStatus::Grace) {
            if let Some(l) = self.store.grace_link(&m.message_id)? {
                // Linked only if the anchor itself is stored and verified.
                if let Some(a) = self.store.message(&l.anchor_message_id)? {
                    if a.status == MessageStatus::Verified && a.conversation_id == m.conversation_id
                    {
                        links.insert(m.message_id.clone(), l);
                    }
                }
            }
        }
        Ok(timeline::build(&rows, &links))
    }
}
