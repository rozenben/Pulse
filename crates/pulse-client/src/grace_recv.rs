//! Recipient side of grace (§5.6.3, §5.6.7, INV-27).
//!
//! A grace message is accepted only if, in addition to the §7.3 checks
//! that apply to it (capsule on the session bound to the signing
//! credential, `SHA-256(C)` against capsule and assertion, `C` opens,
//! credential live, target is this conversation):
//!
//! * its anchor is stored here, fully verified, and carried a grant;
//! * the grant is within *this device's own* policy copy and the hard
//!   maximums (a looser grant forwarded by a compromised server fails);
//! * the GK signature verifies against the anchor's `gk_pub`;
//! * `grace_index` is the next index and `≤ y_max`, `prev_digest` links;
//! * `client_ts − anchor.client_ts ≤ x_s · 1000`;
//! * the content is text and `C` is at most 4 KB;
//! * the chain was not ended locally ("Require verification", policy
//!   change, a newer anchor from the same credential).
//!
//! Anything else is dropped and reported; it is never rendered.

use pulse_core::encoding::{b64url_decode, b64url_encode, Sha256Hash};
use pulse_core::envelope::GraceEnvelope;
use pulse_core::evidence::EvidenceTuple;
use pulse_core::payload::{GraceGrant, GracePayload};
use pulse_core::ratchet::RatchetMessage;
use pulse_core::sealed::BodyKind;
use pulse_core::verify::{self, AnchorInfo, RecipientPolicy};
use serde_json::Value;

use crate::api::{Api, InboxItem};
use crate::engine::{live_window, peer_of, Client, Drop, Fail, ItemOutcome};
use crate::error::{ClientError, Result};
use crate::store::{Direction, MessageStatus, Sealed, StoredMessage};
use crate::store_grace::{ChainRecord, GraceEvidence, GraceLink};

/// Whether the forwarded assertion is a grace envelope. Decided from the
/// signed payload, never from the server's routing hints.
pub fn is_grace_item(item: &InboxItem) -> bool {
    item.assertion
        .get("signed_payload")
        .and_then(|p| p.get("action_type"))
        .and_then(Value::as_str)
        == Some("MESSAGE_SEND_GRACE")
}

struct GraceVerified {
    payload: GracePayload,
    digest: Sha256Hash,
    chain: ChainRecord,
    text: String,
    evidence: EvidenceTuple,
}

fn gdrop(detail: &str) -> Fail {
    Drop::new("GRACE_CHAIN_INVALID", detail).into()
}

impl<A: Api> Client<A> {
    /// Record the chain a verified anchor opens. A new anchor from the same
    /// credential ends its earlier chains (§5.6.1).
    pub(crate) fn record_anchor(
        &mut self,
        rec: &StoredMessage,
        envelope: &Value,
        grant: GraceGrant,
    ) -> Result<()> {
        self.store.add_chain(&ChainRecord {
            anchor_assertion_id: rec.assertion_id.clone(),
            conversation_id: rec.conversation_id.clone(),
            sender_user_id: rec.sender_user_id.clone(),
            sender_credential_id: rec.sender_credential_id.clone(),
            anchor_message_id: rec.message_id.clone(),
            anchor_digest: rec.digest.clone(),
            anchor_client_ts: rec.client_ts,
            grant,
            anchor_envelope: envelope.clone(),
            next_index: 1,
            last_digest: rec.digest.clone(),
            chain: Vec::new(),
            ended_reason: None,
        })?;
        self.store
            .end_other_chains(&rec.sender_credential_id, &rec.assertion_id, "new_anchor")
    }

    /// Verify, persist and ack one grace message (or drop and report it).
    pub(crate) fn process_grace(&mut self, item: &InboxItem) -> Result<ItemOutcome> {
        let snapshot = self.device.e2ee_store_ref().cloned();
        match self.verify_grace(item) {
            Ok(v) => self.accept_grace(item, v),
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

    fn verify_grace(&mut self, item: &InboxItem) -> std::result::Result<GraceVerified, Fail> {
        let (payload, sig) = GraceEnvelope::parse_json(&item.assertion.to_string())
            .map_err(|e| Drop::new("ASSERTION_MALFORMED", e.to_string()))?;
        // Check 4: this conversation, from the routed sender.
        if payload.target.id != item.conversation_id {
            return Err(
                Drop::new("TARGET_MISMATCH", "grace target is not this conversation").into(),
            );
        }
        if payload.actor_id != item.sender_user_id {
            return Err(Drop::new(
                "SENDER_MISMATCH",
                "assertion actor is not the routed sender",
            )
            .into());
        }
        // The anchor must be here, verified, and carry a grant.
        let Some(chain) = self
            .store
            .chain(&payload.anchor_assertion_id)
            .map_err(Fail::Hard)?
        else {
            return Err(Drop::new(
                "GRACE_ANCHOR_MISSING",
                "no verified anchor for this grace message",
            )
            .into());
        };
        match self
            .store
            .message(&chain.anchor_message_id)
            .map_err(Fail::Hard)?
        {
            Some(a)
                if a.status == MessageStatus::Verified
                    && a.conversation_id == item.conversation_id => {}
            _ => {
                return Err(Drop::new(
                    "GRACE_ANCHOR_MISSING",
                    "anchor is not a stored verified message",
                )
                .into())
            }
        }
        if let Some(r) = &chain.ended_reason {
            return Err(Drop::new("GRACE_CHAIN_ENDED", format!("chain ended locally: {r}")).into());
        }
        // Grant against this device's own policy copy (not the server's).
        let own = self
            .store
            .effective_policy(&item.conversation_id)
            .map_err(Fail::Hard)?;
        if own.is_off() {
            return Err(Drop::new("GRACE_POLICY_EXCEEDED", "grace is off for this chat").into());
        }
        let anchor = AnchorInfo {
            assertion_id: chain.anchor_assertion_id.clone(),
            digest: Sha256Hash::parse(&chain.anchor_digest).map_err(|e| Fail::Hard(e.into()))?,
            actor_id: chain.sender_user_id.clone(),
            credential_id: chain.sender_credential_id.clone(),
            conversation_id: chain.conversation_id.clone(),
            client_ts: chain.anchor_client_ts,
            grant: chain.grant.clone(),
        };
        let policy = RecipientPolicy {
            x_s: own.x,
            y_max: own.y,
        };
        if verify::check_grant(&anchor, &policy).is_err() {
            return Err(Drop::new(
                "GRACE_POLICY_EXCEEDED",
                "grant is looser than this device's policy",
            )
            .into());
        }
        let prev = Sha256Hash::parse(&chain.last_digest).map_err(|e| Fail::Hard(e.into()))?;
        let digest =
            verify::check_grace_link(&anchor, &policy, chain.next_index, &prev, &payload, &sig)
                .map_err(Drop::from)?;
        // The signing credential is still ledgered and live; capsule on its session.
        let view = match self.ledger(&payload.actor_id, Some(&payload.credential_id)) {
            Ok(v) => v,
            Err(e @ ClientError::Ledger { .. }) => {
                return Err(Drop::new(&e.code(), e.to_string()).into())
            }
            Err(e) => return Err(Fail::Hard(e)),
        };
        let cred = view
            .credential(&payload.credential_id)
            .cloned()
            .ok_or_else(|| {
                Drop::new("CREDENTIAL_NOT_LEDGERED", "signing credential not ledgered")
            })?;
        if cred.device_id.as_deref() != Some(item.sender_device_id.as_str()) {
            return Err(Drop::new(
                "SENDER_MISMATCH",
                "routed sender device is not the credential's device",
            )
            .into());
        }
        let w = live_window(&cred);
        if payload.client_ts < w.from_ms || w.until_ms.is_some_and(|u| payload.client_ts >= u) {
            return Err(Drop::new(
                "CREDENTIAL_NOT_LIVE",
                "credential not live at grace client_ts",
            )
            .into());
        }
        let peer = peer_of(&view, &cred)
            .ok_or_else(|| Drop::new("CREDENTIAL_NOT_LEDGERED", "no ledgered identity key"))?;
        let rm: RatchetMessage = serde_json::from_value(item.capsule.clone())
            .map_err(|e| Drop::new("CAPSULE_MALFORMED", e.to_string()))?;
        let capsule = self
            .device
            .e2ee_store_mut()
            .map_err(|e| Fail::Hard(e.into()))?
            .decrypt_capsule(&peer, &rm)
            .map_err(|e| {
                Drop::new(
                    "CAPSULE_SESSION_MISMATCH",
                    format!("capsule not on the credential's session: {e}"),
                )
            })?;
        let c = b64url_decode(&item.sealed_content)
            .map_err(|_| Drop::new("SEALED_CONTENT_INVALID", "sealed content encoding"))?;
        let signed_hash = Sha256Hash::parse(&payload.content_hash)
            .map_err(|_| Drop::new("ASSERTION_MALFORMED", "content_hash"))?;
        verify::check_content_hash(&c, &capsule, &signed_hash).map_err(Drop::from)?;
        let opened =
            verify::check_open(&c, &capsule, &item.conversation_id, &payload.credential_id)
                .map_err(Drop::from)?;
        verify::check_grace_content(&c, &opened).map_err(Drop::from)?;
        let text = match (opened.kind, String::from_utf8(opened.body.clone())) {
            (BodyKind::Text, Ok(t)) => t,
            _ => return Err(gdrop("grace content must be UTF-8 text")),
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
        Ok(GraceVerified {
            payload,
            digest,
            chain,
            text,
            evidence,
        })
    }

    fn accept_grace(&mut self, item: &InboxItem, v: GraceVerified) -> Result<ItemOutcome> {
        let content_hash = Sha256Hash::parse(&v.payload.content_hash)?;
        let rec = StoredMessage {
            message_id: item.message_id.clone(),
            conversation_id: item.conversation_id.clone(),
            conversation_seq: Some(item.conversation_seq),
            direction: Direction::In,
            sender_user_id: item.sender_user_id.clone(),
            sender_device_id: item.sender_device_id.clone(),
            sender_credential_id: v.payload.credential_id.clone(),
            assertion_id: item.assertion_id.clone(),
            digest: v.digest.to_wire(),
            evidence_id: EvidenceTuple::evidence_id(&v.digest, &content_hash).to_wire(),
            status: MessageStatus::Grace,
            client_ts: v.payload.client_ts,
            server_ts: item.server_ts,
            deleted_at: None,
            content: Some(Sealed {
                text: v.text,
                evidence: v.evidence,
                grace: Some(GraceEvidence {
                    anchor_assertion_id: v.chain.anchor_assertion_id.clone(),
                    anchor_assertion: v.chain.anchor_envelope.clone(),
                    chain: v.chain.chain.clone(),
                }),
            }),
        };
        // Evidence, chain cursor and ratchet state are durable before the ack.
        self.store.insert_message(&rec)?;
        self.store.add_grace_link(
            &rec.message_id,
            &GraceLink {
                anchor_assertion_id: v.chain.anchor_assertion_id.clone(),
                anchor_message_id: v.chain.anchor_message_id.clone(),
                grace_index: v.payload.grace_index,
                y_max: v.chain.grant.y_max,
                x_s: v.chain.grant.x_s,
                anchor_client_ts: v.chain.anchor_client_ts,
            },
        )?;
        self.store.advance_chain(
            &v.chain.anchor_assertion_id,
            v.payload.grace_index,
            &v.digest.to_wire(),
            &item.assertion,
        )?;
        self.persist_device()?;
        let acked = self.ack(&item.message_id);
        Ok(ItemOutcome::Accepted {
            message_id: item.message_id.clone(),
            acked,
        })
    }
}
