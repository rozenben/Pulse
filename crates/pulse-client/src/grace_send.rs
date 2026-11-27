//! Quick send: anchor, grace follow-ups and the fallback to a strict send.

use pulse_core::encoding::{b64url_decode, b64url_encode, Sha256Hash};
use pulse_core::envelope::GraceEnvelope;
use pulse_core::evidence::EvidenceTuple;
use pulse_core::sealed::{self, BodyKind, GRACE_MAX_SEALED_LEN};
use pulse_core::types::{ActionType, Target, TargetType};
use pulse_sim::requests::{GraceAsk, GraceRequest, SingleRequest};
use pulse_sim::SimError;
use serde_json::{json, Value};

use crate::api::{Api, SendAck};
use crate::engine::{Client, SentRecord};
use crate::error::{invalid, ClientError, Result};
use crate::grace::{LiveChain, QuickSend, SendMode, CLIENT_MARGIN_MS, SETTING_ALWAYS_VERIFY};
use crate::store::{Direction, MessageStatus, Sealed, StoredMessage};
use crate::store_grace::{GraceEvidence, GraceLink};

/// What a send has already sealed (kept across a fallback: same `C`).
struct Prepared {
    p: Vec<u8>,
    s: sealed::Sealed,
    text: String,
}

fn grace_code(e: &ClientError) -> Option<String> {
    match e {
        ClientError::Api { code, .. } if code.starts_with("GRACE_") => Some(code.clone()),
        ClientError::Sim(SimError::GraceExpired) => Some("GRACE_EXPIRED".into()),
        ClientError::Sim(SimError::GraceLimitReached) => Some("GRACE_LIMIT_REACHED".into()),
        ClientError::Sim(SimError::GraceNotActive) => Some("GRACE_NOT_ACTIVE".into()),
        _ => None,
    }
}

impl<A: Api> Client<A> {
    /// Send a text message the way the composer does: with a live chain,
    /// as a grace message (no prompt); otherwise, or after any grace
    /// error, as a biometric-signed `MESSAGE_SEND` of the same `C` that
    /// asks for a grant and so may become the next anchor.
    pub fn quick_send(
        &mut self,
        conversation_id: &str,
        text: &str,
        biometric_ok: bool,
    ) -> Result<QuickSend> {
        let (_, me_cred, _) = self.me();
        let p = sealed::pad(BodyKind::Text, text.as_bytes())?;
        let s = sealed::seal(&p, conversation_id, &me_cred)?;
        let prep = Prepared {
            p,
            s,
            text: text.into(),
        };
        self.poll_grace_events();
        self.check_breakers(Some(conversation_id), Some(prep.s.c.len()));
        let mut fallback_from = None;
        if self.grace.live.is_some() {
            match self.send_grace_prepared(conversation_id, &prep) {
                Ok((sent, index)) => {
                    return Ok(QuickSend {
                        sent,
                        mode: SendMode::Grace,
                        grace_index: Some(index),
                        anchored: false,
                        fallback_from: None,
                        content_hash: prep.s.content_hash.to_wire(),
                        composer: self.composer(conversation_id),
                    })
                }
                Err(e) => {
                    // Any failed grace message ends the chain (INV-24).
                    self.end_local_chain("grace_rejected");
                    match grace_code(&e) {
                        Some(code) => fallback_from = Some(code),
                        None => return Err(e),
                    }
                }
            }
        }
        let (sent, anchored) = self.send_anchor_prepared(conversation_id, &prep, biometric_ok)?;
        Ok(QuickSend {
            sent,
            mode: SendMode::Verified,
            grace_index: None,
            anchored,
            fallback_from,
            content_hash: prep.s.content_hash.to_wire(),
            composer: self.composer(conversation_id),
        })
    }

    /// The grant to ask for on an anchor: the recipient's effective limits
    /// as synced (the BAV recomputes them; the recipient re-checks them).
    fn grant_for(&mut self, conversation_id: &str) -> Option<GraceAsk> {
        if self
            .store
            .setting(SETTING_ALWAYS_VERIFY)
            .ok()
            .flatten()
            .as_deref()
            == Some("1")
        {
            return None;
        }
        let info = self.api.grace_info(conversation_id).ok()?;
        if info.x_eff == 0 || info.y_eff == 0 || info.policy_version == 0 {
            return None;
        }
        Some(GraceAsk {
            x_s: info.x_eff.min(pulse_core::payload::GRACE_X_HARD_MAX),
            y_max: info.y_eff.min(pulse_core::payload::GRACE_Y_HARD_MAX),
            policy_version: info.policy_version,
        })
    }

    fn send_anchor_prepared(
        &mut self,
        conversation_id: &str,
        prep: &Prepared,
        biometric_ok: bool,
    ) -> Result<(SentRecord, bool)> {
        let targets = self.delivery_targets(conversation_id)?;
        let direct = self.api.conversation(conversation_id)?.kind == "DIRECT";
        let ask = if direct && prep.s.c.len() <= GRACE_MAX_SEALED_LEN {
            self.grant_for(conversation_id)
        } else {
            None
        };
        let ch = self.api.challenge(ActionType::MessageSend.as_str())?;
        let now = self.api.now_ms();
        self.grace.prompting = true;
        let signed = self.device.sign_action(
            &SingleRequest {
                action_type: Some(ActionType::MessageSend),
                mgmt_type: None,
                target: Target::new(TargetType::Conversation, conversation_id)?,
                content_hash: prep.s.content_hash.to_wire(),
                challenge_id: ch.challenge_id,
                challenge: ch.challenge,
                client_action_id: None,
                client_ts: Some(now),
                grace: ask,
                force_seq: None,
            },
            biometric_ok,
            now,
        );
        self.grace.prompting = false;
        let signed = signed?;
        // Signing a MESSAGE_SEND ended any previous chain in the keystore.
        self.grace.live = None;
        let parsed = signed.envelope.clone().validate()?;
        let creds: Vec<String> = targets.iter().map(|t| t.credential_id.clone()).collect();
        let capsules = self
            .device
            .encrypt_capsules(&parsed, &prep.s.capsule(), &creds)?;
        self.persist_device()?;
        let envelope = serde_json::to_value(&signed.envelope)?;
        let envs: Vec<Value> = capsules
            .iter()
            .zip(&targets)
            .map(|(c, t)| json!({"device_id": t.device_id, "capsule": c.message}))
            .collect();
        let body = json!({
            "conversation_id": conversation_id,
            "ciphertext": b64url_encode(&prep.s.c),
            "recipient_envelopes": envs,
            "action_assertion": envelope,
        });
        // Only a WebSocket anchor can carry a grant (the chain is bound to it).
        let mono_before = self.api.monotonic_ms();
        let ack = match signed.grace {
            Some(_) => self.api.submit_anchor(&body),
            None => self.api.submit_message(&body),
        };
        let ack = match ack {
            Ok(a) => a,
            Err(e) => {
                self.end_local_chain("anchor_rejected");
                return Err(e);
            }
        };
        let digest = Sha256Hash::parse(&signed.digest)?;
        let sent = self.store_outgoing(
            conversation_id,
            prep,
            &ack,
            envelope.clone(),
            digest,
            now,
            MessageStatus::Verified,
            None,
        )?;
        // Adopt the grant only if the server's answer is consistent with
        // what was signed; otherwise the chain is dead.
        let granted = match (&signed.grace, &ack.grace) {
            (Some(offer), Some(g))
                if g.anchor_assertion_id == ack.assertion_id
                    && g.x_s >= 1
                    && g.x_s <= offer.x_s
                    && g.y_max >= 1
                    && g.y_max <= offer.y_max =>
            {
                let window = (g.grace_expires_at - ack.server_ts).clamp(0, i64::from(g.x_s) * 1000);
                self.grace.live = Some(LiveChain {
                    conversation_id: conversation_id.into(),
                    anchor_assertion_id: ack.assertion_id.clone(),
                    anchor_message_id: ack.message_id.clone(),
                    anchor_envelope: envelope,
                    anchor_client_ts: now,
                    gk_pub: offer.gk_pub.clone(),
                    x_s: g.x_s,
                    y_max: g.y_max,
                    next_index: 1,
                    chain: Vec::new(),
                    mono_deadline: mono_before + window - CLIENT_MARGIN_MS,
                    wall_ref: self.api.now_ms(),
                    mono_ref: self.api.monotonic_ms(),
                });
                true
            }
            _ => false,
        };
        if !granted {
            // `grace: null`: destroy the GK (§5.6.4).
            self.device.end_grace();
            self.persist_device()?;
        }
        Ok((sent, granted))
    }

    fn send_grace_prepared(
        &mut self,
        conversation_id: &str,
        prep: &Prepared,
    ) -> Result<(SentRecord, u32)> {
        let chain = match &self.grace.live {
            Some(c) if c.conversation_id == conversation_id => c.clone(),
            _ => return Err(ClientError::Sim(SimError::GraceNotActive)),
        };
        let targets = self.delivery_targets(conversation_id)?;
        let now = self.api.now_ms();
        let sg = self.device.sign_grace(
            &GraceRequest {
                anchor_assertion_id: Some(chain.anchor_assertion_id.clone()),
                content_hash: prep.s.content_hash.to_wire(),
                content_len: Some(prep.s.c.len()),
                client_action_id: None,
                client_ts: Some(now),
            },
            now,
        )?;
        let env_value = serde_json::to_value(&sg.envelope)?;
        let (gp, sig) = GraceEnvelope::parse_json(&env_value.to_string())?;
        let gk = b64url_decode(&chain.gk_pub)
            .ok()
            .and_then(|d| pulse_core::sig::public_key_from_spki(&d).ok())
            .ok_or_else(|| ClientError::Invalid("chain gk_pub".into()))?;
        let mut envs = Vec::with_capacity(targets.len());
        for t in &targets {
            let m = self.device.e2ee_store_mut()?.encrypt_capsule_grace(
                &t.credential_id,
                &prep.s.capsule(),
                &gp,
                &sig,
                &gk,
            )?;
            envs.push(json!({"device_id": t.device_id, "capsule": m}));
        }
        self.persist_device()?;
        let body = json!({
            "conversation_id": conversation_id,
            "ciphertext": b64url_encode(&prep.s.c),
            "recipient_envelopes": envs,
            "grace_assertion": env_value,
        });
        let ack = self.api.submit_grace(&body)?;
        if ack.conversation_id != conversation_id {
            return invalid("server acknowledged another conversation");
        }
        let digest = Sha256Hash::parse(&sg.digest)?;
        let ge = GraceEvidence {
            anchor_assertion_id: chain.anchor_assertion_id.clone(),
            anchor_assertion: chain.anchor_envelope.clone(),
            chain: chain.chain.clone(),
        };
        let sent = self.store_outgoing(
            conversation_id,
            prep,
            &ack,
            env_value.clone(),
            digest,
            now,
            MessageStatus::Grace,
            Some(ge),
        )?;
        self.store.add_grace_link(
            &sent.message_id,
            &GraceLink {
                anchor_assertion_id: chain.anchor_assertion_id.clone(),
                anchor_message_id: chain.anchor_message_id.clone(),
                grace_index: sg.grace_index,
                y_max: chain.y_max,
                x_s: chain.x_s,
                anchor_client_ts: chain.anchor_client_ts,
            },
        )?;
        if let Some(c) = self.grace.live.as_mut() {
            c.next_index = sg.grace_index + 1;
            c.chain.push(env_value);
        }
        if sg.chain_ended {
            self.end_local_chain("limit_reached");
        }
        Ok((sent, sg.grace_index))
    }

    // Each argument is one stored field of the outgoing record.
    #[allow(clippy::too_many_arguments)]
    fn store_outgoing(
        &mut self,
        conversation_id: &str,
        prep: &Prepared,
        ack: &SendAck,
        envelope: Value,
        digest: Sha256Hash,
        client_ts: i64,
        status: MessageStatus,
        grace: Option<GraceEvidence>,
    ) -> Result<SentRecord> {
        if ack.conversation_id != conversation_id {
            return invalid("server acknowledged another conversation");
        }
        let (me_user, me_cred, me_dev) = self.me();
        let evidence = EvidenceTuple::from_sealed(
            &prep.s,
            &prep.p,
            envelope,
            None,
            ack.bav_receipt_sig.clone(),
        );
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
            evidence_id: EvidenceTuple::evidence_id(&digest, &prep.s.content_hash).to_wire(),
            status,
            client_ts,
            server_ts: ack.server_ts,
            deleted_at: None,
            content: Some(Sealed {
                text: prep.text.clone(),
                evidence,
                grace,
            }),
        };
        if self.store.message_by_digest(&rec.digest)?.is_none() {
            self.store.insert_message(&rec)?;
        }
        Ok(SentRecord {
            message_id: ack.message_id.clone(),
            conversation_id: conversation_id.into(),
            conversation_seq: ack.conversation_seq,
            assertion_id: ack.assertion_id.clone(),
            digest: rec.digest,
            missing_capsules: ack.missing_capsules.clone(),
        })
    }
}
