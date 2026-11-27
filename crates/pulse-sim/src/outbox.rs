//! Offline outbox (§5.4): messages composed while offline are sealed and
//! queued locally, then committed on reconnect as ONE batch assertion of
//! `MESSAGE_SEND` items under a single biometric prompt. Each item is frozen
//! (its `content_hash` fixed) at queue time, before the prompt is shown.
//!
//! Rules enforced on the device (the server enforces them again):
//! * at most 10 items per batch; queueing an 11th is refused;
//! * only `MESSAGE_SEND` to a conversation target; a batch can never carry
//!   a grace grant, and grace messages are never queued;
//! * a failed or cancelled prompt signs nothing and keeps the outbox intact.

use pulse_core::encoding::Sha256Hash;
use pulse_core::payload::MAX_BATCH_ITEMS;
use pulse_core::types::{ActionType, Target, TargetType};
use serde::{Deserialize, Serialize};

use crate::device::Device;
use crate::error::{Result, SimError};
use crate::requests::{BatchItemRequest, BatchRequest, SignedAssertion};

/// One frozen outbox entry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OutboxItem {
    pub conversation_id: String,
    /// `sha256:<hex>` of the sealed content `C`.
    pub content_hash: String,
    /// Per-item nonce, fixed at queue time so a re-prompt signs the same items.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
}

/// `outbox-flush` input: the challenge for the batch.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutboxFlushRequest {
    pub challenge_id: String,
    pub challenge: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_action_id: Option<String>,
}

/// Result of a flush: the batch assertion and the items it covers, in order.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboxFlush {
    pub assertion: SignedAssertion,
    pub items: Vec<OutboxItem>,
}

impl Device {
    /// Queue a sealed message for the next batch. Returns the queue length.
    pub fn outbox_queue(&mut self, item: OutboxItem) -> Result<usize> {
        if self.outbox.len() >= MAX_BATCH_ITEMS {
            return Err(SimError::InvalidRequest(format!(
                "offline outbox holds at most {MAX_BATCH_ITEMS} messages per batch"
            )));
        }
        // Validate before accepting: a conversation id and a wire hash.
        Target::new(TargetType::Conversation, item.conversation_id.clone())?;
        Sha256Hash::parse(&item.content_hash)?;
        self.outbox.push(item);
        Ok(self.outbox.len())
    }

    /// The queued items, in order.
    pub fn outbox_items(&self) -> &[OutboxItem] {
        &self.outbox
    }

    /// Sign the whole outbox as one `MESSAGE_SEND` batch (one prompt). The
    /// outbox is cleared only after a signature exists.
    pub fn outbox_flush(
        &mut self,
        req: &OutboxFlushRequest,
        biometric_ok: bool,
        now_ms: i64,
    ) -> Result<OutboxFlush> {
        if self.outbox.is_empty() {
            return Err(SimError::InvalidRequest("offline outbox is empty".into()));
        }
        let actions = self
            .outbox
            .iter()
            .map(|it| {
                Ok(BatchItemRequest {
                    action_type: ActionType::MessageSend,
                    target: Target::new(TargetType::Conversation, it.conversation_id.clone())?,
                    content_hash: it.content_hash.clone(),
                    nonce: it.nonce.clone(),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let batch = BatchRequest {
            actions,
            challenge_id: req.challenge_id.clone(),
            challenge: req.challenge.clone(),
            client_action_id: req.client_action_id.clone(),
            client_ts: None,
            force_seq: None,
        };
        let assertion = self.sign_batch(&batch, biometric_ok, now_ms)?;
        let items = std::mem::take(&mut self.outbox);
        Ok(OutboxFlush { assertion, items })
    }
}
