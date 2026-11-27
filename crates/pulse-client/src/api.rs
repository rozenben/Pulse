//! Server API surface the engine needs, and the wire shapes it exchanges.
//!
//! Everything here is untrusted input: the engine re-derives every security
//! decision from signatures, the verified ledger and its own E2EE sessions.

use pulse_core::ledger::LedgerView;
use pulse_core::ratchet::{PrekeyBundle, RatchetMessage};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::Result;

/// One `message.new` frame body (Messaging Service `InboxItem`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InboxItem {
    pub item_id: String,
    pub message_id: String,
    pub conversation_id: String,
    pub conversation_seq: i64,
    pub sender_user_id: String,
    pub sender_device_id: String,
    pub server_ts: i64,
    /// `C`, base64url.
    pub sealed_content: String,
    pub content_hash: String,
    /// The sender's assertion envelope as forwarded by the server.
    pub assertion: Value,
    pub assertion_id: String,
    #[serde(default)]
    pub bav_receipt_sig: String,
    /// Double Ratchet message carrying the Key Capsule for this device.
    pub capsule: Value,
}

/// A `notice` frame body.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Notice {
    pub item_id: String,
    pub kind: String,
    pub body: Value,
}

/// Body of a `message.control` notice: an E2EE control message relayed by
/// the server. Only `capsule` (a ratchet message) carries meaning; the
/// other fields are routing hints and are re-checked.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ControlItem {
    #[serde(default)]
    pub item_id: String,
    pub conversation_id: String,
    pub sender_user_id: String,
    pub sender_device_id: String,
    pub control_id: String,
    pub capsule: RatchetMessage,
}

/// An action challenge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Challenge {
    pub challenge_id: String,
    pub challenge: String,
}

/// `message.ack` / `POST /v1/messages` response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SendAck {
    pub message_id: String,
    pub conversation_id: String,
    pub conversation_seq: i64,
    pub server_ts: i64,
    #[serde(default)]
    pub assertion_id: String,
    #[serde(default)]
    pub bav_receipt_sig: Option<String>,
    #[serde(default)]
    pub missing_capsules: Vec<String>,
    #[serde(default)]
    pub next_challenge: Option<Value>,
}

/// Conversation as needed for sending (current members only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConversationInfo {
    pub conversation_id: String,
    pub kind: String,
    pub members: Vec<String>,
}

/// Something the server delivered to this device.
#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum Incoming {
    Message(InboxItem),
    Notice(Notice),
}

/// Server operations used by the engine. Every method is untrusted I/O.
pub trait Api {
    /// Client clock (ms since epoch).
    fn now_ms(&self) -> i64;
    /// `GET /v1/users/{id}/credentials`, verified end to end
    /// (`verify_credentials_response`): implementations must never return
    /// an unverified view.
    fn ledger(&mut self, user_id: &str) -> Result<LedgerView>;
    /// `GET /v1/users/{id}/prekey-bundles` (verified later against the ledger).
    fn prekey_bundles(&mut self, user_id: &str) -> Result<Vec<PrekeyBundle>>;
    /// One `POST /v1/actions/challenge` challenge for `action_type`.
    fn challenge(&mut self, action_type: &str) -> Result<Challenge>;
    /// The conversation and its current members.
    fn conversation(&mut self, conversation_id: &str) -> Result<ConversationInfo>;
    /// `POST /v1/messages`.
    fn submit_message(&mut self, body: &Value) -> Result<SendAck>;
    /// `POST /v1/conversations/{id}/control`.
    fn submit_control(&mut self, conversation_id: &str, body: &Value) -> Result<Value>;
    /// Everything currently queued for this device (`message.sync`).
    fn fetch(&mut self) -> Result<Vec<Incoming>>;
    /// `message.delivery_ack`: only called after verification and local
    /// persistence (INV-34).
    fn ack(&mut self, message_id: &str) -> Result<()>;
    /// `notice.ack` for a processed notice or control item.
    fn ack_notice(&mut self, item_id: &str) -> Result<()>;
}
