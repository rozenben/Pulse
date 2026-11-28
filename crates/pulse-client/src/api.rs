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
    /// Routing hints for grace messages (untrusted: the engine decides
    /// from the signed payload, never from these).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_assertion_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grace_index: Option<u32>,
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
    /// Grace grant accepted by the BAV for an anchor (WS only), or the
    /// chain position for a grace message. `None` = no grant.
    #[serde(default)]
    pub grace: Option<GraceAck>,
}

/// The `grace` member of a `message.ack` (§5.6.4).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraceAck {
    pub anchor_assertion_id: String,
    /// Server time (ms) at which the chain ends: acceptance + `x_s`.
    pub grace_expires_at: i64,
    pub x_s: u32,
    pub y_max: u32,
    pub policy_version: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grace_index: Option<u32>,
}

/// A recipient's grace policy values (x seconds, y messages; Off = 0/0).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyValues {
    pub x: u32,
    pub y: u32,
}

/// Which of the user's records a reported own policy comes from. Absent or
/// unknown values read as `Chat`, which only a per-chat signature on this
/// device supersedes (the stricter reading).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicySource {
    #[default]
    Chat,
    Default,
    Builtin,
    #[serde(other)]
    Unknown,
}

/// The caller's own policy head as reported by the server (untrusted).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnPolicy {
    pub x: u32,
    pub y: u32,
    pub policy_version: u64,
    /// The record the values come from.
    #[serde(default)]
    pub scope: PolicySource,
}

/// `GET /v1/conversations/{id}/grace` (untrusted; the BAV recomputes it
/// and the recipient's clients check every grant against their own copy).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraceInfo {
    #[serde(default)]
    pub conversation_id: String,
    #[serde(default)]
    pub peer_user_id: String,
    pub recipient_policy: PolicyValues,
    /// The peer's current policy version (goes into the grant).
    pub policy_version: u64,
    pub x_eff: u32,
    pub y_eff: u32,
    #[serde(default)]
    pub own_policy: Option<OwnPolicy>,
}

/// A server-pushed grace event (`grace.ended`, `grace.policy`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServerEvent {
    pub op: String,
    pub d: Value,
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

    /// Monotonic clock (ms, arbitrary origin) used to detect wall-clock
    /// jumps (§5.6.5).
    fn monotonic_ms(&self) -> i64;
    /// WS `message.send` (only a WebSocket anchor can carry a grant).
    fn submit_anchor(&mut self, body: &Value) -> Result<SendAck>;
    /// WS `message.send_grace` on the same connection as the anchor.
    fn submit_grace(&mut self, body: &Value) -> Result<SendAck>;
    /// WS `grace.end` (session-only, best effort).
    fn grace_end(&mut self) -> Result<()>;
    /// `GET /v1/conversations/{id}/grace`.
    fn grace_info(&mut self, conversation_id: &str) -> Result<GraceInfo>;
    /// `POST /v1/grace/policy` (a `GRACE_POLICY_SET` gated write).
    fn set_grace_policy(&mut self, body: &Value) -> Result<Value>;
    /// Drain server-pushed grace events received so far.
    fn take_events(&mut self) -> Vec<ServerEvent>;
}
