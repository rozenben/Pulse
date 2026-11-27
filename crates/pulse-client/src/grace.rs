//! Sender-side grace ("quick send", §5.6.5–§5.6.7).
//!
//! The composer is a small state machine:
//!
//! * `Strict` — no live chain: the next send prompts for the biometric and
//!   is a `MESSAGE_SEND` (on a DIRECT chat it asks for a grant built from
//!   the recipient's synced policy, so it may become an anchor);
//! * `Prompting` — a biometric prompt is on screen for an anchor;
//! * `Grace` — the server accepted a grant: text sends are signed by the
//!   chain's Grace Key with no prompt, until a chain-breaker fires.
//!
//! Client chain-breakers (on top of the server-enforced ones): app
//! backgrounded, chat left (sends `grace.end`), device locked, wall-clock
//! jump > 5 s against the monotonic clock, the 2 s safety margin before
//! expiry, Y used, content that is not small text, "End now", and any
//! `grace.ended` frame from the server. Every breaker destroys the GK.
//!
//! Fallback: any `GRACE_*` rejection (and a locally expired chain) resends
//! the *same* sealed content `C` as a `MESSAGE_SEND` after a prompt; it
//! becomes the next anchor.

use crate::error::Result;
use pulse_core::sealed::GRACE_MAX_SEALED_LEN;
use serde::Serialize;
use serde_json::Value;

use crate::api::Api;
use crate::engine::{Client, SentRecord};

/// The client stops offering grace this long before expiry (§5.6.5).
pub const CLIENT_MARGIN_MS: i64 = 2_000;
/// A wall-clock jump larger than this (vs. the monotonic clock) ends the chain.
pub const CLOCK_JUMP_MS: i64 = 5_000;
/// Local setting: "Always verify my messages" (never ask for a grant).
pub const SETTING_ALWAYS_VERIFY: &str = "always_verify";

/// Composer state shown to the user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Composer {
    Strict,
    Prompting,
    Grace {
        conversation_id: String,
        anchor_assertion_id: String,
        /// Grace messages left in this chain.
        remaining: u32,
        /// Milliseconds (local monotonic) until the client stops offering grace.
        remaining_ms: i64,
    },
}

/// How a quick send went out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SendMode {
    /// Biometric-signed `MESSAGE_SEND` (possibly a new anchor).
    Verified,
    /// Grace-Key-signed `MESSAGE_SEND_GRACE`.
    Grace,
}

/// Result of [`Client::quick_send`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct QuickSend {
    pub sent: SentRecord,
    pub mode: SendMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grace_index: Option<u32>,
    /// True if this verified send opened a grace chain.
    pub anchored: bool,
    /// The grace error that made the client fall back to a prompted send.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback_from: Option<String>,
    /// `SHA-256(C)` actually submitted (equal across a fallback).
    pub content_hash: String,
    pub composer: Composer,
}

/// The live chain as the sending client tracks it.
#[derive(Debug, Clone)]
pub(crate) struct LiveChain {
    pub conversation_id: String,
    pub anchor_assertion_id: String,
    pub anchor_message_id: String,
    pub anchor_envelope: Value,
    pub anchor_client_ts: i64,
    pub gk_pub: String,
    pub x_s: u32,
    pub y_max: u32,
    pub next_index: u32,
    /// Grace envelopes sent so far (for the evidence of later messages).
    pub chain: Vec<Value>,
    /// Local monotonic deadline after which grace is no longer offered.
    pub mono_deadline: i64,
    pub wall_ref: i64,
    pub mono_ref: i64,
}

/// Per-client grace state.
#[derive(Debug, Default)]
pub struct GraceState {
    pub(crate) live: Option<LiveChain>,
    pub(crate) prompting: bool,
    /// Why the last chain ended (for UI and tests).
    pub last_end_reason: Option<String>,
}

impl<A: Api> Client<A> {
    /// Current composer state for a conversation (after running the
    /// client chain-breakers).
    pub fn composer(&mut self, conversation_id: &str) -> Composer {
        if self.grace.prompting {
            return Composer::Prompting;
        }
        self.poll_grace_events();
        self.check_breakers(Some(conversation_id), None);
        match &self.grace.live {
            Some(c) if c.conversation_id == conversation_id => Composer::Grace {
                conversation_id: c.conversation_id.clone(),
                anchor_assertion_id: c.anchor_assertion_id.clone(),
                remaining: c.y_max + 1 - c.next_index,
                remaining_ms: (c.mono_deadline - self.api.monotonic_ms()).max(0),
            },
            _ => Composer::Strict,
        }
    }

    /// Why the most recent local chain ended (UI hint; also used by tests).
    pub fn last_grace_end_reason(&self) -> Option<&str> {
        self.grace.last_end_reason.as_deref()
    }

    /// End the local chain: destroy the GK and forget the cursor.
    pub(crate) fn end_local_chain(&mut self, reason: &str) {
        if self.grace.live.take().is_some() {
            self.grace.last_end_reason = Some(reason.into());
        }
        self.device.end_grace();
        let _ = self.persist_device();
    }

    /// End the chain locally and tell the server (`grace.end`, best effort).
    fn end_and_notify(&mut self, reason: &str) {
        let had = self.grace.live.is_some();
        self.end_local_chain(reason);
        if had {
            let _ = self.api.grace_end();
        }
    }

    /// "End now" in the composer.
    pub fn end_grace_now(&mut self) {
        self.end_and_notify("end_now");
    }

    /// Opening a 1:1 chat pre-generates one unused GK and syncs the own
    /// incoming policy copy.
    pub fn open_chat(&mut self, conversation_id: &str) -> Result<()> {
        let info = self.api.conversation(conversation_id)?;
        if info.kind == "DIRECT" {
            self.device.pregen_gk();
            self.persist_device()?;
        }
        let _ = self.sync_policy(conversation_id);
        Ok(())
    }

    /// Leaving the chat ends the chain: `grace.end` and the GK is destroyed.
    pub fn leave_chat(&mut self, conversation_id: &str) {
        if self
            .grace
            .live
            .as_ref()
            .is_some_and(|c| c.conversation_id == conversation_id)
        {
            self.end_and_notify("left_chat");
        }
    }

    /// App backgrounded: client-only chain-breaker.
    pub fn background(&mut self) {
        self.end_and_notify("background");
    }

    /// Device locked: the GK becomes unusable and is destroyed.
    pub fn lock(&mut self) {
        self.device.lock();
        self.end_and_notify("locked");
    }

    /// Apply server-pushed grace frames (`grace.ended`, `grace.policy`).
    pub fn poll_grace_events(&mut self) {
        for ev in self.api.take_events() {
            match ev.op.as_str() {
                "grace.ended" => {
                    let a = ev.d["anchor_assertion_id"].as_str().unwrap_or("");
                    let ours = self
                        .grace
                        .live
                        .as_ref()
                        .is_some_and(|c| a.is_empty() || c.anchor_assertion_id == a);
                    if ours {
                        let r = ev.d["reason"]
                            .as_str()
                            .unwrap_or("server_ended")
                            .to_string();
                        self.end_local_chain(&r);
                    }
                }
                "grace.policy" => {
                    // Any policy change makes the live chain stale (INV-26).
                    self.end_local_chain("policy_changed");
                }
                _ => {}
            }
        }
    }

    /// Run the client chain-breakers. `conversation_id` is where the user
    /// is composing; `sealed_len` the size of what is about to be sent.
    pub(crate) fn check_breakers(
        &mut self,
        conversation_id: Option<&str>,
        sealed_len: Option<usize>,
    ) {
        let Some(c) = self.grace.live.clone() else {
            return;
        };
        let wall = self.api.now_ms();
        let mono = self.api.monotonic_ms();
        let drift = (wall - c.wall_ref) - (mono - c.mono_ref);
        let reason = if drift.abs() > CLOCK_JUMP_MS {
            Some("clock_jump")
        } else if mono >= c.mono_deadline
            || wall >= c.anchor_client_ts + i64::from(c.x_s) * 1000 - CLIENT_MARGIN_MS
        {
            Some("expired")
        } else if c.next_index > c.y_max {
            Some("limit_reached")
        } else if conversation_id.is_some_and(|id| id != c.conversation_id) {
            Some("left_chat")
        } else if sealed_len.is_some_and(|n| n > GRACE_MAX_SEALED_LEN) {
            Some("content_too_large")
        } else {
            None
        };
        if let Some(r) = reason {
            self.end_and_notify(r);
        }
    }
}
