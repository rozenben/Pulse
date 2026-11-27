//! Rendering model: per-message badges (§5.6.7) and gap rows (§17.7).
//!
//! Only verified rows exist in the store, so every message entry carries a
//! positive badge; there is no "unverified" rendering path (INV-27).
//! Missing `conversation_seq` values between the first and last seq this
//! device knows are shown as "N messages were not delivered".

use std::collections::HashMap;

use serde::Serialize;

use crate::store::{Direction, MessageStatus, StoredMessage};
use crate::store_grace::GraceLink;

/// Badge for the shield (strict) case.
pub const BADGE_VERIFIED: &str = "Biometrically verified";
/// Badge for a restored message (§19).
pub const BADGE_RESTORED: &str = "Biometrically verified · restored";
/// Badge prefix for a grace message (never the shield).
pub const BADGE_GRACE: &str = "Grace · linked to verified message";

/// One timeline row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Entry {
    Message {
        message_id: String,
        conversation_seq: Option<i64>,
        direction: Direction,
        sender_user_id: String,
        sender_credential_id: String,
        assertion_id: String,
        text: String,
        badge: String,
        client_ts: i64,
        /// For grace messages only: the link to the anchor (§5.6.7 rail).
        #[serde(skip_serializing_if = "Option::is_none")]
        grace: Option<GraceRef>,
    },
    Deleted {
        message_id: String,
        conversation_seq: Option<i64>,
        text: String,
    },
    Gap {
        after_seq: i64,
        missing: i64,
        text: String,
    },
}

/// How a grace message hangs from its anchor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GraceRef {
    pub anchor_message_id: String,
    pub anchor_assertion_id: String,
    pub grace_index: u32,
    pub y_max: u32,
    /// Seconds after the anchor's signed `client_ts`.
    pub seconds_after: i64,
    /// "Sent without a new biometric check, 23 s after the verified message above (2 of 5)".
    pub detail: String,
}

/// `HH:MM:SS` (UTC) of a millisecond timestamp.
pub fn hms(ms: i64) -> String {
    let s = ms.div_euclid(1000).rem_euclid(86_400);
    format!("{:02}:{:02}:{:02}", s / 3600, (s / 60) % 60, s % 60)
}

/// Grace badge: "Grace · linked to verified message 14:02:11".
pub fn grace_badge(anchor_client_ts: i64) -> String {
    format!("{BADGE_GRACE} {}", hms(anchor_client_ts))
}

/// Badge text for a status.
pub fn badge(status: MessageStatus) -> &'static str {
    match status {
        MessageStatus::Verified => BADGE_VERIFIED,
        MessageStatus::Grace => BADGE_GRACE,
        MessageStatus::Restored => BADGE_RESTORED,
    }
}

/// "N messages were not delivered" (singular for one).
pub fn gap_text(n: i64) -> String {
    if n == 1 {
        "1 message was not delivered".into()
    } else {
        format!("{n} messages were not delivered")
    }
}

/// Build the timeline of one conversation from its stored rows (in seq order).
///
/// `links` maps grace message ids to their verified anchor; a grace row
/// without a link is never rendered (INV-27), and no grace row ever gets
/// the shield badge.
pub fn build(rows: &[StoredMessage], links: &HashMap<String, GraceLink>) -> Vec<Entry> {
    let mut out = Vec::with_capacity(rows.len());
    let mut last: Option<i64> = None;
    for m in rows {
        let link = links.get(&m.message_id);
        if m.status == MessageStatus::Grace && link.is_none() {
            continue;
        }
        if let (Some(prev), Some(seq)) = (last, m.conversation_seq) {
            if seq > prev + 1 {
                out.push(Entry::Gap {
                    after_seq: prev,
                    missing: seq - prev - 1,
                    text: gap_text(seq - prev - 1),
                });
            }
        }
        if let Some(seq) = m.conversation_seq {
            last = Some(last.map_or(seq, |p| p.max(seq)));
        }
        out.push(match &m.content {
            Some(c) => Entry::Message {
                message_id: m.message_id.clone(),
                conversation_seq: m.conversation_seq,
                direction: m.direction,
                sender_user_id: m.sender_user_id.clone(),
                sender_credential_id: m.sender_credential_id.clone(),
                assertion_id: m.assertion_id.clone(),
                text: c.text.clone(),
                badge: match (m.status, link) {
                    (MessageStatus::Grace, Some(l)) => grace_badge(l.anchor_client_ts),
                    (s, _) => badge(s).into(),
                },
                client_ts: m.client_ts,
                grace: link.filter(|_| m.status == MessageStatus::Grace).map(|l| {
                    let after = (m.client_ts - l.anchor_client_ts).div_euclid(1000);
                    GraceRef {
                        anchor_message_id: l.anchor_message_id.clone(),
                        anchor_assertion_id: l.anchor_assertion_id.clone(),
                        grace_index: l.grace_index,
                        y_max: l.y_max,
                        seconds_after: after,
                        detail: format!(
                            "Sent without a new biometric check, {after} s after the verified message above ({} of {})",
                            l.grace_index, l.y_max
                        ),
                    }
                }),
            },
            None => Entry::Deleted {
                message_id: m.message_id.clone(),
                conversation_seq: m.conversation_seq,
                text: "This message was deleted".into(),
            },
        });
    }
    out
}

/// Total messages missing in a timeline.
pub fn missing(entries: &[Entry]) -> i64 {
    entries
        .iter()
        .map(|e| match e {
            Entry::Gap { missing, .. } => *missing,
            _ => 0,
        })
        .sum()
}
