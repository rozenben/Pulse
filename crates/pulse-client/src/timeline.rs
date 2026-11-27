//! Rendering model: per-message badges (§5.6.7) and gap rows (§17.7).
//!
//! Only verified rows exist in the store, so every message entry carries a
//! positive badge; there is no "unverified" rendering path (INV-27).
//! Missing `conversation_seq` values between the first and last seq this
//! device knows are shown as "N messages were not delivered".

use serde::Serialize;

use crate::store::{Direction, MessageStatus, StoredMessage};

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
pub fn build(rows: &[StoredMessage]) -> Vec<Entry> {
    let mut out = Vec::with_capacity(rows.len());
    let mut last: Option<i64> = None;
    for m in rows {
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
                badge: badge(m.status).into(),
                client_ts: m.client_ts,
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
