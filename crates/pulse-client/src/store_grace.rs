//! Grace-period state in the local store (§5.6.3, §5.6.7, §17.9).
//!
//! * `grace_chains` — every verified anchor that carried a grant, with the
//!   recipient-side chain cursor (`next_index`, `last_digest`) and the
//!   grace envelopes accepted so far (needed for the grace evidence);
//! * `grace_links` — for each stored grace message, its anchor and index
//!   (the timeline joins grace messages to their anchor with these);
//! * `grace_policy` — this user's own incoming policy copy per scope
//!   (`default` or a conversation id). The recipient checks every grant
//!   against this copy, never against a server claim;
//! * `settings` — local switches such as "Always verify my messages".

use pulse_core::payload::GraceGrant;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::Result;
use crate::store::Store;

pub(crate) const GRACE_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS grace_chains (
    anchor_assertion_id  TEXT PRIMARY KEY,
    conversation_id      TEXT NOT NULL,
    sender_user_id       TEXT NOT NULL,
    sender_credential_id TEXT NOT NULL,
    anchor_message_id    TEXT NOT NULL,
    anchor_digest        TEXT NOT NULL,
    anchor_client_ts     INTEGER NOT NULL,
    grant_json           TEXT NOT NULL,
    anchor_envelope      TEXT NOT NULL,
    next_index           INTEGER NOT NULL,
    last_digest          TEXT NOT NULL,
    chain_json           TEXT NOT NULL,
    ended_reason         TEXT
);
CREATE TABLE IF NOT EXISTS grace_links (
    message_id          TEXT PRIMARY KEY,
    anchor_assertion_id TEXT NOT NULL,
    anchor_message_id   TEXT NOT NULL,
    grace_index         INTEGER NOT NULL CHECK (grace_index >= 1),
    y_max               INTEGER NOT NULL,
    x_s                 INTEGER NOT NULL,
    anchor_client_ts    INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS grace_policy (
    scope          TEXT PRIMARY KEY,
    x              INTEGER NOT NULL,
    y              INTEGER NOT NULL,
    policy_version INTEGER NOT NULL
);
-- Server-reported own policy per chat: a tighten-only overlay on the
-- signed values in grace_policy. Never a base, never loosens.
CREATE TABLE IF NOT EXISTS grace_policy_sync (
    conversation_id TEXT PRIMARY KEY,
    x               INTEGER NOT NULL,
    y               INTEGER NOT NULL,
    policy_version  INTEGER NOT NULL,
    from_default    INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"#;

/// Default incoming policy (§5.6.2): 60 s, 5 messages.
pub const DEFAULT_POLICY: LocalPolicy = LocalPolicy {
    x: 60,
    y: 5,
    policy_version: 1,
};

/// The grace part of a stored message's evidence (§5.6.6, §17.9): the
/// anchor assertion and the grace envelopes from index 1 up to (not
/// including) this message. `P`, `r`, `C` and this message's own grace
/// assertion are in the [`EvidenceTuple`](pulse_core::evidence::EvidenceTuple).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraceEvidence {
    pub anchor_assertion_id: String,
    pub anchor_assertion: Value,
    pub chain: Vec<Value>,
}

/// A chain as recorded from its verified anchor.
#[derive(Debug, Clone, PartialEq)]
pub struct ChainRecord {
    pub anchor_assertion_id: String,
    pub conversation_id: String,
    pub sender_user_id: String,
    pub sender_credential_id: String,
    pub anchor_message_id: String,
    pub anchor_digest: String,
    pub anchor_client_ts: i64,
    pub grant: GraceGrant,
    pub anchor_envelope: Value,
    pub next_index: u32,
    pub last_digest: String,
    pub chain: Vec<Value>,
    pub ended_reason: Option<String>,
}

/// Link of a grace message to its anchor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GraceLink {
    pub anchor_assertion_id: String,
    pub anchor_message_id: String,
    pub grace_index: u32,
    pub y_max: u32,
    pub x_s: u32,
    pub anchor_client_ts: i64,
}

/// One incoming-policy value with its version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalPolicy {
    pub x: u32,
    pub y: u32,
    pub policy_version: u64,
}

impl LocalPolicy {
    /// Off (x = y = 0) or a non-positive value disables grace.
    pub fn is_off(&self) -> bool {
        self.x == 0 || self.y == 0
    }
    /// At least as strict as `other` in both dimensions.
    pub fn at_most(&self, other: &LocalPolicy) -> bool {
        self.x <= other.x && self.y <= other.y
    }
    /// The stricter of the two in each dimension; Off wins. The version is
    /// the higher one.
    pub fn stricter(&self, other: &LocalPolicy) -> LocalPolicy {
        let policy_version = self.policy_version.max(other.policy_version);
        if self.is_off() || other.is_off() {
            return LocalPolicy {
                x: 0,
                y: 0,
                policy_version,
            };
        }
        LocalPolicy {
            x: self.x.min(other.x),
            y: self.y.min(other.y),
            policy_version,
        }
    }
}

const CHAIN_COLS: &str =
    "anchor_assertion_id, conversation_id, sender_user_id, sender_credential_id,
    anchor_message_id, anchor_digest, anchor_client_ts, grant_json, anchor_envelope, next_index,
    last_digest, chain_json, ended_reason";

impl Store {
    /// Record the chain opened by a verified anchor (idempotent).
    pub fn add_chain(&self, c: &ChainRecord) -> Result<()> {
        self.conn.execute(
            &format!("INSERT OR IGNORE INTO grace_chains ({CHAIN_COLS}) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)"),
            params![
                c.anchor_assertion_id, c.conversation_id, c.sender_user_id, c.sender_credential_id,
                c.anchor_message_id, c.anchor_digest, c.anchor_client_ts,
                serde_json::to_string(&c.grant)?, c.anchor_envelope.to_string(),
                c.next_index, c.last_digest, serde_json::to_string(&c.chain)?, c.ended_reason,
            ],
        )?;
        Ok(())
    }

    pub fn chain(&self, anchor_assertion_id: &str) -> Result<Option<ChainRecord>> {
        Ok(self
            .chains_where("WHERE anchor_assertion_id = ?1", [anchor_assertion_id])?
            .pop())
    }

    /// Chains of a conversation that have not been ended locally.
    pub fn open_chains(&self, conversation_id: &str) -> Result<Vec<ChainRecord>> {
        self.chains_where(
            "WHERE conversation_id = ?1 AND ended_reason IS NULL ORDER BY anchor_client_ts",
            [conversation_id],
        )
    }

    fn chains_where(&self, sql: &str, p: impl rusqlite::Params) -> Result<Vec<ChainRecord>> {
        let mut st = self
            .conn
            .prepare(&format!("SELECT {CHAIN_COLS} FROM grace_chains {sql}"))?;
        let mut rows = st.query(p)?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            let grant: String = r.get(7)?;
            let env: String = r.get(8)?;
            let chain: String = r.get(11)?;
            out.push(ChainRecord {
                anchor_assertion_id: r.get(0)?,
                conversation_id: r.get(1)?,
                sender_user_id: r.get(2)?,
                sender_credential_id: r.get(3)?,
                anchor_message_id: r.get(4)?,
                anchor_digest: r.get(5)?,
                anchor_client_ts: r.get(6)?,
                grant: serde_json::from_str(&grant)?,
                anchor_envelope: serde_json::from_str(&env)?,
                next_index: r.get(9)?,
                last_digest: r.get(10)?,
                chain: serde_json::from_str(&chain)?,
                ended_reason: r.get(12)?,
            });
        }
        Ok(out)
    }

    /// Advance a chain cursor after a verified grace message.
    pub fn advance_chain(&self, anchor: &str, index: u32, digest: &str, env: &Value) -> Result<()> {
        let Some(mut c) = self.chain(anchor)? else {
            return Err(crate::error::ClientError::Store("unknown chain".into()));
        };
        c.chain.push(env.clone());
        self.conn.execute(
            "UPDATE grace_chains SET next_index = ?2, last_digest = ?3, chain_json = ?4
             WHERE anchor_assertion_id = ?1 AND next_index = ?5",
            params![
                anchor,
                index + 1,
                digest,
                serde_json::to_string(&c.chain)?,
                index
            ],
        )?;
        Ok(())
    }

    /// Mark a chain ended locally (e.g. "Require verification").
    pub fn end_chain(&self, anchor: &str, reason: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE grace_chains SET ended_reason = ?2 WHERE anchor_assertion_id = ?1 AND ended_reason IS NULL",
            params![anchor, reason],
        )?;
        Ok(())
    }

    /// A new anchor from a credential ends its previous chains (§5.6.1).
    pub fn end_other_chains(
        &self,
        credential_id: &str,
        keep_anchor: &str,
        reason: &str,
    ) -> Result<()> {
        self.conn.execute(
            "UPDATE grace_chains SET ended_reason = ?3
             WHERE sender_credential_id = ?1 AND anchor_assertion_id <> ?2 AND ended_reason IS NULL",
            params![credential_id, keep_anchor, reason],
        )?;
        Ok(())
    }

    /// End every open chain of a conversation.
    pub fn end_conversation_chains(&self, conversation_id: &str, reason: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE grace_chains SET ended_reason = ?2 WHERE conversation_id = ?1 AND ended_reason IS NULL",
            params![conversation_id, reason],
        )?;
        Ok(())
    }

    pub fn add_grace_link(&self, message_id: &str, l: &GraceLink) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO grace_links (message_id, anchor_assertion_id, anchor_message_id,
             grace_index, y_max, x_s, anchor_client_ts) VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![
                message_id, l.anchor_assertion_id, l.anchor_message_id, l.grace_index, l.y_max,
                l.x_s, l.anchor_client_ts
            ],
        )?;
        Ok(())
    }

    pub fn grace_link(&self, message_id: &str) -> Result<Option<GraceLink>> {
        Ok(self
            .conn
            .query_row(
                "SELECT anchor_assertion_id, anchor_message_id, grace_index, y_max, x_s, anchor_client_ts
                 FROM grace_links WHERE message_id = ?1",
                [message_id],
                |r| {
                    Ok(GraceLink {
                        anchor_assertion_id: r.get(0)?,
                        anchor_message_id: r.get(1)?,
                        grace_index: r.get(2)?,
                        y_max: r.get(3)?,
                        x_s: r.get(4)?,
                        anchor_client_ts: r.get(5)?,
                    })
                },
            )
            .optional()?)
    }

    /// The policy this device signed for a scope (`default` or a
    /// conversation id), if any.
    pub fn policy(&self, scope: &str) -> Result<Option<LocalPolicy>> {
        Ok(self
            .conn
            .query_row(
                "SELECT x, y, policy_version FROM grace_policy WHERE scope = ?1",
                [scope],
                |r| {
                    Ok(LocalPolicy {
                        x: r.get(0)?,
                        y: r.get(1)?,
                        policy_version: r.get(2)?,
                    })
                },
            )
            .optional()?)
    }

    /// Store a policy this device signed, and drop the server-reported
    /// overlays that the signature supersedes: the chat's own overlay for a
    /// per-chat signature; for a default signature, overlays that came from
    /// an older default. Overlays from a per-chat record signed on another
    /// device stay.
    pub fn set_policy(&self, scope: &str, p: &LocalPolicy) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO grace_policy (scope, x, y, policy_version) VALUES (?1,?2,?3,?4)
             ON CONFLICT (scope) DO UPDATE SET x = excluded.x, y = excluded.y,
             policy_version = excluded.policy_version",
            params![scope, p.x, p.y, p.policy_version],
        )?;
        if scope == "default" {
            tx.execute("DELETE FROM grace_policy_sync WHERE from_default = 1", [])?;
        } else {
            tx.execute(
                "DELETE FROM grace_policy_sync WHERE conversation_id = ?1",
                [scope],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// The signed policy that governs a conversation: per-chat overrides
    /// the account default, which defaults to 60 s / 5.
    pub fn signed_policy(&self, conversation_id: &str) -> Result<LocalPolicy> {
        if let Some(p) = self.policy(conversation_id)? {
            return Ok(p);
        }
        Ok(self.policy("default")?.unwrap_or(DEFAULT_POLICY))
    }

    /// The server-reported overlay for a conversation, if any.
    pub fn synced_policy(&self, conversation_id: &str) -> Result<Option<LocalPolicy>> {
        Ok(self
            .conn
            .query_row(
                "SELECT x, y, policy_version FROM grace_policy_sync WHERE conversation_id = ?1",
                [conversation_id],
                |r| {
                    Ok(LocalPolicy {
                        x: r.get(0)?,
                        y: r.get(1)?,
                        policy_version: r.get(2)?,
                    })
                },
            )
            .optional()?)
    }

    /// Record a server-reported value for a conversation. Callers must have
    /// checked that it only tightens (`Client::sync_policy`); reads apply
    /// the stricter of it and the signed policy in any case.
    pub fn set_synced_policy(
        &self,
        conversation_id: &str,
        p: &LocalPolicy,
        from_default: bool,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO grace_policy_sync (conversation_id, x, y, policy_version, from_default)
             VALUES (?1,?2,?3,?4,?5)
             ON CONFLICT (conversation_id) DO UPDATE SET x = excluded.x, y = excluded.y,
             policy_version = excluded.policy_version, from_default = excluded.from_default",
            params![conversation_id, p.x, p.y, p.policy_version, from_default],
        )?;
        Ok(())
    }

    /// Effective incoming policy for a conversation: the signed policy,
    /// tightened (never loosened) by the server-reported overlay.
    pub fn effective_policy(&self, conversation_id: &str) -> Result<LocalPolicy> {
        let base = self.signed_policy(conversation_id)?;
        Ok(match self.synced_policy(conversation_id)? {
            Some(o) => base.stricter(&o),
            None => base,
        })
    }

    /// Highest policy version this device has seen for its own user.
    pub fn policy_head(&self) -> Result<u64> {
        let v: Option<i64> = self.conn.query_row(
            "SELECT max(v) FROM (SELECT max(policy_version) AS v FROM grace_policy
             UNION ALL SELECT max(policy_version) FROM grace_policy_sync)",
            [],
            |r| r.get(0),
        )?;
        Ok(v.map(|v| v.max(1) as u64).unwrap_or(1))
    }

    pub fn setting(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row("SELECT value FROM settings WHERE key = ?1", [key], |r| {
                r.get(0)
            })
            .optional()?)
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    /// Conversations with at least one open chain.
    pub fn open_chain_conversations(&self) -> Result<Vec<String>> {
        let mut st = self.conn.prepare(
            "SELECT DISTINCT conversation_id FROM grace_chains WHERE ended_reason IS NULL",
        )?;
        let rows = st.query_map([], |r| r.get::<_, String>(0))?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }
}
