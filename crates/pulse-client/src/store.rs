//! Local encrypted store (SQLite).
//!
//! Message text and evidence tuples are sealed per row with
//! XChaCha20-Poly1305 under a 256-bit store key (AAD = `message_id`). The
//! key lives in `<db>.key` (mode 0600), standing in for a Keychain /
//! Keystore-wrapped key on a phone. Routing metadata (ids, seq, status) is
//! in the clear so that the timeline and gap detection need no decryption.
//!
//! The schema has no "unverified" state: `status` is one of `VERIFIED`,
//! `GRACE` or `RESTORED`, and a row is only written after all checks passed.

use std::fs;
use std::io::Write;
use std::path::Path;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use pulse_core::evidence::EvidenceTuple;
use rand_core::{OsRng, RngCore};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::error::{ClientError, Result};

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS messages (
    message_id           TEXT PRIMARY KEY,
    conversation_id      TEXT NOT NULL,
    conversation_seq     INTEGER,
    direction            TEXT NOT NULL CHECK (direction IN ('IN','OUT')),
    sender_user_id       TEXT NOT NULL,
    sender_device_id     TEXT NOT NULL,
    sender_credential_id TEXT NOT NULL,
    assertion_id         TEXT NOT NULL,
    digest               TEXT NOT NULL UNIQUE,
    evidence_id          TEXT NOT NULL UNIQUE,
    status               TEXT NOT NULL CHECK (status IN ('VERIFIED','GRACE','RESTORED')),
    client_ts            INTEGER NOT NULL,
    server_ts            INTEGER NOT NULL,
    stored_at            INTEGER NOT NULL,
    deleted_at           INTEGER,
    blob                 BLOB,
    CHECK ((deleted_at IS NULL) = (blob IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS messages_conv ON messages (conversation_id, conversation_seq);
CREATE TABLE IF NOT EXISTS reports (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    message_id       TEXT NOT NULL,
    conversation_id  TEXT NOT NULL,
    conversation_seq INTEGER,
    sender_user_id   TEXT NOT NULL,
    sender_device_id TEXT NOT NULL,
    assertion_id     TEXT NOT NULL,
    code             TEXT NOT NULL,
    detail           TEXT NOT NULL,
    reported_at      INTEGER NOT NULL,
    UNIQUE (message_id, code)
);
CREATE TABLE IF NOT EXISTS tombstones (
    conversation_id TEXT NOT NULL,
    target_digest   TEXT NOT NULL,
    sender_user_id  TEXT NOT NULL,
    control_id      TEXT NOT NULL,
    created_at      INTEGER NOT NULL,
    PRIMARY KEY (conversation_id, target_digest)
);
CREATE TABLE IF NOT EXISTS controls_seen (
    control_id TEXT PRIMARY KEY,
    seen_at    INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS ledger_pins (
    user_id   TEXT PRIMARY KEY,
    view_json TEXT NOT NULL
);
"#;

/// Render status of a stored message (never "unverified").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MessageStatus {
    Verified,
    Grace,
    Restored,
}

impl MessageStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            MessageStatus::Verified => "VERIFIED",
            MessageStatus::Grace => "GRACE",
            MessageStatus::Restored => "RESTORED",
        }
    }
    fn parse(s: &str) -> Result<Self> {
        Ok(match s {
            "VERIFIED" => MessageStatus::Verified,
            "GRACE" => MessageStatus::Grace,
            "RESTORED" => MessageStatus::Restored,
            _ => return Err(ClientError::Store(format!("bad status {s}"))),
        })
    }
}

/// Direction relative to this device's user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Direction {
    In,
    Out,
}

/// The encrypted part of a message row.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Sealed {
    pub text: String,
    pub evidence: EvidenceTuple,
    /// For grace messages: the rest of the §17.9 grace evidence (the
    /// anchor assertion and the chain back to it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grace: Option<crate::store_grace::GraceEvidence>,
}

/// A stored message (decrypted).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredMessage {
    pub message_id: String,
    pub conversation_id: String,
    pub conversation_seq: Option<i64>,
    pub direction: Direction,
    pub sender_user_id: String,
    pub sender_device_id: String,
    pub sender_credential_id: String,
    pub assertion_id: String,
    pub digest: String,
    pub evidence_id: String,
    pub status: MessageStatus,
    pub client_ts: i64,
    pub server_ts: i64,
    pub deleted_at: Option<i64>,
    /// `None` once deleted for everyone.
    pub content: Option<Sealed>,
}

/// A security report about a dropped message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub message_id: String,
    pub conversation_id: String,
    pub conversation_seq: Option<i64>,
    pub sender_user_id: String,
    pub sender_device_id: String,
    pub assertion_id: String,
    pub code: String,
    pub detail: String,
    pub reported_at: i64,
}

/// A delete-for-everyone tombstone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tombstone {
    pub sender_user_id: String,
    pub control_id: String,
}

/// The store.
pub struct Store {
    pub(crate) conn: Connection,
    key: [u8; 32],
}

fn load_or_create_key(path: &Path) -> Result<[u8; 32]> {
    let kp = {
        let mut s = path.as_os_str().to_owned();
        s.push(".key");
        std::path::PathBuf::from(s)
    };
    if let Ok(b) = fs::read(&kp) {
        return b
            .try_into()
            .map_err(|_| ClientError::Store(format!("{} is not a 32-byte key", kp.display())));
    }
    let mut k = [0u8; 32];
    OsRng.fill_bytes(&mut k);
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&kp)
        .map_err(|e| ClientError::Store(format!("create {}: {e}", kp.display())))?;
    f.write_all(&k)
        .map_err(|e| ClientError::Store(format!("write {}: {e}", kp.display())))?;
    Ok(k)
}

const MSG_COLS: &str = "message_id, conversation_id, conversation_seq, direction, sender_user_id,
    sender_device_id, sender_credential_id, assertion_id, digest, evidence_id, status, client_ts,
    server_ts, deleted_at, blob";

impl Store {
    /// Open (or create) the store at `path`; the key is `<path>.key`.
    pub fn open(path: &Path) -> Result<Self> {
        let key = load_or_create_key(path)?;
        let conn = Connection::open(path)?;
        Self::init(conn, key)
    }

    /// An in-memory store with a random key (tests).
    pub fn open_in_memory() -> Result<Self> {
        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);
        Self::init(Connection::open_in_memory()?, key)
    }

    fn init(conn: Connection, key: [u8; 32]) -> Result<Self> {
        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;")?;
        conn.execute_batch(SCHEMA)?;
        conn.execute_batch(crate::store_grace::GRACE_SCHEMA)?;
        Ok(Store { conn, key })
    }

    fn seal(&self, aad: &str, v: &Sealed) -> Result<Vec<u8>> {
        let mut nonce = [0u8; 24];
        OsRng.fill_bytes(&mut nonce);
        let pt = serde_json::to_vec(v)?;
        let ct = XChaCha20Poly1305::new((&self.key).into())
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: &pt,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| ClientError::Store("encrypt".into()))?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&ct);
        Ok(out)
    }

    fn open_blob(&self, aad: &str, b: &[u8]) -> Result<Sealed> {
        if b.len() < 24 + 16 {
            return Err(ClientError::Store("blob too short".into()));
        }
        let pt = XChaCha20Poly1305::new((&self.key).into())
            .decrypt(
                &XNonce::from(<[u8; 24]>::try_from(&b[..24]).expect("length checked")),
                Payload {
                    msg: &b[24..],
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| {
                ClientError::Store("blob does not decrypt (wrong key or tampered)".into())
            })?;
        Ok(serde_json::from_slice(&pt)?)
    }

    /// Insert a verified message. `content = None` stores it as already
    /// deleted (a tombstone arrived first).
    pub fn insert_message(&self, m: &StoredMessage) -> Result<()> {
        let blob = match &m.content {
            Some(c) => Some(self.seal(&m.message_id, c)?),
            None => None,
        };
        self.conn.execute(
            &format!("INSERT INTO messages ({MSG_COLS}, stored_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)"),
            params![
                m.message_id, m.conversation_id, m.conversation_seq,
                match m.direction { Direction::In => "IN", Direction::Out => "OUT" },
                m.sender_user_id, m.sender_device_id, m.sender_credential_id, m.assertion_id,
                m.digest, m.evidence_id, m.status.as_str(), m.client_ts, m.server_ts,
                m.deleted_at, blob, m.server_ts,
            ],
        )?;
        Ok(())
    }

    fn row(&self, r: &rusqlite::Row<'_>) -> Result<StoredMessage> {
        let id: String = r.get(0)?;
        let dir: String = r.get(3)?;
        let status: String = r.get(10)?;
        let blob: Option<Vec<u8>> = r.get(14)?;
        let content = match blob {
            Some(b) => Some(self.open_blob(&id, &b)?),
            None => None,
        };
        Ok(StoredMessage {
            conversation_id: r.get(1)?,
            conversation_seq: r.get(2)?,
            direction: if dir == "OUT" {
                Direction::Out
            } else {
                Direction::In
            },
            sender_user_id: r.get(4)?,
            sender_device_id: r.get(5)?,
            sender_credential_id: r.get(6)?,
            assertion_id: r.get(7)?,
            digest: r.get(8)?,
            evidence_id: r.get(9)?,
            status: MessageStatus::parse(&status)?,
            client_ts: r.get(11)?,
            server_ts: r.get(12)?,
            deleted_at: r.get(13)?,
            content,
            message_id: id,
        })
    }

    fn query(&self, sql: &str, p: impl rusqlite::Params) -> Result<Vec<StoredMessage>> {
        let mut st = self
            .conn
            .prepare(&format!("SELECT {MSG_COLS} FROM messages {sql}"))?;
        let mut rows = st.query(p)?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            out.push(self.row(r)?);
        }
        Ok(out)
    }

    pub fn message(&self, message_id: &str) -> Result<Option<StoredMessage>> {
        Ok(self.query("WHERE message_id = ?1", [message_id])?.pop())
    }

    /// The stored message carrying `assertion_id` (e.g. a grace anchor).
    pub fn message_by_assertion(&self, assertion_id: &str) -> Result<Option<StoredMessage>> {
        Ok(self.query("WHERE assertion_id = ?1", [assertion_id])?.pop())
    }

    pub fn message_by_digest(&self, digest: &str) -> Result<Option<StoredMessage>> {
        Ok(self.query("WHERE digest = ?1", [digest])?.pop())
    }

    /// Messages of a conversation in `conversation_seq` order.
    pub fn messages(&self, conversation_id: &str) -> Result<Vec<StoredMessage>> {
        self.query(
            "WHERE conversation_id = ?1 ORDER BY conversation_seq IS NULL, conversation_seq, client_ts",
            [conversation_id],
        )
    }

    /// Every conversation with stored messages.
    pub fn conversations(&self) -> Result<Vec<String>> {
        let mut st = self
            .conn
            .prepare("SELECT DISTINCT conversation_id FROM messages ORDER BY 1")?;
        let v = st
            .query_map([], |r| r.get(0))?
            .collect::<std::result::Result<_, _>>()?;
        Ok(v)
    }

    /// Delete content for everyone (keeps the row as a "deleted" marker).
    pub fn mark_deleted(&self, message_id: &str, at: i64) -> Result<bool> {
        let n = self.conn.execute(
            "UPDATE messages SET blob = NULL, deleted_at = ?2 WHERE message_id = ?1 AND deleted_at IS NULL",
            params![message_id, at],
        )?;
        Ok(n == 1)
    }

    /// Record a report; idempotent per `(message_id, code)`.
    pub fn add_report(&self, r: &Report) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO reports (message_id, conversation_id, conversation_seq, sender_user_id,
             sender_device_id, assertion_id, code, detail, reported_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![r.message_id, r.conversation_id, r.conversation_seq, r.sender_user_id,
                r.sender_device_id, r.assertion_id, r.code, r.detail, r.reported_at],
        )?;
        Ok(())
    }

    pub fn reports(&self) -> Result<Vec<Report>> {
        let mut st = self.conn.prepare(
            "SELECT message_id, conversation_id, conversation_seq, sender_user_id, sender_device_id,
             assertion_id, code, detail, reported_at FROM reports ORDER BY id",
        )?;
        let v = st
            .query_map([], |r| {
                Ok(Report {
                    message_id: r.get(0)?,
                    conversation_id: r.get(1)?,
                    conversation_seq: r.get(2)?,
                    sender_user_id: r.get(3)?,
                    sender_device_id: r.get(4)?,
                    assertion_id: r.get(5)?,
                    code: r.get(6)?,
                    detail: r.get(7)?,
                    reported_at: r.get(8)?,
                })
            })?
            .collect::<std::result::Result<_, _>>()?;
        Ok(v)
    }

    pub fn add_tombstone(&self, conv: &str, digest: &str, t: &Tombstone, at: i64) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO tombstones (conversation_id, target_digest, sender_user_id, control_id, created_at)
             VALUES (?1,?2,?3,?4,?5)",
            params![conv, digest, t.sender_user_id, t.control_id, at],
        )?;
        Ok(())
    }

    pub fn tombstone(&self, conv: &str, digest: &str) -> Result<Option<Tombstone>> {
        Ok(self
            .conn
            .query_row(
                "SELECT sender_user_id, control_id FROM tombstones WHERE conversation_id = ?1 AND target_digest = ?2",
                params![conv, digest],
                |r| Ok(Tombstone { sender_user_id: r.get(0)?, control_id: r.get(1)? }),
            )
            .optional()?)
    }

    /// Mark a control as processed; `false` if it was seen before (replay).
    pub fn see_control(&self, control_id: &str, at: i64) -> Result<bool> {
        let n = self.conn.execute(
            "INSERT OR IGNORE INTO controls_seen (control_id, seen_at) VALUES (?1, ?2)",
            params![control_id, at],
        )?;
        Ok(n == 1)
    }

    pub fn ledger_pin(&self, user_id: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row(
                "SELECT view_json FROM ledger_pins WHERE user_id = ?1",
                [user_id],
                |r| r.get(0),
            )
            .optional()?)
    }

    pub fn set_ledger_pin(&self, user_id: &str, view_json: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO ledger_pins (user_id, view_json) VALUES (?1, ?2)
             ON CONFLICT (user_id) DO UPDATE SET view_json = excluded.view_json",
            params![user_id, view_json],
        )?;
        Ok(())
    }
}
