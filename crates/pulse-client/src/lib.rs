//! Pulse client messaging engine (M13).
//!
//! A simulator-side client that does what a phone app does for 1:1
//! messages (DESIGN §7.2–§7.5, §17.6, §17.9, §5.6.7):
//!
//! * **send pipeline** — seal `P` into `C`, sign `MESSAGE_SEND` with the
//!   ASK (one biometric prompt), only then encrypt one Key Capsule per
//!   recipient device, submit `{C, assertion, capsules}` and keep the
//!   sender's own evidence tuple;
//! * **receive pipeline** — the five §7.3 checks, run independently of the
//!   server against the sender's device ledger; a failure is dropped and
//!   reported, never rendered as "unverified" (INV-27), and never acked;
//!   success is persisted with its evidence tuple *before* the ack (INV-34);
//! * **ledger cache** — verified ledgers, refreshed at most every 5 s and
//!   pinned so that a server cannot rewrite a credential it showed earlier;
//! * **local encrypted store** (SQLite) of messages, evidence tuples,
//!   status (`VERIFIED`, `GRACE`, `RESTORED`), reports, tombstones and
//!   `conversation_seq` bookkeeping for gap detection;
//! * **delete for everyone** as an E2EE control message (§17.9).
//!
//! Transport is behind [`api::Api`]: [`http::HttpApi`] talks to the Go
//! stack; tests use an in-memory fake.

#![forbid(unsafe_code)]

pub mod api;
pub mod engine;
pub mod error;
pub mod grace;
pub mod grace_policy;
pub mod grace_recv;
pub mod grace_send;
pub mod http;
pub mod ledger;
pub mod store;
pub mod store_grace;
pub mod timeline;

pub use api::{Api, ControlItem, InboxItem, Incoming, SendAck};
pub use engine::{Client, ItemOutcome};
pub use error::{ClientError, Result};
pub use grace::{Composer, QuickSend};
pub use store::{MessageStatus, Store};
