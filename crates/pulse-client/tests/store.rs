//! Local store: encrypted at rest, tamper-evident, no "unverified" state.

use pulse_client::store::{Direction, MessageStatus, Sealed, StoredMessage};
use pulse_client::Store;
use pulse_core::evidence::EvidenceTuple;
use serde_json::json;

fn msg(id: &str, seq: i64) -> StoredMessage {
    StoredMessage {
        message_id: id.into(),
        conversation_id: "cnv_x".into(),
        conversation_seq: Some(seq),
        direction: Direction::In,
        sender_user_id: "usr_a".into(),
        sender_device_id: "dev_a".into(),
        sender_credential_id: "cred_a".into(),
        assertion_id: "aa_1".into(),
        digest: format!("sha256:{:064x}", seq),
        evidence_id: format!("sha256:{:064x}", seq + 1000),
        status: MessageStatus::Verified,
        client_ts: 1,
        server_ts: 2,
        deleted_at: None,
        content: Some(Sealed {
            text: "very secret plaintext".into(),
            evidence: EvidenceTuple {
                v: 1,
                p: "cA".into(),
                r: "cg".into(),
                k_c: "aw".into(),
                ver: 1,
                commit: "Yw".into(),
                iv: "aQ".into(),
                assertion: json!({"x": 1}),
                batch_index: None,
                bav_receipt_sig: None,
            },
            grace: None,
        }),
    }
}

#[test]
fn content_is_encrypted_at_rest_and_tamper_evident() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("client.db");
    {
        let s = Store::open(&path).unwrap();
        s.insert_message(&msg("msg_1", 1)).unwrap();
        assert_eq!(
            s.message("msg_1").unwrap().unwrap().content.unwrap().text,
            "very secret plaintext"
        );
    }
    let raw = std::fs::read(&path).unwrap();
    let wal = std::fs::read(path.with_extension("db-wal")).unwrap_or_default();
    let needle = b"very secret plaintext";
    assert!(!raw.windows(needle.len()).any(|w| w == needle));
    assert!(!wal.windows(needle.len()).any(|w| w == needle));
    // Reopen with the same key file: readable.
    assert!(Store::open(&path)
        .unwrap()
        .message("msg_1")
        .unwrap()
        .is_some());
    // Flip a ciphertext byte: the row no longer opens.
    {
        let c = rusqlite::Connection::open(&path).unwrap();
        let mut b: Vec<u8> = c
            .query_row("SELECT blob FROM messages", [], |r| r.get(0))
            .unwrap();
        let n = b.len() - 1;
        b[n] ^= 1;
        c.execute("UPDATE messages SET blob = ?1", [b]).unwrap();
    }
    assert!(Store::open(&path).unwrap().message("msg_1").is_err());
    // Moving a blob to another message id fails too (AAD = message_id).
    let s = Store::open(&path).unwrap();
    s.insert_message(&msg("msg_2", 2)).unwrap();
    s.insert_message(&msg("msg_3", 3)).unwrap();
    drop(s);
    {
        let c = rusqlite::Connection::open(&path).unwrap();
        c.execute(
            "UPDATE messages SET blob = (SELECT blob FROM messages WHERE message_id='msg_2') WHERE message_id='msg_3'",
            [],
        )
        .unwrap();
    }
    assert!(Store::open(&path).unwrap().message("msg_3").is_err());
}

#[test]
fn wrong_key_cannot_read() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("c.db");
    Store::open(&path)
        .unwrap()
        .insert_message(&msg("msg_1", 1))
        .unwrap();
    std::fs::write(dir.path().join("c.db.key"), [7u8; 32]).unwrap();
    assert!(Store::open(&path).unwrap().message("msg_1").is_err());
}

#[test]
fn schema_has_no_unverified_state() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("c.db");
    Store::open(&path)
        .unwrap()
        .insert_message(&msg("msg_1", 1))
        .unwrap();
    let c = rusqlite::Connection::open(&path).unwrap();
    assert!(c
        .execute("UPDATE messages SET status = 'UNVERIFIED'", [])
        .is_err());
    assert!(c
        .execute("UPDATE messages SET status = 'PENDING'", [])
        .is_err());
}

#[test]
fn digests_are_unique() {
    let s = Store::open_in_memory().unwrap();
    s.insert_message(&msg("msg_1", 1)).unwrap();
    let mut dup = msg("msg_2", 1);
    dup.evidence_id = "sha256:other".into();
    assert!(s.insert_message(&dup).is_err());
}
