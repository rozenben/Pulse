//! Deterministic fixtures shared by the integration tests and the vector
//! generator. Keys are derived from fixed labels (test-only, not secrets).
#![allow(dead_code)]

use pulse_core::content;
use pulse_core::encoding::{b64url_encode, sha256, Sha256Hash};
use pulse_core::ids::{uuid_v7, IdKind, PulseId};
use pulse_core::payload::{
    ActionPayload, AssertionKind, BatchItem, BatchPayload, CommonFields, GraceGrant, GracePayload,
    SignedPayload,
};
use pulse_core::sig::public_key_to_spki;
use pulse_core::types::{ActionType, MgmtType, Target, TargetType};
use pulse_core::SigningKey;

pub const T0: u64 = 1_767_225_600_123;

pub fn key(label: &str) -> SigningKey {
    SigningKey::from_bytes(&sha256(label.as_bytes()).into()).unwrap()
}
pub fn ask() -> SigningKey {
    key("pulse-core test vector ASK")
}
pub fn gk() -> SigningKey {
    key("pulse-core test vector GK")
}

pub fn id(kind: IdKind, n: u8) -> String {
    PulseId::from_parts(kind, T0 - 86_400_000 + n as u64, [n; 10]).to_wire()
}
pub fn cai(n: u8) -> String {
    uuid_v7(T0 + n as u64, [0x40 | n; 10])
        .hyphenated()
        .to_string()
}

pub fn common(n: u8, seq: Option<u64>) -> CommonFields {
    CommonFields {
        actor_id: id(IdKind::User, 1),
        credential_id: id(IdKind::Credential, 2),
        challenge_id: id(IdKind::Challenge, 10 + n),
        challenge: b64url_encode(&sha256(&[b'c', n])),
        client_action_id: cai(n),
        client_ts: T0 as i64 + n as i64,
        seq,
    }
}

pub fn sealed() -> Vec<u8> {
    b"\x01opaque-sealed-content-bytes".to_vec()
}

pub fn call_place_single() -> SignedPayload {
    SignedPayload::Single(
        ActionPayload::new(
            AssertionKind::Action(ActionType::CallPlace),
            common(1, Some(4812)),
            Target::new(TargetType::Conversation, id(IdKind::Conversation, 3)).unwrap(),
            content::call_place_direct(
                &id(IdKind::Call, 3),
                &[content::CallMedia::Audio],
                &Sha256Hash::of(b"offer"),
            )
            .unwrap()
            .to_wire(),
            None,
        )
        .unwrap(),
    )
}

pub fn message_anchor() -> SignedPayload {
    SignedPayload::Single(
        ActionPayload::new(
            AssertionKind::Action(ActionType::MessageSend),
            common(2, Some(4813)),
            Target::new(TargetType::Conversation, id(IdKind::Conversation, 4)).unwrap(),
            content::message(&sealed()).to_wire(),
            Some(GraceGrant {
                gk_pub: b64url_encode(&public_key_to_spki(gk().verifying_key())),
                x_s: 60,
                y_max: 5,
                policy_version: 7,
            }),
        )
        .unwrap(),
    )
}

pub fn webauthn_message() -> SignedPayload {
    SignedPayload::Single(
        ActionPayload::new(
            AssertionKind::Action(ActionType::MessageSend),
            common(3, None),
            Target::new(TargetType::Conversation, id(IdKind::Conversation, 6)).unwrap(),
            content::message(b"\x01webauthn-sealed").to_wire(),
            None,
        )
        .unwrap(),
    )
}

pub fn mgmt_revoke() -> SignedPayload {
    SignedPayload::Single(
        ActionPayload::new(
            AssertionKind::Mgmt(MgmtType::DeviceRevoke),
            common(4, Some(4814)),
            Target::new(TargetType::Credential, id(IdKind::Credential, 5)).unwrap(),
            Sha256Hash::of(b"{}").to_wire(),
            None,
        )
        .unwrap(),
    )
}

pub fn batch_items(n: usize) -> Vec<BatchItem> {
    (0..n)
        .map(|i| BatchItem {
            action_type: ActionType::MessageSend,
            target: Target::new(TargetType::Conversation, id(IdKind::Conversation, 100 + i as u8))
                .unwrap(),
            content_hash: content::message(format!("outbox-{i}").as_bytes()).to_wire(),
            nonce: uuid_v7(T0 + 1000 + i as u64, [i as u8; 10])
                .hyphenated()
                .to_string(),
        })
        .collect()
}

pub fn message_batch(n: usize) -> SignedPayload {
    SignedPayload::Batch(BatchPayload::new(common(5, Some(4815)), batch_items(n)).unwrap())
}

pub fn grace_message(index: u32, prev: &Sha256Hash) -> GracePayload {
    let p = GracePayload {
        v: 1,
        action_type: ActionType::MessageSendGrace,
        actor_id: id(IdKind::User, 1),
        credential_id: id(IdKind::Credential, 2),
        target: Target::new(TargetType::Conversation, id(IdKind::Conversation, 4)).unwrap(),
        content_hash: content::message(format!("grace-{index}").as_bytes()).to_wire(),
        anchor_assertion_id: id(IdKind::Assertion, 6),
        grace_index: index,
        prev_digest: prev.to_wire(),
        client_action_id: cai(20 + index as u8),
        client_ts: T0 as i64 + 31_754 + index as i64,
    };
    p.validate().unwrap();
    p
}
