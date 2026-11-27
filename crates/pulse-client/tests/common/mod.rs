//! In-memory fake Pulse server for engine tests. It is deliberately a
//! *hostile-capable* server: tests reach into its state to forge, reroute,
//! drop or rewrite what it delivers.

#![allow(dead_code)]

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use pulse_client::api::{
    Challenge, ConversationInfo, GraceAck, GraceInfo, Incoming, Notice, OwnPolicy, PolicyValues,
    ServerEvent,
};
use pulse_client::{Api, Client, ClientError, InboxItem, Result, SendAck, Store};
use pulse_core::encoding::{b64url_encode, Sha256Hash};
use pulse_core::enrollment::Platform;
use pulse_core::ids::{IdKind, PulseId};
use pulse_core::ledger::{LedgerCredential, LedgerView, Role};
use pulse_core::ratchet::PrekeyBundle;
use pulse_sim::Device;
use rand_core::{OsRng, RngCore};
use serde_json::{json, Value};

pub const NOW: i64 = 1_767_225_600_000;

pub fn id(kind: IdKind) -> String {
    let mut r = [0u8; 10];
    OsRng.fill_bytes(&mut r);
    PulseId::from_parts(kind, (NOW - 5_000) as u64, r).to_wire()
}

#[derive(Default)]
pub struct State {
    pub now: i64,
    pub ledgers: HashMap<String, LedgerView>,
    pub bundles: HashMap<String, Vec<PrekeyBundle>>,
    pub conversations: HashMap<String, Vec<String>>,
    pub next_seq: HashMap<String, i64>,
    /// Per device id, in delivery order.
    pub inbox: HashMap<String, Vec<Incoming>>,
    pub acked: Vec<(String, String)>,
    pub notice_acked: Vec<(String, String)>,
    pub controls: Vec<Value>,
    pub ledger_fetches: usize,
    /// Monotonic clock (ms). Tests move it with `now` unless they model a
    /// wall-clock jump.
    pub mono: i64,
    /// What the server says the recipient's effective grace limits are
    /// (x_eff, y_eff, policy_version); `None` = grace off.
    pub grant: Option<(u32, u32, u64)>,
    /// The caller's own policy as reported by `grace_info`.
    pub own_policy: Option<OwnPolicy>,
    /// Force the next grace submission to fail with this `GRACE_*` code.
    pub force_grace_error: Option<String>,
    /// Server chain state per credential device: (connection, anchor, conversation, next_index, y_max).
    pub chains: HashMap<String, ServerChain>,
    pub events: HashMap<String, Vec<ServerEvent>>,
    pub grace_ends: Vec<String>,
    pub policy_sets: Vec<Value>,
    pub grace_submissions: usize,
}

#[derive(Clone, Debug)]
pub struct ServerChain {
    pub connection: u64,
    pub anchor_assertion_id: String,
    pub conversation_id: String,
    pub next_index: u32,
    pub y_max: u32,
    pub expires_at: i64,
}

pub type Shared = Rc<RefCell<State>>;

pub struct FakeApi {
    pub st: Shared,
    pub user_id: String,
    pub device_id: String,
    /// WebSocket connection id (a stolen token gets a new connection).
    pub connection: u64,
}

fn api_err(status: u16, code: &str) -> ClientError {
    ClientError::Api {
        status,
        code: code.into(),
        detail: code.into(),
    }
}

impl FakeApi {
    fn enqueue(&self, body: &Value, assertion: Value, grace: Option<(&str, u32)>) -> SendAck {
        let mut s = self.st.borrow_mut();
        let conv = body["conversation_id"].as_str().unwrap().to_string();
        let seq = {
            let n = s.next_seq.entry(conv.clone()).or_insert(1);
            *n += 1;
            *n - 1
        };
        let message_id = id(IdKind::Message);
        let assertion_id = id(IdKind::Assertion);
        let c = body["ciphertext"].as_str().unwrap().to_string();
        let now = s.now;
        for e in body["recipient_envelopes"].as_array().unwrap() {
            let dev = e["device_id"].as_str().unwrap().to_string();
            let item = InboxItem {
                item_id: id(IdKind::Message),
                message_id: message_id.clone(),
                conversation_id: conv.clone(),
                conversation_seq: seq,
                sender_user_id: self.user_id.clone(),
                sender_device_id: self.device_id.clone(),
                server_ts: now,
                sealed_content: c.clone(),
                content_hash: String::new(),
                assertion: assertion.clone(),
                assertion_id: assertion_id.clone(),
                bav_receipt_sig: "receipt".into(),
                capsule: e["capsule"].clone(),
                action_type: Some(
                    if grace.is_some() {
                        "MESSAGE_SEND_GRACE"
                    } else {
                        "MESSAGE_SEND"
                    }
                    .into(),
                ),
                anchor_assertion_id: grace.map(|g| g.0.to_string()),
                grace_index: grace.map(|g| g.1),
            };
            s.inbox
                .entry(dev)
                .or_default()
                .push(Incoming::Message(item));
        }
        SendAck {
            message_id,
            conversation_id: conv,
            conversation_seq: seq,
            server_ts: now,
            assertion_id,
            bav_receipt_sig: Some("receipt".into()),
            missing_capsules: vec![],
            next_challenge: None,
            grace: None,
        }
    }
}

impl Api for FakeApi {
    fn now_ms(&self) -> i64 {
        self.st.borrow().now
    }
    fn ledger(&mut self, user_id: &str) -> Result<LedgerView> {
        let mut s = self.st.borrow_mut();
        s.ledger_fetches += 1;
        s.ledgers
            .get(user_id)
            .cloned()
            .ok_or_else(|| ClientError::Api {
                status: 404,
                code: "NOT_FOUND".into(),
                detail: user_id.into(),
            })
    }
    fn prekey_bundles(&mut self, user_id: &str) -> Result<Vec<PrekeyBundle>> {
        Ok(self
            .st
            .borrow()
            .bundles
            .get(user_id)
            .cloned()
            .unwrap_or_default())
    }
    fn challenge(&mut self, _action_type: &str) -> Result<Challenge> {
        let mut c = [0u8; 32];
        OsRng.fill_bytes(&mut c);
        Ok(Challenge {
            challenge_id: id(IdKind::Challenge),
            challenge: b64url_encode(&c),
        })
    }
    fn conversation(&mut self, conversation_id: &str) -> Result<ConversationInfo> {
        let s = self.st.borrow();
        let members = s
            .conversations
            .get(conversation_id)
            .cloned()
            .ok_or_else(|| ClientError::Api {
                status: 404,
                code: "NOT_FOUND".into(),
                detail: conversation_id.into(),
            })?;
        Ok(ConversationInfo {
            conversation_id: conversation_id.into(),
            kind: "DIRECT".into(),
            members,
        })
    }
    fn submit_message(&mut self, body: &Value) -> Result<SendAck> {
        Ok(self.enqueue(body, body["action_assertion"].clone(), None))
    }
    fn submit_control(&mut self, conversation_id: &str, body: &Value) -> Result<Value> {
        let mut s = self.st.borrow_mut();
        s.controls.push(body.clone());
        let drop_id = body["drop_message_id"].as_str().map(str::to_string);
        if let Some(d) = &drop_id {
            for q in s.inbox.values_mut() {
                q.retain(|i| !matches!(i, Incoming::Message(m) if &m.message_id == d));
            }
        }
        for e in body["recipient_envelopes"].as_array().unwrap() {
            let dev = e["device_id"].as_str().unwrap().to_string();
            let n = Notice {
                item_id: id(IdKind::Message),
                kind: "message.control".into(),
                body: json!({
                    "conversation_id": conversation_id,
                    "sender_user_id": self.user_id,
                    "sender_device_id": self.device_id,
                    "control_id": body["control_id"],
                    "capsule": e["capsule"],
                }),
            };
            s.inbox.entry(dev).or_default().push(Incoming::Notice(n));
        }
        Ok(json!({"ok": true}))
    }
    fn fetch(&mut self) -> Result<Vec<Incoming>> {
        Ok(self
            .st
            .borrow()
            .inbox
            .get(&self.device_id)
            .cloned()
            .unwrap_or_default())
    }
    fn ack(&mut self, message_id: &str) -> Result<()> {
        let mut s = self.st.borrow_mut();
        let dev = self.device_id.clone();
        if let Some(q) = s.inbox.get_mut(&dev) {
            q.retain(|i| !matches!(i, Incoming::Message(m) if m.message_id == message_id));
        }
        s.acked.push((dev, message_id.into()));
        Ok(())
    }
    fn ack_notice(&mut self, item_id: &str) -> Result<()> {
        let mut s = self.st.borrow_mut();
        let dev = self.device_id.clone();
        if let Some(q) = s.inbox.get_mut(&dev) {
            q.retain(|i| !matches!(i, Incoming::Notice(n) if n.item_id == item_id));
        }
        s.notice_acked.push((dev, item_id.into()));
        Ok(())
    }
    fn monotonic_ms(&self) -> i64 {
        self.st.borrow().mono
    }
    fn submit_anchor(&mut self, body: &Value) -> Result<SendAck> {
        let mut ack = self.enqueue(body, body["action_assertion"].clone(), None);
        let offer = body["action_assertion"]["signed_payload"]["grace"].clone();
        let mut s = self.st.borrow_mut();
        // A new anchor replaces any previous chain of this credential.
        s.chains.remove(&self.device_id);
        if let (false, Some((x_eff, y_eff, pv))) = (offer.is_null(), s.grant) {
            let x_s = offer["x_s"].as_u64().unwrap() as u32;
            let y_max = offer["y_max"].as_u64().unwrap() as u32;
            if x_s <= x_eff && y_max <= y_eff && offer["policy_version"].as_u64() == Some(pv) {
                let expires_at = ack.server_ts + i64::from(x_s) * 1000;
                s.chains.insert(
                    self.device_id.clone(),
                    ServerChain {
                        connection: self.connection,
                        anchor_assertion_id: ack.assertion_id.clone(),
                        conversation_id: ack.conversation_id.clone(),
                        next_index: 1,
                        y_max,
                        expires_at,
                    },
                );
                ack.grace = Some(GraceAck {
                    anchor_assertion_id: ack.assertion_id.clone(),
                    grace_expires_at: expires_at,
                    x_s,
                    y_max,
                    policy_version: pv,
                    grace_index: None,
                });
            }
        }
        Ok(ack)
    }
    fn submit_grace(&mut self, body: &Value) -> Result<SendAck> {
        let p = body["grace_assertion"]["signed_payload"].clone();
        let (anchor, index) = {
            let mut s = self.st.borrow_mut();
            s.grace_submissions += 1;
            if let Some(code) = s.force_grace_error.take() {
                s.chains.remove(&self.device_id);
                return Err(api_err(409, &code));
            }
            let now = s.now;
            let ch = match s.chains.get(&self.device_id) {
                // Connection binding: a stolen token on another socket has no chain.
                Some(c) if c.connection == self.connection => c.clone(),
                _ => {
                    s.chains.remove(&self.device_id);
                    return Err(api_err(409, "GRACE_NOT_ACTIVE"));
                }
            };
            let idx = p["grace_index"].as_u64().unwrap_or(0) as u32;
            let fail = if now > ch.expires_at {
                Some((410, "GRACE_EXPIRED"))
            } else if idx != ch.next_index || idx > ch.y_max {
                Some((409, "GRACE_LIMIT_REACHED"))
            } else if p["anchor_assertion_id"].as_str() != Some(ch.anchor_assertion_id.as_str())
                || body["conversation_id"].as_str() != Some(ch.conversation_id.as_str())
            {
                Some((409, "GRACE_NOT_ACTIVE"))
            } else {
                None
            };
            if let Some((st, code)) = fail {
                s.chains.remove(&self.device_id);
                return Err(api_err(st, code));
            }
            s.chains.get_mut(&self.device_id).unwrap().next_index += 1;
            (ch.anchor_assertion_id, idx)
        };
        let mut ack = self.enqueue(
            body,
            body["grace_assertion"].clone(),
            Some((&anchor, index)),
        );
        ack.grace = None;
        Ok(ack)
    }
    fn grace_end(&mut self) -> Result<()> {
        let mut s = self.st.borrow_mut();
        s.chains.remove(&self.device_id);
        s.grace_ends.push(self.device_id.clone());
        Ok(())
    }
    fn grace_info(&mut self, conversation_id: &str) -> Result<GraceInfo> {
        let s = self.st.borrow();
        let (x, y, pv) = s.grant.unwrap_or((0, 0, 0));
        Ok(GraceInfo {
            conversation_id: conversation_id.into(),
            peer_user_id: String::new(),
            recipient_policy: PolicyValues { x, y },
            policy_version: pv,
            x_eff: x,
            y_eff: y,
            own_policy: s.own_policy,
        })
    }
    fn set_grace_policy(&mut self, body: &Value) -> Result<Value> {
        let mut s = self.st.borrow_mut();
        s.policy_sets.push(body.clone());
        Ok(json!({"ok": true, "assertion_id": id(IdKind::Assertion)}))
    }
    fn take_events(&mut self) -> Vec<ServerEvent> {
        self.st
            .borrow_mut()
            .events
            .remove(&self.device_id)
            .unwrap_or_default()
    }
}

pub fn new_state() -> Shared {
    Rc::new(RefCell::new(State {
        now: NOW,
        ..Default::default()
    }))
}

/// Register a fresh simulated user (one primary device) with the server.
pub fn user(st: &Shared, platform: Platform) -> Client<FakeApi> {
    let (u, c, d) = (id(IdKind::User), id(IdKind::Credential), id(IdKind::Device));
    let mut dev = Device::new(platform, Device::default_metadata(platform)).unwrap();
    dev.bind(&u, &c, Some(&d)).unwrap();
    let ik = dev.e2ee_store_mut().unwrap().identity_key();
    let view = LedgerView {
        user_id: u.clone(),
        length: 1,
        head: Sha256Hash::of(u.as_bytes()).to_wire(),
        segments: vec![],
        credentials: vec![LedgerCredential {
            credential_id: c.clone(),
            device_id: Some(d.clone()),
            role: Role::Primary,
            public_key: b64url_encode(&dev.ask_public_key_spki().unwrap()),
            identity_key: Some(ik),
            segment: 0,
            added_seq: 1,
            added_ts: NOW - 60_000,
            ended_seq: None,
            ended_ts: None,
            ended_by: None,
        }],
    };
    let bundle = dev.local_bundle(true).unwrap();
    {
        let mut s = st.borrow_mut();
        s.ledgers.insert(u.clone(), view);
        s.bundles.insert(u.clone(), vec![bundle]);
    }
    let api = FakeApi {
        st: st.clone(),
        user_id: u,
        device_id: d,
        connection: rand_conn(),
    };
    Client::new(api, dev, None, Store::open_in_memory().unwrap()).unwrap()
}

pub fn conversation(st: &Shared, members: &[&Client<FakeApi>]) -> String {
    let conv = id(IdKind::Conversation);
    st.borrow_mut().conversations.insert(
        conv.clone(),
        members.iter().map(|c| c.api.user_id.clone()).collect(),
    );
    conv
}

pub fn cred(c: &Client<FakeApi>) -> String {
    c.device.identity().unwrap().credential_id.clone()
}

pub fn inbox_of(st: &Shared, c: &Client<FakeApi>) -> Vec<Incoming> {
    st.borrow()
        .inbox
        .get(&c.api.device_id)
        .cloned()
        .unwrap_or_default()
}

/// Take the single queued message for `c` out of its inbox.
pub fn take_message(st: &Shared, c: &Client<FakeApi>) -> InboxItem {
    let mut s = st.borrow_mut();
    let q = s.inbox.get_mut(&c.api.device_id).unwrap();
    let pos = q
        .iter()
        .position(|i| matches!(i, Incoming::Message(_)))
        .unwrap();
    match q.remove(pos) {
        Incoming::Message(m) => m,
        _ => unreachable!(),
    }
}

pub fn push(st: &Shared, c: &Client<FakeApi>, item: InboxItem) {
    st.borrow_mut()
        .inbox
        .entry(c.api.device_id.clone())
        .or_default()
        .push(Incoming::Message(item));
}

pub fn acked(st: &Shared, c: &Client<FakeApi>, message_id: &str) -> bool {
    st.borrow()
        .acked
        .iter()
        .any(|(d, m)| d == &c.api.device_id && m == message_id)
}

pub fn rand_conn() -> u64 {
    OsRng.next_u64()
}

/// Advance both clocks.
pub fn advance(st: &Shared, ms: i64) {
    let mut s = st.borrow_mut();
    s.now += ms;
    s.mono += ms;
}
