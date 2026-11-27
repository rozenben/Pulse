//! [`Api`] over the Go stack: REST with DPoP-bound access tokens and the
//! `/v1/ws` WebSocket for delivery (`message.sync`, acks).
//!
//! Every response is untrusted: ledgers are verified end to end here
//! (`verify_credentials_response`) and everything else is re-checked by the
//! engine.

use std::collections::HashSet;
use std::net::TcpStream;
use std::time::{Duration, Instant};

use pulse_core::encoding::{b64url_encode, Sha256Hash};
use pulse_core::ledger::{verify_credentials_response, LedgerView};
use pulse_core::ratchet::PrekeyBundle;
use pulse_sim::keys::{dpop_proof, P256Key};
use serde_json::{json, Value};
use tungstenite::client::IntoClientRequest;
use tungstenite::http::HeaderValue;
use tungstenite::{Message, WebSocket};

use crate::api::{
    Api, Challenge, ConversationInfo, GraceInfo, InboxItem, Incoming, Notice, SendAck, ServerEvent,
};
use crate::error::{ClientError, Result};

const WS_TIMEOUT: Duration = Duration::from_secs(15);

/// HTTP + WebSocket transport for one device session.
pub struct HttpApi {
    base: String,
    access_token: String,
    dpop: P256Key,
    ws: Option<WebSocket<TcpStream>>,
    /// Frames that arrived while waiting for another reply.
    buffered: Vec<Incoming>,
    /// Unsolicited grace frames (`grace.ended`, `grace.policy`).
    events: Vec<ServerEvent>,
    next_id: u64,
    started: Instant,
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn transport(e: impl std::fmt::Display) -> ClientError {
    ClientError::Transport(e.to_string())
}

fn problem(status: u16, body: &str) -> ClientError {
    let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
    ClientError::Api {
        status,
        code: v["code"].as_str().unwrap_or("HTTP_ERROR").to_string(),
        detail: v["detail"]
            .as_str()
            .unwrap_or(body)
            .chars()
            .take(500)
            .collect(),
    }
}

impl HttpApi {
    /// `base` is `http://host:port` (no trailing slash).
    pub fn new(base: &str, access_token: &str, dpop: P256Key) -> Self {
        HttpApi {
            base: base.trim_end_matches('/').to_string(),
            access_token: access_token.to_string(),
            dpop,
            ws: None,
            buffered: Vec::new(),
            events: Vec::new(),
            next_id: 1,
            started: Instant::now(),
        }
    }

    fn auth(&self, method: &str, htu: &str) -> Result<(String, String)> {
        let ath = b64url_encode(&Sha256Hash::of(self.access_token.as_bytes()).0);
        let proof = dpop_proof(&self.dpop, method, htu, now_ms() / 1000, Some(&ath), None)?;
        Ok((format!("DPoP {}", self.access_token), proof))
    }

    fn call(&self, method: &str, path: &str, body: Option<&Value>, want: &[u16]) -> Result<Value> {
        let url = format!("{}{}", self.base, path);
        let htu = url.split('?').next().unwrap_or(&url).to_string();
        let (authz, proof) = self.auth(method, &htu)?;
        let req = ureq::request(method, &url)
            .timeout(Duration::from_secs(30))
            .set("Authorization", &authz)
            .set("DPoP", &proof);
        let res = match body {
            Some(b) => req.send_json(b.clone()),
            None => req.call(),
        };
        match res {
            Ok(r) => {
                let status = r.status();
                let text = r.into_string().map_err(transport)?;
                if !want.contains(&status) {
                    return Err(problem(status, &text));
                }
                if text.is_empty() {
                    return Ok(Value::Null);
                }
                serde_json::from_str(&text).map_err(|e| transport(format!("response json: {e}")))
            }
            Err(ureq::Error::Status(code, r)) => {
                Err(problem(code, &r.into_string().unwrap_or_default()))
            }
            Err(e) => Err(transport(e)),
        }
    }

    fn connect(&mut self) -> Result<()> {
        if self.ws.is_some() {
            return Ok(());
        }
        let hostport = self
            .base
            .strip_prefix("http://")
            .ok_or_else(|| transport("only http:// servers are supported in dev"))?
            .to_string();
        let htu = format!("{}/v1/ws", self.base);
        let (authz, proof) = self.auth("GET", &htu)?;
        let mut req = format!("ws://{hostport}/v1/ws")
            .into_client_request()
            .map_err(transport)?;
        req.headers_mut().insert(
            "Authorization",
            HeaderValue::from_str(&authz).map_err(transport)?,
        );
        req.headers_mut()
            .insert("DPoP", HeaderValue::from_str(&proof).map_err(transport)?);
        let stream = TcpStream::connect(&hostport).map_err(transport)?;
        stream
            .set_read_timeout(Some(WS_TIMEOUT))
            .map_err(transport)?;
        let (ws, resp) = tungstenite::client::client(req, stream).map_err(|e| match e {
            tungstenite::HandshakeError::Failure(tungstenite::Error::Http(r)) => {
                let body = r
                    .body()
                    .as_ref()
                    .map(|b| String::from_utf8_lossy(b).to_string())
                    .unwrap_or_default();
                problem(r.status().as_u16(), &body)
            }
            e => transport(e),
        })?;
        let _ = resp;
        self.ws = Some(ws);
        let hello = self.read_frame()?;
        if hello["op"] != "hello" {
            return Err(transport(format!("expected hello, got {}", hello["op"])));
        }
        Ok(())
    }

    fn read_frame(&mut self) -> Result<Value> {
        let ws = self.ws.as_mut().ok_or_else(|| transport("not connected"))?;
        loop {
            match ws.read().map_err(transport)? {
                Message::Text(t) => {
                    return serde_json::from_str(&t).map_err(|e| transport(format!("frame: {e}")))
                }
                Message::Close(_) => {
                    self.ws = None;
                    return Err(transport("socket closed"));
                }
                _ => continue,
            }
        }
    }

    fn send_frame(&mut self, op: &str, d: Value) -> Result<String> {
        self.connect()?;
        let id = format!("c{}", self.next_id);
        self.next_id += 1;
        let f = json!({"op": op, "id": id, "d": d});
        self.ws
            .as_mut()
            .expect("connected")
            .send(Message::Text(f.to_string()))
            .map_err(transport)?;
        Ok(id)
    }

    /// Buffer a delivery frame; returns false for frames that are not one.
    fn buffer(&mut self, f: &Value) -> Result<bool> {
        match f["op"].as_str() {
            Some("message.new") => {
                let it: InboxItem = serde_json::from_value(f["d"].clone())?;
                self.buffered.push(Incoming::Message(it));
                Ok(true)
            }
            Some("notice") => {
                let n: Notice = serde_json::from_value(f["d"].clone())?;
                self.buffered.push(Incoming::Notice(n));
                Ok(true)
            }
            Some(op @ ("grace.ended" | "grace.policy"))
                if f["id"].as_str().unwrap_or("").is_empty() =>
            {
                self.events.push(ServerEvent {
                    op: op.to_string(),
                    d: f["d"].clone(),
                });
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Wait for the reply to request `id` (buffering deliveries meanwhile).
    fn await_reply(&mut self, id: &str) -> Result<Value> {
        loop {
            let f = self.read_frame()?;
            if self.buffer(&f)? {
                continue;
            }
            if f["id"].as_str() == Some(id) {
                if f["op"] == "error" {
                    let d = &f["d"];
                    return Err(ClientError::Api {
                        status: d["status"].as_u64().unwrap_or(0) as u16,
                        code: d["code"].as_str().unwrap_or("ERROR").into(),
                        detail: d["detail"].as_str().unwrap_or("").into(),
                    });
                }
                return Ok(f);
            }
        }
    }

    /// Send one raw frame on this session's WebSocket and wait for its
    /// reply (used by tests to model a stolen token on another connection).
    pub fn raw_request(&mut self, op: &str, d: Value) -> Result<Value> {
        let id = self.send_frame(op, d)?;
        self.await_reply(&id)
    }

    fn ws_ack(&mut self, op: &str, body: &Value) -> Result<SendAck> {
        let f = self.raw_request(op, body.clone())?;
        if f["op"] != "message.ack" {
            return Err(transport(format!("expected message.ack, got {}", f["op"])));
        }
        Ok(serde_json::from_value(f["d"].clone())?)
    }

    /// Read whatever frames are already waiting (bounded, short timeout)
    /// and buffer them. Errors are ignored: a dead socket shows up at the
    /// next request, and the server has ended the chain on close anyway.
    fn poll_idle(&mut self) {
        let Some(ws) = self.ws.as_mut() else { return };
        let _ = ws
            .get_ref()
            .set_read_timeout(Some(Duration::from_millis(30)));
        for _ in 0..64 {
            let Some(ws) = self.ws.as_mut() else { break };
            match ws.read() {
                Ok(Message::Text(t)) => {
                    if let Ok(f) = serde_json::from_str::<Value>(&t) {
                        let _ = self.buffer(&f);
                    }
                }
                Ok(Message::Close(_)) => {
                    self.ws = None;
                    break;
                }
                Ok(_) => continue,
                Err(tungstenite::Error::Io(e))
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    break
                }
                Err(_) => {
                    self.ws = None;
                    break;
                }
            }
        }
        if let Some(ws) = self.ws.as_mut() {
            let _ = ws.get_ref().set_read_timeout(Some(WS_TIMEOUT));
        }
    }

    /// Close the socket politely.
    pub fn close(&mut self) {
        if let Some(mut ws) = self.ws.take() {
            let _ = ws.close(None);
            let _ = ws.flush();
        }
    }
}

impl Api for HttpApi {
    fn now_ms(&self) -> i64 {
        now_ms()
    }

    fn ledger(&mut self, user_id: &str) -> Result<LedgerView> {
        let url = format!("{}/v1/users/{user_id}/credentials", self.base);
        let (authz, proof) = self.auth("GET", &url)?;
        let res = ureq::get(&url)
            .timeout(Duration::from_secs(30))
            .set("Authorization", &authz)
            .set("DPoP", &proof)
            .call();
        let text = match res {
            Ok(r) => r.into_string().map_err(transport)?,
            Err(ureq::Error::Status(code, r)) => {
                return Err(problem(code, &r.into_string().unwrap_or_default()))
            }
            Err(e) => return Err(transport(e)),
        };
        // Strict parse (duplicate keys etc. refused), then full verification.
        let v = pulse_core::jcs::parse_strict(&text).map_err(|e| ClientError::Ledger {
            code: "LEDGER_INVALID",
            detail: e.to_string(),
        })?;
        verify_credentials_response(&v).map_err(|e| ClientError::Ledger {
            code: "LEDGER_INVALID",
            detail: e.to_string(),
        })
    }

    fn prekey_bundles(&mut self, user_id: &str) -> Result<Vec<PrekeyBundle>> {
        let v = self.call(
            "GET",
            &format!("/v1/users/{user_id}/prekey-bundles"),
            None,
            &[200],
        )?;
        let mut out = Vec::new();
        for b in v["bundles"].as_array().cloned().unwrap_or_default() {
            // A malformed bundle is skipped (it would not verify anyway).
            if let Ok(p) = PrekeyBundle::parse_json(&b.to_string()) {
                out.push(p);
            }
        }
        Ok(out)
    }

    fn challenge(&mut self, action_type: &str) -> Result<Challenge> {
        let v = self.call(
            "POST",
            "/v1/actions/challenge",
            Some(&json!({"action_type": action_type, "count": 1})),
            &[201],
        )?;
        let c = v["challenges"]
            .get(0)
            .cloned()
            .ok_or_else(|| transport("no challenge issued"))?;
        Ok(Challenge {
            challenge_id: c["challenge_id"].as_str().unwrap_or_default().into(),
            challenge: c["challenge"].as_str().unwrap_or_default().into(),
        })
    }

    fn conversation(&mut self, conversation_id: &str) -> Result<ConversationInfo> {
        let v = self.call("GET", "/v1/conversations", None, &[200])?;
        let c = v["conversations"]
            .as_array()
            .and_then(|a| a.iter().find(|c| c["conversation_id"] == conversation_id))
            .cloned()
            .ok_or_else(|| ClientError::Api {
                status: 404,
                code: "NOT_FOUND".into(),
                detail: "conversation".into(),
            })?;
        let members = c["members"]
            .as_array()
            .map(|m| {
                m.iter()
                    .filter(|m| m["left"] != true)
                    .filter_map(|m| m["user_id"].as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        Ok(ConversationInfo {
            conversation_id: conversation_id.into(),
            kind: c["kind"].as_str().unwrap_or_default().into(),
            members,
        })
    }

    fn submit_message(&mut self, body: &Value) -> Result<SendAck> {
        let v = self.call("POST", "/v1/messages", Some(body), &[200, 201])?;
        Ok(serde_json::from_value(v)?)
    }

    fn submit_control(&mut self, conversation_id: &str, body: &Value) -> Result<Value> {
        self.call(
            "POST",
            &format!("/v1/conversations/{conversation_id}/control"),
            Some(body),
            &[200],
        )
    }

    fn fetch(&mut self) -> Result<Vec<Incoming>> {
        let id = self.send_frame("message.sync", json!({}))?;
        self.await_reply(&id)?;
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for it in std::mem::take(&mut self.buffered) {
            let key = match &it {
                Incoming::Message(m) => m.item_id.clone(),
                Incoming::Notice(n) => n.item_id.clone(),
            };
            if seen.insert(key) {
                out.push(it);
            }
        }
        Ok(out)
    }

    fn ack(&mut self, message_id: &str) -> Result<()> {
        let id = self.send_frame("message.delivery_ack", json!({"message_id": message_id}))?;
        self.await_reply(&id).map(|_| ())
    }

    fn ack_notice(&mut self, item_id: &str) -> Result<()> {
        let id = self.send_frame("notice.ack", json!({"item_id": item_id}))?;
        self.await_reply(&id).map(|_| ())
    }

    fn monotonic_ms(&self) -> i64 {
        self.started.elapsed().as_millis() as i64
    }

    fn submit_anchor(&mut self, body: &Value) -> Result<SendAck> {
        self.ws_ack("message.send", body)
    }

    fn submit_grace(&mut self, body: &Value) -> Result<SendAck> {
        self.ws_ack("message.send_grace", body)
    }

    fn grace_end(&mut self) -> Result<()> {
        if self.ws.is_none() {
            // No socket, no chain: the server already ended it on close.
            return Ok(());
        }
        self.raw_request("grace.end", json!({})).map(|_| ())
    }

    fn grace_info(&mut self, conversation_id: &str) -> Result<GraceInfo> {
        let v = self.call(
            "GET",
            &format!("/v1/conversations/{conversation_id}/grace"),
            None,
            &[200],
        )?;
        Ok(serde_json::from_value(v)?)
    }

    fn set_grace_policy(&mut self, body: &Value) -> Result<Value> {
        self.call("POST", "/v1/grace/policy", Some(body), &[200, 201])
    }

    fn take_events(&mut self) -> Vec<ServerEvent> {
        // Pick up frames that arrived while idle (non-blocking poll).
        self.poll_idle();
        std::mem::take(&mut self.events)
    }
}

impl Drop for HttpApi {
    fn drop(&mut self) {
        self.close();
    }
}
