//! Internal RPC (HTTP/JSON on a private address). Only allow-listed callers
//! may use it: every request carries
//!
//! ```text
//! X-Pulse-Caller: <name>
//! X-Pulse-Ts:     <ms since epoch>
//! X-Pulse-Sig:    hex(HMAC-SHA256(caller_key, ts "\n" METHOD "\n" path "\n" hex(SHA-256(body))))
//! ```
//!
//! with the timestamp within ±30 s. The comparison is constant-time.

use std::io::Read;
use std::sync::Arc;

use hmac::{Hmac, Mac};
use pulse_core::encoding::b64url_encode;
use pulse_core::sig::public_key_to_spki;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tiny_http::{Header, Method, Request, Response, Server};

use crate::error::{BavError, BavResult, Code};
use crate::verify::{ChallengeRequest, VerifyRequest};
use crate::App;

/// Max request body (an envelope is a few KB; batches stay well under this).
const MAX_BODY: usize = 256 * 1024;

type HmacSha256 = Hmac<Sha256>;

/// Canonical string the caller signs.
pub fn signing_string(ts: &str, method: &str, path: &str, body: &[u8]) -> String {
    format!(
        "{ts}\n{method}\n{path}\n{}",
        hex::encode(Sha256::digest(body))
    )
}

/// Compute the caller signature (also used by tests).
pub fn caller_sig(key: &[u8], ts: &str, method: &str, path: &str, body: &[u8]) -> String {
    let mut m = HmacSha256::new_from_slice(key).expect("hmac accepts any key length");
    m.update(signing_string(ts, method, path, body).as_bytes());
    hex::encode(m.finalize().into_bytes())
}

fn header<'a>(req: &'a Request, name: &str) -> Option<&'a str> {
    req.headers()
        .iter()
        .find(|h| h.field.as_str().as_str().eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str())
}

/// Authenticate the caller; returns its name.
fn authenticate(app: &App, req: &Request, body: &[u8]) -> BavResult<String> {
    let unauth = |d: &str| BavError::new(Code::CallerUnauthorized, d.to_string());
    let name = header(req, "X-Pulse-Caller").ok_or_else(|| unauth("missing caller"))?;
    let ts = header(req, "X-Pulse-Ts").ok_or_else(|| unauth("missing timestamp"))?;
    let sig = header(req, "X-Pulse-Sig").ok_or_else(|| unauth("missing signature"))?;
    let key = app
        .keys
        .callers
        .get(name)
        .ok_or_else(|| unauth("caller not allow-listed"))?;
    let ts_ms: i64 = ts.parse().map_err(|_| unauth("bad timestamp"))?;
    // Caller freshness uses the real wall clock, not the dev offset.
    let wall = crate::clock::Clock::new().now_ms();
    if (wall - ts_ms).abs() > app.config.params.caller_skew_ms {
        return Err(unauth("stale request"));
    }
    let path = req.url().split('?').next().unwrap_or("");
    let want = caller_sig(key, ts, req.method().as_str(), path, body);
    if want.as_bytes().ct_eq(sig.as_bytes()).into() {
        Ok(name.to_string())
    } else {
        Err(unauth("bad signature"))
    }
}

fn json_response(status: u16, v: &Value) -> Response<std::io::Cursor<Vec<u8>>> {
    let ct = Header::from_bytes("Content-Type", "application/json").expect("static header");
    Response::from_data(v.to_string().into_bytes())
        .with_status_code(status)
        .with_header(ct)
}

fn error_body(e: &BavError) -> Value {
    json!({"code": e.code.as_str(), "status": e.code.status(), "detail": e.detail})
}

fn parse<T: serde::de::DeserializeOwned>(body: &[u8]) -> BavResult<T> {
    serde_json::from_slice(body)
        .map_err(|e| BavError::new(Code::AssertionMalformed, format!("bad request body: {e}")))
}

/// Every RPC route (method, path). The API surface test checks that none of
/// them, and none of their request types, accepts a PIN, password, OTP or
/// passcode (INV-12).
pub const ROUTES: &[(&str, &str)] = &[
    ("GET", "/internal/v1/health"),
    ("GET", "/internal/v1/keys"),
    ("POST", "/internal/v1/challenges"),
    ("POST", "/internal/v1/verify"),
    ("POST", "/internal/v1/credentials/invalidate"),
    ("POST", "/internal/v1/enrollment/challenge"),
    ("POST", "/internal/v1/enrollment/verify"),
    ("POST", "/internal/v1/enrollment/webauthn/verify"),
    ("POST", "/internal/v1/grace/verify"),
    ("POST", "/internal/v1/grace/end"),
    ("GET", "/internal/v1/grace/limits"),
    ("POST", "/internal/v1/grace/limits"),
    ("POST", "/internal/v1/dev/clock"),
];

/// Route one authenticated request.
pub fn route(
    app: &App,
    caller: &str,
    method: &Method,
    path: &str,
    body: &[u8],
) -> BavResult<Value> {
    match (method, path) {
        (Method::Get, "/internal/v1/health") => {
            app.db.ping()?;
            app.redis.ping()?;
            Ok(json!({"ok": true}))
        }
        (Method::Get, "/internal/v1/keys") => Ok(json!({
            "receipt_spki": b64url_encode(&public_key_to_spki(&app.keys.receipt_public())),
            "vtoken_spki": b64url_encode(&public_key_to_spki(&app.keys.vtoken_public())),
        })),
        (Method::Post, "/internal/v1/challenges") => {
            let req: ChallengeRequest = parse(body)?;
            let out = app.issue_challenges(&req)?;
            Ok(json!({"challenges": out}))
        }
        (Method::Post, "/internal/v1/verify") => {
            let req: VerifyRequest = parse(body)?;
            let out = app.verify_and_consume(caller, &req)?;
            Ok(serde_json::to_value(out).expect("outcome serializes"))
        }
        (Method::Post, "/internal/v1/grace/verify") => {
            let req: crate::grace::GraceVerifyRequest = parse(body)?;
            let out = app.verify_grace(caller, &req)?;
            Ok(serde_json::to_value(out).expect("outcome serializes"))
        }
        (Method::Post, "/internal/v1/grace/end") => {
            let req: crate::grace::GraceEndRequest = parse(body)?;
            app.end_grace(&req)
        }
        (Method::Get, "/internal/v1/grace/limits") => {
            let (x, y) = app.grace_sysmax()?;
            Ok(json!({"x_max": x, "y_max": y}))
        }
        (Method::Post, "/internal/v1/grace/limits") => {
            let req: crate::grace::GraceLimits = parse(body)?;
            app.set_grace_limits(&req)
        }
        (Method::Post, "/internal/v1/enrollment/challenge") => {
            let req: crate::attest::EnrollmentChallengeRequest = parse(body)?;
            Ok(serde_json::to_value(app.issue_enrollment_challenge(&req)?).expect("serializes"))
        }
        (Method::Post, "/internal/v1/enrollment/verify") => {
            let req: crate::attest::NativeEnrollmentRequest = parse(body)?;
            Ok(serde_json::to_value(app.verify_native_enrollment(&req)?).expect("serializes"))
        }
        (Method::Post, "/internal/v1/enrollment/webauthn/verify") => {
            let req: crate::webauthn::WebAuthnEnrollmentRequest = parse(body)?;
            Ok(serde_json::to_value(app.verify_webauthn_enrollment(&req)?).expect("serializes"))
        }
        (Method::Post, "/internal/v1/credentials/invalidate") => {
            // Push invalidation (INV-19): drop cached status immediately.
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Inv {
                credential_id: String,
            }
            let inv: Inv = parse(body)?;
            let id = pulse_core::ids::PulseId::parse_kind(
                &inv.credential_id,
                pulse_core::ids::IdKind::Credential,
            )
            .map_err(|_| BavError::new(Code::AssertionMalformed, "bad credential_id"))?;
            app.cache.invalidate(id.uuid);
            // A revoked, frozen or invalidated credential's grace chain ends
            // at once (INV-26).
            let _ = app.end_grace_for_credential(&inv.credential_id, "credential_status");
            Ok(json!({"ok": true}))
        }
        (Method::Post, "/internal/v1/dev/clock") if app.config.env.is_dev_or_test() => {
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Off {
                offset_ms: i64,
            }
            let o: Off = parse(body)?;
            app.clock.set_offset_ms(o.offset_ms);
            Ok(json!({"offset_ms": o.offset_ms}))
        }
        _ => Err(BavError::new(Code::NotFound, "no such route")),
    }
}

fn handle(app: &App, mut req: Request) {
    let mut body = Vec::new();
    let read = req
        .as_reader()
        .take(MAX_BODY as u64 + 1)
        .read_to_end(&mut body);
    let res = match read {
        Err(_) => Err(BavError::new(Code::AssertionMalformed, "unreadable body")),
        Ok(_) if body.len() > MAX_BODY => {
            Err(BavError::new(Code::AssertionMalformed, "body too large"))
        }
        Ok(_) => authenticate(app, &req, &body).and_then(|caller| {
            let path = req.url().split('?').next().unwrap_or("").to_string();
            route(app, &caller, req.method(), &path, &body)
        }),
    };
    let resp = match res {
        Ok(v) => json_response(200, &v),
        Err(e) => json_response(e.code.status(), &error_body(&e)),
    };
    let _ = req.respond(resp);
}

/// Serve forever on `app.config.addr` with `workers` threads.
pub fn serve(app: App) -> Result<(), String> {
    let server = Arc::new(Server::http(&app.config.addr).map_err(|e| e.to_string())?);
    serve_on(app, server);
    Ok(())
}

/// Serve on an already bound server (tests bind port 0).
pub fn serve_on(app: App, server: Arc<Server>) {
    let workers = app.config.workers.max(1);
    let app = Arc::new(app);
    let mut handles = Vec::new();
    for _ in 0..workers {
        let (app, server) = (app.clone(), server.clone());
        handles.push(std::thread::spawn(move || {
            while let Ok(req) = server.recv() {
                handle(&app, req);
            }
        }));
    }
    for h in handles {
        let _ = h.join();
    }
}
