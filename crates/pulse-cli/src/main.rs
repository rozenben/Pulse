//! `pulse-cli` — thin command-line wrapper over `pulse-core`.
//!
//! Exit codes: 0 success, 1 verification/validation failure (the stable API
//! error code is printed on stderr), 2 usage or I/O error.

use std::io::Read;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use pulse_core::digest::{
    assertion_digest, domain_digest, grace_digest, verify_grace_assertion, verify_native_assertion,
    DOMAIN_ACTION_ASSERTION, DOMAIN_GRACE_ASSERTION,
};
use pulse_core::encoding::{b64url_decode, b64url_decode_fixed, b64url_encode, Sha256Hash};
use pulse_core::envelope::{Envelope, Format};
use pulse_core::evidence::EvidenceTuple;
use pulse_core::payload::{GracePayload, SignedPayload};
use pulse_core::sealed::{self, BodyKind, SealSecrets};
use pulse_core::{jcs, ledger, sig, CoreError};
use serde_json::json;

#[derive(Parser)]
#[command(
    name = "pulse-cli",
    version,
    about = "Pulse canonicalization and assertion tool"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, ValueEnum)]
enum Domain {
    /// Detect: grace payloads (MESSAGE_SEND_GRACE) use GA, everything else AA.
    Auto,
    /// PULSE-AA-v1 (ASK Action Assertions: single, batch, management).
    Aa,
    /// PULSE-GA-v1 (Grace Key messages).
    Ga,
}

#[derive(Subcommand)]
enum Cmd {
    /// Print the RFC 8785 canonical form of a JSON document.
    Canonicalize {
        /// Input file ("-" or omitted for stdin).
        file: Option<String>,
    },
    /// Validate a signed payload and print its digest (`sha256:<hex>`).
    Digest {
        #[arg(long, value_enum, default_value = "auto")]
        domain: Domain,
        /// Hash any JSON under the domain without payload validation.
        #[arg(long)]
        raw: bool,
        file: Option<String>,
    },
    /// Verify a native or Grace Key signature over a payload.
    Verify {
        /// P-256 SubjectPublicKeyInfo DER, base64url.
        #[arg(long)]
        public_key: String,
        /// DER signature, base64url.
        #[arg(long)]
        signature: String,
        #[arg(long, value_enum, default_value = "auto")]
        domain: Domain,
        file: Option<String>,
    },
    /// Validate a §11.2 envelope and verify its native signature.
    VerifyEnvelope {
        #[arg(long)]
        public_key: String,
        file: Option<String>,
    },
    /// Compute a content_hash: `message` hashes raw bytes, `json` hashes JCS(input).
    ContentHash {
        #[arg(value_parser = ["message", "json"])]
        kind: String,
        file: Option<String>,
    },
    /// Seal a body into Sealed Content C (§7.2); prints JSON {c, content_hash, k_c, r, iv, p, capsule}.
    Seal {
        #[arg(long)]
        conversation: String,
        /// Sender credential id (bound in the AAD).
        #[arg(long)]
        credential: String,
        #[arg(long, value_parser = ["text", "media", "control"], default_value = "text")]
        kind: String,
        /// Deterministic seal: JSON {"k_c","r","iv"} (base64url) instead of random secrets.
        #[arg(long)]
        secrets: Option<String>,
        /// Body file ("-" or omitted for stdin).
        file: Option<String>,
    },
    /// Open Sealed Content (C as base64url); prints JSON {kind, body, r, content_hash}.
    Open {
        #[arg(long)]
        conversation: String,
        #[arg(long)]
        credential: String,
        /// Content key K_c, base64url.
        #[arg(long)]
        k_c: String,
        file: Option<String>,
    },
    /// Rebuild C from an evidence tuple (§17.9) and check it against the signed content_hash.
    EvidenceRebuild { file: Option<String> },
    /// Verify a device ledger (§6.7). Input is a `GET /v1/users/{id}/credentials`
    /// response (credentials are cross-checked) or a bare array of ledger items
    /// (requires --user). Prints the derived view as JSON; exits 1 on failure.
    LedgerVerify {
        #[arg(long)]
        user: Option<String>,
        file: Option<String>,
    },
}

enum Failure {
    Usage(String),
    Core(CoreError),
}

impl From<CoreError> for Failure {
    fn from(e: CoreError) -> Self {
        Failure::Core(e)
    }
}

fn read_input(file: Option<&str>) -> Result<Vec<u8>, Failure> {
    match file {
        None | Some("-") => {
            let mut buf = Vec::new();
            std::io::stdin()
                .read_to_end(&mut buf)
                .map_err(|e| Failure::Usage(e.to_string()))?;
            Ok(buf)
        }
        Some(p) => std::fs::read(p).map_err(|e| Failure::Usage(format!("{p}: {e}"))),
    }
}

fn read_text(file: Option<&str>) -> Result<String, Failure> {
    String::from_utf8(read_input(file)?).map_err(|_| Failure::Usage("input is not UTF-8".into()))
}

fn is_grace(text: &str) -> Result<bool, Failure> {
    let v = jcs::parse_strict(text)?;
    Ok(v.get("action_type").and_then(|a| a.as_str()) == Some("MESSAGE_SEND_GRACE"))
}

fn resolve(domain: Domain, text: &str) -> Result<bool, Failure> {
    Ok(match domain {
        Domain::Aa => false,
        Domain::Ga => true,
        Domain::Auto => is_grace(text)?,
    })
}

fn run(cli: Cli) -> Result<String, Failure> {
    match cli.cmd {
        Cmd::Canonicalize { file } => {
            let out = jcs::canonicalize_str(&read_text(file.as_deref())?)?;
            Ok(String::from_utf8(out).expect("JCS output is UTF-8"))
        }
        Cmd::Digest { domain, raw, file } => {
            let text = read_text(file.as_deref())?;
            let grace = resolve(domain, &text)?;
            let d = if raw {
                let dom = if grace {
                    DOMAIN_GRACE_ASSERTION
                } else {
                    DOMAIN_ACTION_ASSERTION
                };
                domain_digest(dom, &jcs::canonicalize_str(&text)?)
            } else if grace {
                grace_digest(&GracePayload::parse_json(&text)?)
            } else {
                assertion_digest(&SignedPayload::parse_json(&text)?)
            };
            Ok(d.to_wire())
        }
        Cmd::Verify {
            public_key,
            signature,
            domain,
            file,
        } => {
            let text = read_text(file.as_deref())?;
            let vk = sig::public_key_from_spki(&b64url_decode(&public_key)?)?;
            let s = b64url_decode(&signature)?;
            let d = if resolve(domain, &text)? {
                verify_grace_assertion(&vk, &GracePayload::parse_json(&text)?, &s)?
            } else {
                verify_native_assertion(&vk, &SignedPayload::parse_json(&text)?, &s)?
            };
            Ok(format!("OK {}", d.to_wire()))
        }
        Cmd::VerifyEnvelope { public_key, file } => {
            let parsed = Envelope::parse_json(&read_text(file.as_deref())?)?;
            if parsed.envelope.format != Format::Native {
                return Err(Failure::Usage(
                    "only pulse-native-v1 envelopes are verified here (WebAuthn: BAV)".into(),
                ));
            }
            let vk = sig::public_key_from_spki(&b64url_decode(&public_key)?)?;
            let d = verify_native_assertion(&vk, &parsed.payload, &parsed.signature)?;
            Ok(format!("OK {}", d.to_wire()))
        }
        Cmd::Seal {
            conversation,
            credential,
            kind,
            secrets,
            file,
        } => {
            let body = read_input(file.as_deref())?;
            let p = sealed::pad(BodyKind::parse(&kind)?, &body)?;
            let secrets = match secrets {
                None => SealSecrets::random(),
                Some(j) => {
                    let v = jcs::parse_strict(&j)?;
                    let f = |k: &str| -> Result<String, Failure> {
                        v.get(k)
                            .and_then(|x| x.as_str())
                            .map(String::from)
                            .ok_or_else(|| Failure::Usage(format!("secrets missing {k}")))
                    };
                    SealSecrets {
                        k_c: b64url_decode_fixed(&f("k_c")?)?,
                        r: b64url_decode_fixed(&f("r")?)?,
                        iv: b64url_decode_fixed(&f("iv")?)?,
                    }
                }
            };
            let s = sealed::seal_with(&p, &secrets, &conversation, &credential)?;
            Ok(json!({
                "c": b64url_encode(&s.c),
                "content_hash": s.content_hash.to_wire(),
                "k_c": b64url_encode(&s.secrets.k_c),
                "r": b64url_encode(&s.secrets.r),
                "iv": b64url_encode(&s.secrets.iv),
                "p": b64url_encode(&p),
                "capsule": b64url_encode(&s.capsule().to_bytes()),
            })
            .to_string())
        }
        Cmd::Open {
            conversation,
            credential,
            k_c,
            file,
        } => {
            let c = b64url_decode(read_text(file.as_deref())?.trim())?;
            let o = sealed::open(&c, &b64url_decode_fixed(&k_c)?, &conversation, &credential)?;
            let body = match o.kind {
                BodyKind::Media | BodyKind::Control | BodyKind::Text => {
                    String::from_utf8(o.body.clone()).unwrap_or_else(|_| b64url_encode(&o.body))
                }
            };
            Ok(json!({
                "kind": o.kind.as_str(),
                "body": body,
                "r": b64url_encode(&o.r),
                "content_hash": Sha256Hash::of(&c).to_wire(),
            })
            .to_string())
        }
        Cmd::EvidenceRebuild { file } => {
            let ev = EvidenceTuple::parse_json(&read_text(file.as_deref())?)?;
            let (c, b) = ev.rebuild()?;
            Ok(
                json!({"c": b64url_encode(&c), "content_hash": b.content_hash.to_wire()})
                    .to_string(),
            )
        }
        Cmd::LedgerVerify { user, file } => {
            let v = jcs::parse_strict(&read_text(file.as_deref())?)?;
            let view = if v.is_array() {
                let user = user
                    .ok_or_else(|| Failure::Usage("--user is required for a bare ledger".into()))?;
                let items: Vec<ledger::LedgerItem> = serde_json::from_value(v)
                    .map_err(|e| CoreError::LedgerInvalid(format!("malformed ledger: {e}")))?;
                ledger::verify_ledger(&user, &items)?
            } else {
                if let (Some(u), Some(r)) = (&user, v.get("user_id").and_then(|x| x.as_str())) {
                    if u != r {
                        return Err(CoreError::LedgerInvalid(
                            "response is for another user".into(),
                        )
                        .into());
                    }
                }
                ledger::verify_credentials_response(&v)?
            };
            Ok(serde_json::to_string(&view).expect("view serializes"))
        }
        Cmd::ContentHash { kind, file } => {
            let bytes = read_input(file.as_deref())?;
            let h = if kind == "message" {
                Sha256Hash::of(&bytes)
            } else {
                let text = String::from_utf8(bytes)
                    .map_err(|_| Failure::Usage("input is not UTF-8".into()))?;
                Sha256Hash::of(&jcs::canonicalize_str(&text)?)
            };
            Ok(h.to_wire())
        }
    }
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(out) => {
            println!("{out}");
            ExitCode::SUCCESS
        }
        Err(Failure::Core(e)) => {
            eprintln!("{}: {e}", e.api_code());
            ExitCode::from(1)
        }
        Err(Failure::Usage(m)) => {
            eprintln!("error: {m}");
            ExitCode::from(2)
        }
    }
}
