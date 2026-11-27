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
use pulse_core::encoding::{b64url_decode, Sha256Hash};
use pulse_core::envelope::{Envelope, Format};
use pulse_core::payload::{GracePayload, SignedPayload};
use pulse_core::{jcs, sig, CoreError};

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
