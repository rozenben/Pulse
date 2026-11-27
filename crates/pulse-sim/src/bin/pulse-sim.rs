//! `pulse-sim` — device simulator CLI with JSON I/O (used by Go tests via
//! `tests/simdriver`).
//!
//! Every command operates on a state file (`--state`, holds private keys;
//! keep it in a temp or gitignored directory). Success prints JSON on stdout
//! and exits 0. A device refusal or invalid request prints
//! `{"error":{"code","message"}}` on stdout and exits 1. Usage errors exit 2.
//! The state is saved after every command that loaded it, including
//! refusals (failed-attempt counters are device state).

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use pulse_core::encoding::b64url_decode;
use pulse_core::enrollment::Platform;
use pulse_core::ratchet::RatchetMessage;
use pulse_core::sealed::Capsule;
use pulse_sim::device::parse_challenge;
use pulse_sim::e2ee::{parse_envelope, parse_view, SendMessageRequest};
use pulse_sim::keys::dpop_proof;
use pulse_sim::requests::{BatchRequest, GraceRequest, SingleRequest};
use pulse_sim::{Device, SimError, TestRoot, Variant};
use serde_json::{json, Value};

#[derive(Parser)]
#[command(name = "pulse-sim", version, about = "Pulse device simulator")]
struct Cli {
    /// Device state file (created by `init`).
    #[arg(long, global = true, env = "PULSE_SIM_STATE")]
    state: Option<PathBuf>,
    /// Device clock in ms since the epoch (default: system time).
    #[arg(long, global = true)]
    now_ms: Option<i64>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, ValueEnum)]
enum PlatformArg {
    Android,
    Ios,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a new device (fresh ASK, DPoP key, E2EE keys).
    Init {
        #[arg(long, value_enum)]
        platform: PlatformArg,
        #[arg(long)]
        name: Option<String>,
        /// Overwrite an existing state file.
        #[arg(long)]
        force: bool,
    },
    /// Record the server-assigned user / credential / device ids.
    Bind {
        #[arg(long)]
        user_id: String,
        #[arg(long)]
        credential_id: String,
        #[arg(long)]
        device_id: Option<String>,
    },
    /// Print device status (ASK VALID/INVALIDATED, seq, lock, grace chain).
    Status,
    /// Enrollment material: attestation, binding signature, identity xsig.
    EnrollMaterial {
        /// b64url 32-byte enrollment challenge.
        #[arg(long)]
        challenge: String,
        /// genuine | software-key | untrusted-root | wrong-challenge |
        /// no-user-auth | unverified-boot | wrong-app
        #[arg(long, default_value = "genuine")]
        variant: String,
        #[arg(long, action = clap::ArgAction::Set)]
        biometric_ok: bool,
        /// Directory holding test-attestation-root.{key,crt}.
        #[arg(long, env = "PULSE_TEST_ATTESTATION_DIR", default_value = ".dev/keys")]
        root_dir: PathBuf,
    },
    /// Sign a gated action; request JSON on stdin or FILE.
    SignAction {
        #[arg(long, action = clap::ArgAction::Set)]
        biometric_ok: bool,
        file: Option<String>,
    },
    /// Sign a management assertion; request JSON on stdin or FILE.
    SignMgmt {
        #[arg(long, action = clap::ArgAction::Set)]
        biometric_ok: bool,
        file: Option<String>,
    },
    /// Sign a batch (1–10 items, one prompt).
    SignBatch {
        #[arg(long, action = clap::ArgAction::Set)]
        biometric_ok: bool,
        file: Option<String>,
    },
    /// Offline outbox: queue a sealed MESSAGE_SEND item
    /// `{"conversation_id","content_hash"}` (at most 10).
    OutboxQueue { file: Option<String> },
    /// Offline outbox: sign every queued item as one batch (one prompt):
    /// `{"challenge_id","challenge"}`.
    OutboxFlush {
        #[arg(long, action = clap::ArgAction::Set)]
        biometric_ok: bool,
        file: Option<String>,
    },
    /// Sign the next grace message with the Grace Key (no biometric).
    SignGrace { file: Option<String> },
    /// Pre-generate a Grace Key (1:1 chat opened).
    PregenGk,
    /// End the grace chain and destroy its GK.
    GraceEnd,
    /// App backgrounded (client-only chain ender).
    Background,
    /// Lock the device.
    Lock,
    /// Unlock with the device passcode (re-enables biometry; authorizes nothing).
    Unlock,
    /// Add a fingerprint / re-enroll the face: permanently invalidates the ASK.
    BiometricChange,
    /// Signed prekey plus N fresh one-time prekeys (upload body).
    Prekeys {
        #[arg(long, default_value_t = 0)]
        count: usize,
    },
    /// Rotate the signed prekey.
    RotateSpk,
    /// E2EE store status (one-time prekeys held, sessions).
    E2eeStatus,
    /// Start a session: `{"bundle":{…},"credentials":{…}}` (the owner's
    /// `GET /v1/users/{id}/credentials` response; the ledger is verified).
    SessionInit { file: Option<String> },
    /// Encrypt a capsule for peers; requires this device's ASK signature:
    /// `{"envelope":{…},"capsule":{…},"peers":[…]}`.
    EncryptCapsules { file: Option<String> },
    /// Seal, sign MESSAGE_SEND (one prompt), then encrypt capsules.
    SendMessage {
        #[arg(long, action = clap::ArgAction::Set)]
        biometric_ok: bool,
        file: Option<String>,
    },
    /// Decrypt a capsule and open `C`: `{"credentials":{…},
    /// "from_credential_id","conversation_id","sealed_content","message"}`.
    OpenMessage { file: Option<String> },
    /// RFC 9449 DPoP proof JWT signed by the device's DPoP key.
    DpopProof {
        #[arg(long)]
        htm: String,
        #[arg(long)]
        htu: String,
        #[arg(long)]
        ath: Option<String>,
        #[arg(long)]
        nonce: Option<String>,
    },
}

fn read_input(file: Option<&str>) -> Result<String, SimError> {
    let mut s = String::new();
    match file {
        None | Some("-") => {
            std::io::stdin()
                .read_to_string(&mut s)
                .map_err(|e| SimError::InvalidRequest(e.to_string()))?;
        }
        Some(p) => {
            s = std::fs::read_to_string(p)
                .map_err(|e| SimError::InvalidRequest(format!("{p}: {e}")))?
        }
    }
    Ok(s)
}

fn parse<T: serde::de::DeserializeOwned>(text: &str) -> Result<T, SimError> {
    serde_json::from_str(text).map_err(|e| SimError::InvalidRequest(e.to_string()))
}

fn field<'a>(v: &'a Value, k: &str) -> Result<&'a Value, SimError> {
    v.get(k)
        .ok_or_else(|| SimError::InvalidRequest(format!("missing field {k}")))
}

fn to_json<T: serde::Serialize>(v: &T) -> Value {
    serde_json::to_value(v).expect("output serializes")
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after epoch")
        .as_millis() as i64
}

fn state_path(cli: &Cli) -> Result<&Path, SimError> {
    cli.state
        .as_deref()
        .ok_or_else(|| SimError::InvalidRequest("--state is required".into()))
}

fn run(cli: &Cli) -> Result<Value, SimError> {
    let path = state_path(cli)?;
    let now = cli.now_ms.unwrap_or_else(now_ms);
    if let Cmd::Init {
        platform,
        name,
        force,
    } = &cli.cmd
    {
        if path.exists() && !force {
            return Err(SimError::State(format!(
                "{} exists (use --force)",
                path.display()
            )));
        }
        let platform = match platform {
            PlatformArg::Android => Platform::AndroidKeystore,
            PlatformArg::Ios => Platform::IosSe,
        };
        let mut meta = Device::default_metadata(platform);
        if let Some(n) = name {
            meta.name = n.clone();
        }
        let d = Device::new(platform, meta)?;
        d.save(path)?;
        return Ok(to_json(&d.status()));
    }
    let mut dev = Device::load(path)?;
    let out = command(&cli.cmd, &mut dev, now);
    dev.save(path)?;
    out
}

fn command(cmd: &Cmd, dev: &mut Device, now: i64) -> Result<Value, SimError> {
    Ok(match cmd {
        Cmd::Init { .. } => unreachable!("handled before load"),
        Cmd::Bind {
            user_id,
            credential_id,
            device_id,
        } => {
            dev.bind(user_id, credential_id, device_id.as_deref())?;
            to_json(&dev.status())
        }
        Cmd::Status => to_json(&dev.status()),
        Cmd::EnrollMaterial {
            challenge,
            variant,
            biometric_ok,
            root_dir,
        } => {
            let root = TestRoot::load_dir(root_dir)?;
            let ch = parse_challenge(challenge)?;
            let v: Variant = variant.parse()?;
            to_json(&dev.enrollment_material(&root, &ch, v, *biometric_ok)?)
        }
        Cmd::SignAction { biometric_ok, file } => {
            let req: SingleRequest = parse(&read_input(file.as_deref())?)?;
            to_json(&dev.sign_action(&req, *biometric_ok, now)?)
        }
        Cmd::SignMgmt { biometric_ok, file } => {
            let req: SingleRequest = parse(&read_input(file.as_deref())?)?;
            to_json(&dev.sign_mgmt(&req, *biometric_ok, now)?)
        }
        Cmd::SignBatch { biometric_ok, file } => {
            let req: BatchRequest = parse(&read_input(file.as_deref())?)?;
            to_json(&dev.sign_batch(&req, *biometric_ok, now)?)
        }
        Cmd::OutboxQueue { file } => {
            let item: pulse_sim::outbox::OutboxItem = parse(&read_input(file.as_deref())?)?;
            let n = dev.outbox_queue(item)?;
            json!({ "queued": n, "items": dev.outbox_items() })
        }
        Cmd::OutboxFlush { biometric_ok, file } => {
            let req: pulse_sim::outbox::OutboxFlushRequest = parse(&read_input(file.as_deref())?)?;
            to_json(&dev.outbox_flush(&req, *biometric_ok, now)?)
        }
        Cmd::SignGrace { file } => {
            let req: GraceRequest = parse(&read_input(file.as_deref())?)?;
            to_json(&dev.sign_grace(&req, now)?)
        }
        Cmd::PregenGk => {
            dev.pregen_gk();
            to_json(&dev.status())
        }
        Cmd::GraceEnd => {
            dev.end_grace();
            to_json(&dev.status())
        }
        Cmd::Background => {
            dev.background();
            to_json(&dev.status())
        }
        Cmd::Lock => {
            dev.lock();
            to_json(&dev.status())
        }
        Cmd::Unlock => {
            dev.unlock();
            to_json(&dev.status())
        }
        Cmd::BiometricChange => {
            dev.biometric_set_changed();
            to_json(&dev.status())
        }
        Cmd::Prekeys { count } => to_json(&dev.prekeys(*count)?),
        Cmd::RotateSpk => to_json(&dev.rotate_signed_prekey()?),
        Cmd::E2eeStatus => {
            let st = dev.e2ee_store_mut()?;
            json!({
                "credential_id": st.credential_id(),
                "identity_key": st.identity_key(),
                "one_time_prekeys": st.one_time_prekey_count(),
                "sessions": st.session_peers(),
            })
        }
        Cmd::SessionInit { file } => {
            let v: Value = parse(&read_input(file.as_deref())?)?;
            let (b, c) = (field(&v, "bundle")?, field(&v, "credentials")?);
            to_json(&dev.session_init(&b.to_string(), &c.to_string())?)
        }
        Cmd::EncryptCapsules { file } => {
            let v: Value = parse(&read_input(file.as_deref())?)?;
            let env = parse_envelope(&field(&v, "envelope")?.to_string())?;
            let capsule = Capsule::from_bytes(field(&v, "capsule")?.to_string().as_bytes())?;
            let peers: Vec<String> = serde_json::from_value(field(&v, "peers")?.clone())
                .map_err(|e| SimError::InvalidRequest(e.to_string()))?;
            to_json(&dev.encrypt_capsules(&env, &capsule, &peers)?)
        }
        Cmd::SendMessage { biometric_ok, file } => {
            let req: SendMessageRequest = parse(&read_input(file.as_deref())?)?;
            to_json(&dev.send_message(&req, *biometric_ok, now)?)
        }
        Cmd::OpenMessage { file } => {
            let v: Value = parse(&read_input(file.as_deref())?)?;
            let view = parse_view(&field(&v, "credentials")?.to_string())?;
            let s = |k: &str| -> Result<String, SimError> {
                field(&v, k)?
                    .as_str()
                    .map(String::from)
                    .ok_or_else(|| SimError::InvalidRequest(format!("{k} must be a string")))
            };
            let c = b64url_decode(&s("sealed_content")?)?;
            let msg: RatchetMessage = serde_json::from_value(field(&v, "message")?.clone())
                .map_err(|e| SimError::InvalidRequest(e.to_string()))?;
            to_json(&dev.open_message(
                &view,
                &s("from_credential_id")?,
                &s("conversation_id")?,
                &c,
                &msg,
            )?)
        }
        Cmd::DpopProof {
            htm,
            htu,
            ath,
            nonce,
        } => {
            let jwt = dpop_proof(
                dev.dpop_key(),
                htm,
                htu,
                now / 1000,
                ath.as_deref(),
                nonce.as_deref(),
            )?;
            json!({"dpop": jwt, "jkt": dev.dpop_key().jwk_thumbprint()?})
        }
    })
}

fn emit(v: &Value) {
    use std::io::Write;
    // A closed pipe is the reader's choice; never panic on it.
    let _ = writeln!(std::io::stdout(), "{v}");
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(v) => {
            emit(&v);
            ExitCode::SUCCESS
        }
        Err(e) => {
            emit(&json!({"error": {"code": e.code(), "message": e.to_string()}}));
            ExitCode::from(1)
        }
    }
}
