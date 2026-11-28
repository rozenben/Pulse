//! `pulse-client` — scripted client messaging scenarios against a running
//! Pulse stack, using a simulated device file (from `pulse-sim`).
//!
//! Every command prints one JSON document on stdout. Errors print
//! `{"error": code, "detail": ...}` and exit non-zero.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use pulse_client::http::HttpApi;
use pulse_client::{Client, ClientError, Store};
use pulse_sim::Device;
use serde_json::{json, Value};

#[derive(Parser)]
#[command(
    name = "pulse-client",
    about = "Pulse client messaging engine (simulated device)"
)]
struct Cli {
    /// Base URL of the Pulse API (e.g. http://127.0.0.1:8080).
    #[arg(long)]
    server: String,
    /// Path of the simulated device JSON file (persisted after every state change).
    #[arg(long)]
    device: PathBuf,
    /// Access token (DPoP-bound to the device's DPoP key).
    #[arg(long)]
    token: String,
    /// Local encrypted message store (SQLite). The store key lives next to it.
    #[arg(long)]
    db: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Seal, sign (one biometric prompt), encrypt capsules and submit a text message.
    Send {
        #[arg(long)]
        conversation: String,
        #[arg(long)]
        text: String,
        /// Model a successful biometric match (otherwise the prompt fails).
        #[arg(long, default_value_t = false)]
        biometric_ok: bool,
    },
    /// Fetch the inbox, verify each item (§7.3), store evidence, then ack.
    Sync,
    /// Print the rendered timeline of a conversation.
    Timeline {
        #[arg(long)]
        conversation: String,
    },
    /// Print the security reports of dropped messages.
    Reports,
    /// Quick send (§5.6.5): open the chat, send each `--text` in order on one
    /// WebSocket connection (the first prompts and may anchor a grace chain;
    /// later ones go as grace while it lasts, falling back to a prompted send
    /// of the same sealed content on any grace error), then leave the chat.
    QuickSend {
        #[arg(long)]
        conversation: String,
        #[arg(long)]
        text: Vec<String>,
        #[arg(long, default_value_t = false)]
        biometric_ok: bool,
        /// Interactive: after the `--text` messages, read one message per
        /// stdin line (the chat stays open on the same WebSocket) and print
        /// one JSON result line per send until EOF.
        #[arg(long, default_value_t = false)]
        stdin: bool,
    },
    /// "Require verification": incoming grace Off for one chat (signed).
    RequireVerification {
        #[arg(long)]
        conversation: String,
        #[arg(long, default_value_t = false)]
        biometric_ok: bool,
    },
    /// Delete one of your own messages for everyone (E2EE control).
    Delete {
        #[arg(long)]
        message: String,
    },
}

fn run(cli: Cli) -> Result<Value, ClientError> {
    let device = Device::load(&cli.device)?;
    let api = HttpApi::new(&cli.server, &cli.token, device.dpop_key().clone());
    let store = Store::open(&cli.db)?;
    let mut client = Client::new(api, device, Some(cli.device.clone()), store)?;
    Ok(match cli.cmd {
        Cmd::Send {
            conversation,
            text,
            biometric_ok,
        } => serde_json::to_value(client.send_text(&conversation, &text, biometric_ok)?)?,
        Cmd::Sync => json!({ "items": client.sync()? }),
        Cmd::Timeline { conversation } => json!({ "entries": client.timeline(&conversation)? }),
        Cmd::Reports => json!({ "reports": client.store().reports()? }),
        Cmd::QuickSend {
            conversation,
            text,
            biometric_ok,
            stdin,
        } => {
            client.open_chat(&conversation)?;
            let mut sends = Vec::with_capacity(text.len());
            for t in &text {
                sends.push(client.quick_send(&conversation, t, biometric_ok)?);
            }
            if stdin {
                use std::io::{BufRead, Write};
                for line in std::io::stdin().lock().lines() {
                    let Ok(line) = line else { break };
                    let out = match client.quick_send(&conversation, &line, biometric_ok) {
                        Ok(r) => serde_json::to_value(&r)?,
                        Err(e) => json!({ "error": e.code(), "detail": e.to_string() }),
                    };
                    let mut so = std::io::stdout().lock();
                    let _ = writeln!(so, "{out}");
                    let _ = so.flush();
                }
            }
            client.leave_chat(&conversation);
            json!({ "sends": sends })
        }
        Cmd::RequireVerification {
            conversation,
            biometric_ok,
        } => client.require_verification(&conversation, biometric_ok)?,
        Cmd::Delete { message } => json!({ "control_id": client.delete_for_everyone(&message)? }),
    })
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(v) => {
            println!("{v}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            println!("{}", json!({ "error": e.code(), "detail": e.to_string() }));
            ExitCode::FAILURE
        }
    }
}
