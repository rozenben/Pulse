//! End-to-end tests of the pulse-cli binary against the core test vectors.

use std::io::Write;
use std::process::{Command, Output, Stdio};

use serde_json::{json, Value};

const BIN: &str = env!("CARGO_BIN_EXE_pulse-cli");
const VECTORS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../pulse-core/testvectors");

fn run(args: &[&str], stdin: &[u8]) -> Output {
    let mut child = Command::new(BIN)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(stdin).unwrap();
    child.wait_with_output().unwrap()
}

fn stdout(o: &Output) -> String {
    String::from_utf8(o.stdout.clone())
        .unwrap()
        .trim_end()
        .to_string()
}

fn load(name: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(format!("{VECTORS}/{name}")).unwrap()).unwrap()
}

#[test]
fn canonicalize_matches_rfc_vectors() {
    for v in load("jcs.json")["vectors"].as_array().unwrap() {
        let o = run(&["canonicalize"], v["input"].as_str().unwrap().as_bytes());
        assert!(o.status.success());
        assert_eq!(stdout(&o), v["output"].as_str().unwrap(), "{}", v["name"]);
    }
    let dup = run(&["canonicalize"], br#"{"a":1,"a":2}"#);
    assert_eq!(dup.status.code(), Some(1));
}

#[test]
fn digest_and_verify_vectors() {
    for v in load("assertions.json")["vectors"].as_array().unwrap() {
        let name = v["name"].as_str().unwrap();
        let payload = serde_json::to_vec(&v["payload"]).unwrap();
        let o = run(&["digest"], &payload);
        assert!(
            o.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        assert_eq!(stdout(&o), v["digest"].as_str().unwrap(), "{name}");

        let pk = v["public_key_spki"].as_str().unwrap();
        let sig = v["signature"].as_str().unwrap();
        let ok = run(
            &["verify", "--public-key", pk, "--signature", sig],
            &payload,
        );
        assert!(ok.status.success(), "{name}");
        assert_eq!(stdout(&ok), format!("OK {}", v["digest"].as_str().unwrap()));

        let high = v["signature_high_s"].as_str().unwrap();
        let bad = run(
            &["verify", "--public-key", pk, "--signature", high],
            &payload,
        );
        assert_eq!(bad.status.code(), Some(1), "{name}: high-S must fail");
        assert!(String::from_utf8_lossy(&bad.stderr).contains("ASSERTION_SIGNATURE_INVALID"));

        // Forcing the other domain must fail.
        let other = if v["domain"] == "PULSE-GA-v1" {
            "aa"
        } else {
            "ga"
        };
        let cross = run(
            &[
                "verify",
                "--domain",
                other,
                "--public-key",
                pk,
                "--signature",
                sig,
            ],
            &payload,
        );
        assert_eq!(
            cross.status.code(),
            Some(1),
            "{name}: cross-domain must fail"
        );
    }
}

#[test]
fn content_hash_subcommand() {
    let o = run(&["content-hash", "json"], br#"{ "reaction" : "LIKE" }"#);
    let direct = run(&["content-hash", "message"], br#"{"reaction":"LIKE"}"#);
    assert!(o.status.success() && direct.status.success());
    assert_eq!(stdout(&o), stdout(&direct));
    assert!(stdout(&o).starts_with("sha256:"));
}

#[test]
fn seal_open_and_evidence_subcommands() {
    let v = load("sealed.json");
    let s = |k: &str| v[k].as_str().unwrap().to_string();
    let secrets = json!({"k_c": s("k_c"), "r": s("r"), "iv": s("iv")}).to_string();
    let conv = s("conversation_id");
    let cred = s("sender_credential_id");
    let o = run(
        &[
            "seal",
            "--conversation",
            &conv,
            "--credential",
            &cred,
            "--secrets",
            &secrets,
        ],
        s("body").as_bytes(),
    );
    let out: Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!(out["c"], v["c"]);
    assert_eq!(out["content_hash"], v["content_hash"]);

    let o = run(
        &[
            "open",
            "--conversation",
            &conv,
            "--credential",
            &cred,
            "--k-c",
            &s("k_c"),
        ],
        s("c").as_bytes(),
    );
    let out: Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!(out["body"], v["body"]);

    // Wrong conversation in the AAD fails with exit 1.
    let o = run(
        &[
            "open",
            "--conversation",
            &v["assertion"]["signed_payload"]["actor_id"]
                .as_str()
                .unwrap()
                .replace("usr_", "cnv_"),
            "--credential",
            &cred,
            "--k-c",
            &s("k_c"),
        ],
        s("c").as_bytes(),
    );
    assert_eq!(o.status.code(), Some(1));

    let ev = json!({"v":1,"p":s("p"),"r":s("r"),"k_c":s("k_c"),"ver":1,
        "commit": pulse_core_commit(&s("c")),"iv":s("iv"),"assertion":v["assertion"]});
    let o = run(&["evidence-rebuild"], ev.to_string().as_bytes());
    let out: Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!(out["c"], v["c"]);
}

fn pulse_core_commit(c_b64: &str) -> String {
    use pulse_core::encoding::{b64url_decode, b64url_encode};
    b64url_encode(&b64url_decode(c_b64).unwrap()[1..33])
}
