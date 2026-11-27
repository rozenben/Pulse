//! Pulse BAV binary: `pulse-bav` serves the internal RPC on `PULSE_BAV_ADDR`.

#![forbid(unsafe_code)]

use pulse_bav::config::Config;
use pulse_bav::keys::Keys;
use pulse_bav::{rpc, App};

fn main() {
    let test_infra = std::env::args().any(|a| a == "--test-infra");
    let config = match Config::load(test_infra) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("pulse-bav: config: {e}");
            std::process::exit(2);
        }
    };
    let keys = match Keys::load(&config.key_dir) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("pulse-bav: keys: {e}");
            std::process::exit(2);
        }
    };
    if keys.callers.is_empty() {
        eprintln!("pulse-bav: no allow-listed callers (bav-caller-*.hex) in key dir");
        std::process::exit(2);
    }
    let addr = config.addr.clone();
    let app = match App::new(config, keys) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("pulse-bav: {e}");
            std::process::exit(2);
        }
    };
    eprintln!("pulse-bav: listening on {addr}");
    if let Err(e) = rpc::serve(app) {
        eprintln!("pulse-bav: {e}");
        std::process::exit(1);
    }
}
