//! BAV configuration: process environment first, then the `.dev/env` file
//! written by `scripts/dev-up.sh` (same rules as the Go `config` package).

use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Deployment environment. An unset `PULSE_ENV` is production.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Env {
    Dev,
    Test,
    Production,
}

impl Env {
    /// Dev-only endpoints (test clock) and the dev test attestation root.
    pub fn is_dev_or_test(self) -> bool {
        matches!(self, Env::Dev | Env::Test)
    }
}

/// Tunables. Defaults are the DESIGN values (digest §12).
#[derive(Debug, Clone)]
pub struct Params {
    /// Challenge TTL (D-3): 120 s.
    pub challenge_ttl_ms: i64,
    /// How long an expired challenge record is kept in Redis so that a late
    /// submission is reported as `CHALLENGE_EXPIRED` rather than unknown.
    pub challenge_tombstone_ms: i64,
    /// Outstanding (unconsumed) challenges per credential: 5.
    pub max_outstanding: usize,
    /// Challenge issuance per credential per minute: 120.
    pub issue_per_minute: u64,
    /// `client_ts` window (D-13): ±90 s.
    pub clock_skew_ms: i64,
    /// Verification-token lifetime: 5 s.
    pub vtoken_ttl_ms: i64,
    /// Credential status cache TTL; never more than 5 s (INV-19, D-24).
    pub cred_cache_ttl_ms: i64,
    /// Consumed-challenge "burnt" marker and idempotency window: 24 h.
    pub consumed_ttl_ms: i64,
    /// Caller request signature window: ±30 s.
    pub caller_skew_ms: i64,
    /// Re-attestation interval (§6.13): 180 days.
    pub reattest_ms: i64,
    /// Grace hard maximum X in seconds (§5.6.1): 120; lower values tighten.
    pub grace_x_max: u32,
    /// Grace hard maximum Y (§5.6.1): 10; lower values tighten.
    pub grace_y_max: u32,
}

impl Default for Params {
    fn default() -> Self {
        Params {
            challenge_ttl_ms: 120_000,
            challenge_tombstone_ms: 600_000,
            max_outstanding: 5,
            issue_per_minute: 120,
            clock_skew_ms: 90_000,
            vtoken_ttl_ms: 5_000,
            cred_cache_ttl_ms: 5_000,
            consumed_ttl_ms: 86_400_000,
            caller_skew_ms: 30_000,
            reattest_ms: 180 * 86_400_000,
            grace_x_max: 120,
            grace_y_max: 10,
        }
    }
}

/// Process configuration.
#[derive(Debug, Clone)]
pub struct Config {
    pub env: Env,
    pub database_url: String,
    pub redis_url: String,
    pub key_dir: PathBuf,
    pub addr: String,
    pub workers: usize,
    pub params: Params,
}

fn find_repo_root(mut dir: PathBuf) -> Option<PathBuf> {
    loop {
        if dir.join("go.work").exists() {
            return Some(dir);
        }
        if !dir.pop() {
            return None;
        }
    }
}

/// Parse `KEY=VALUE` lines (blank lines and `#` comments ignored).
pub fn parse_env_file(path: &Path) -> std::io::Result<HashMap<String, String>> {
    let text = std::fs::read_to_string(path)?;
    let mut out = HashMap::new();
    for line in text.lines() {
        let s = line.trim();
        if s.is_empty() || s.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = s.split_once('=') {
            out.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    Ok(out)
}

/// Lookup function over process env, then `.dev/env`.
pub fn env_lookup() -> impl Fn(&str) -> Option<String> {
    let path = std::env::var("PULSE_DEV_ENV")
        .ok()
        .map(PathBuf::from)
        .or_else(|| {
            std::env::current_dir()
                .ok()
                .and_then(find_repo_root)
                .map(|r| r.join(".dev").join("env"))
        });
    let file = path
        .and_then(|p| parse_env_file(&p).ok())
        .unwrap_or_default();
    move |k: &str| std::env::var(k).ok().or_else(|| file.get(k).cloned())
}

impl Config {
    /// Load from the environment. `test_infra` selects the test database and
    /// Redis DB (used by integration tests).
    pub fn load(test_infra: bool) -> Result<Config, String> {
        Config::from_lookup(&env_lookup(), test_infra)
    }

    /// Build from an arbitrary variable lookup (tests inject a map).
    pub fn from_lookup(
        get: &dyn Fn(&str) -> Option<String>,
        test_infra: bool,
    ) -> Result<Config, String> {
        let env = match get("PULSE_ENV").as_deref() {
            None | Some("") | Some("production") => Env::Production,
            Some("dev") => Env::Dev,
            Some("test") => Env::Test,
            Some(other) => return Err(format!("unknown PULSE_ENV {other:?}")),
        };
        let (db_key, redis_key) = if test_infra {
            ("PULSE_TEST_DATABASE_URL", "PULSE_TEST_REDIS_URL")
        } else {
            ("PULSE_DATABASE_URL", "PULSE_REDIS_URL")
        };
        let need = |k: &str| {
            get(k)
                .filter(|v| !v.is_empty())
                .ok_or(format!("{k} not set"))
        };
        let mut params = Params::default();
        if let Some(v) = get("PULSE_BAV_CRED_CACHE_MS") {
            let ms: i64 = v.parse().map_err(|_| "bad PULSE_BAV_CRED_CACHE_MS")?;
            // Never above 5 s (INV-19).
            params.cred_cache_ttl_ms = ms.clamp(0, 5_000);
        }
        // Grace system maximums: configurable downward only (0 = kill switch).
        if let Some(v) = get("PULSE_GRACE_X_MAX") {
            let x: u32 = v.parse().map_err(|_| "bad PULSE_GRACE_X_MAX")?;
            params.grace_x_max = x.min(120);
        }
        if let Some(v) = get("PULSE_GRACE_Y_MAX") {
            let y: u32 = v.parse().map_err(|_| "bad PULSE_GRACE_Y_MAX")?;
            params.grace_y_max = y.min(10);
        }
        Ok(Config {
            env,
            database_url: need(db_key)?,
            redis_url: need(redis_key)?,
            key_dir: PathBuf::from(need("PULSE_KEY_DIR")?),
            addr: get("PULSE_BAV_ADDR").unwrap_or_else(|| "127.0.0.1:7471".into()),
            workers: get("PULSE_BAV_WORKERS")
                .and_then(|v| v.parse().ok())
                .unwrap_or(8),
            params,
        })
    }
}
