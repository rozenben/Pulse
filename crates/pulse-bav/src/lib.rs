//! Pulse BAV — Biometric Attestation Verifier (DESIGN §4.5, §4.6, §8.3).
//!
//! Issues single-use action challenges and runs the ordered VerifyAndConsume
//! checklist for native (`pulse-native-v1`) Action Assertions. Accepted
//! assertions are persisted with a signed receipt (`bav_receipt_sig`) and the
//! caller receives a 5-second verification token bound to the digest.
//!
//! It also verifies enrollment proofs ([`attest`]: Android-key-like and
//! App-Attest-like attestations against the active [`trust`] profile) and
//! WebAuthn registrations and assertions ([`webauthn`]).

#![forbid(unsafe_code)]

pub mod attest;
pub mod cache;
pub mod chain;
pub mod clock;
pub mod config;
pub mod db;
pub mod error;
pub mod grace;
pub mod keys;
pub mod redis_store;
pub mod rpc;
pub mod token;
pub mod trust;
pub mod verify;
pub mod webauthn;

use std::sync::Arc;
use std::time::Duration;

use cache::CredCache;
use clock::Clock;
use config::Config;
use db::Db;
use error::BavResult;
use keys::Keys;
use redis_store::RedisStore;
use trust::TrustProfile;

/// Shared BAV state.
#[derive(Clone)]
pub struct App {
    pub config: Config,
    pub db: Db,
    pub redis: RedisStore,
    pub cache: CredCache,
    pub keys: Keys,
    pub clock: Clock,
    /// Attestation trust profile (dev or production, §4.3, INV-13).
    pub trust: Arc<TrustProfile>,
}

impl App {
    /// Build from config and keys (connections are lazy).
    pub fn new(config: Config, keys: Keys) -> BavResult<App> {
        let db = Db::new(&config.database_url)?;
        let redis = RedisStore::new(&config.redis_url)?;
        let cache = CredCache::new(Duration::from_millis(
            config.params.cred_cache_ttl_ms.max(0) as u64,
        ));
        let trust = TrustProfile::for_env(config.env, &config.key_dir, &config::env_lookup())
            .map_err(|e| error::BavError::unavailable(format_args!("trust profile: {e}")))?;
        Ok(App {
            config,
            db,
            redis,
            cache,
            keys,
            clock: Clock::new(),
            trust: Arc::new(trust),
        })
    }
}
