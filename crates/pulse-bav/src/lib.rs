//! Pulse BAV — Biometric Attestation Verifier (DESIGN §4.5, §4.6, §8.3).
//!
//! Issues single-use action challenges and runs the ordered VerifyAndConsume
//! checklist for native (`pulse-native-v1`) Action Assertions. Accepted
//! assertions are persisted with a signed receipt (`bav_receipt_sig`) and the
//! caller receives a 5-second verification token bound to the digest.

#![forbid(unsafe_code)]

pub mod cache;
pub mod clock;
pub mod config;
pub mod db;
pub mod error;
pub mod keys;
pub mod redis_store;
pub mod rpc;
pub mod token;
pub mod verify;

use std::time::Duration;

use cache::CredCache;
use clock::Clock;
use config::Config;
use db::Db;
use error::BavResult;
use keys::Keys;
use redis_store::RedisStore;

/// Shared BAV state.
#[derive(Clone)]
pub struct App {
    pub config: Config,
    pub db: Db,
    pub redis: RedisStore,
    pub cache: CredCache,
    pub keys: Keys,
    pub clock: Clock,
}

impl App {
    /// Build from config and keys (connections are lazy).
    pub fn new(config: Config, keys: Keys) -> BavResult<App> {
        let db = Db::new(&config.database_url)?;
        let redis = RedisStore::new(&config.redis_url)?;
        let cache = CredCache::new(Duration::from_millis(
            config.params.cred_cache_ttl_ms.max(0) as u64,
        ));
        Ok(App {
            config,
            db,
            redis,
            cache,
            keys,
            clock: Clock::new(),
        })
    }
}
