//! Credential status cache. Entries live at most `ttl` (≤ 5 s, INV-19) and
//! are dropped immediately by push invalidation (the invalidate RPC) when a
//! credential is revoked, frozen or invalidated.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use uuid::Uuid;

use crate::db::{CredInfo, Db};
use crate::error::BavResult;

/// Hard upper bound on the cache TTL.
pub const MAX_TTL: Duration = Duration::from_secs(5);

/// Cached entry: load time and the credential.
type Entry = (Instant, Arc<CredInfo>);

/// TTL cache in front of [`Db::load_credential`].
#[derive(Clone)]
pub struct CredCache {
    ttl: Duration,
    inner: Arc<Mutex<HashMap<Uuid, Entry>>>,
}

impl CredCache {
    pub fn new(ttl: Duration) -> Self {
        CredCache {
            ttl: ttl.min(MAX_TTL),
            inner: Arc::default(),
        }
    }

    /// Effective TTL (already capped at [`MAX_TTL`]).
    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    /// Cached or freshly loaded credential.
    pub fn get(&self, db: &Db, id: Uuid) -> BavResult<Option<Arc<CredInfo>>> {
        if !self.ttl.is_zero() {
            let m = self.inner.lock().expect("cache lock");
            if let Some((at, info)) = m.get(&id) {
                if at.elapsed() < self.ttl {
                    return Ok(Some(info.clone()));
                }
            }
        }
        let Some(info) = db.load_credential(id)? else {
            return Ok(None);
        };
        let info = Arc::new(info);
        let mut m = self.inner.lock().expect("cache lock");
        if m.len() > 100_000 {
            let ttl = self.ttl;
            m.retain(|_, (at, _)| at.elapsed() < ttl);
        }
        m.insert(id, (Instant::now(), info.clone()));
        Ok(Some(info))
    }

    /// Drop one credential (push invalidation).
    pub fn invalidate(&self, id: Uuid) {
        self.inner.lock().expect("cache lock").remove(&id);
    }

    /// Drop everything.
    pub fn clear(&self) {
        self.inner.lock().expect("cache lock").clear();
    }
}
