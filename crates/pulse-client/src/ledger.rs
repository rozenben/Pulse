//! Ledger cache with pinning.
//!
//! Views come from [`Api::ledger`], which verifies the hash chain and
//! signatures. On top of that the cache *pins* every view it has accepted
//! (persisted in the store): a later view must extend it. A server that
//! shows a different key, identity key, device or start for a credential it
//! showed before, "un-revokes" a credential, or shortens the log is
//! refused with `LEDGER_FORK`. (Until the key-transparency log exists —
//! M28 — pinning is the client's only cross-time consistency check.)
//!
//! Views are refreshed when older than [`LEDGER_TTL_MS`] or when a
//! credential that is needed is unknown.

use std::collections::HashMap;

use pulse_core::ledger::LedgerView;

use crate::api::Api;
use crate::error::{ClientError, Result};
use crate::store::Store;

/// Maximum age of a cached view.
pub const LEDGER_TTL_MS: i64 = 5_000;

fn fork(detail: String) -> ClientError {
    ClientError::Ledger {
        code: "LEDGER_FORK",
        detail,
    }
}

/// Check that `new` extends `pinned` (append-only, same history).
pub fn check_extends(pinned: &LedgerView, new: &LedgerView) -> Result<()> {
    pulse_core::ledger::check_extends(pinned, new).map_err(fork)
}

/// Per-user cache of verified, pinned ledger views.
#[derive(Default)]
pub struct LedgerCache {
    views: HashMap<String, (LedgerView, i64)>,
}

impl LedgerCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Drop cached views (pins stay).
    pub fn invalidate(&mut self) {
        self.views.clear();
    }

    /// The verified view of `user_id`. `need` names a credential that must
    /// be present; an unknown credential forces a refresh.
    pub fn get<A: Api>(
        &mut self,
        api: &mut A,
        store: &Store,
        user_id: &str,
        need: Option<&str>,
    ) -> Result<LedgerView> {
        let now = api.now_ms();
        if let Some((v, at)) = self.views.get(user_id) {
            let fresh = now - at < LEDGER_TTL_MS && now >= *at;
            if fresh && need.is_none_or(|c| v.credential(c).is_some()) {
                return Ok(v.clone());
            }
        }
        let view = api.ledger(user_id)?;
        if view.user_id != user_id {
            return Err(ClientError::Ledger {
                code: "LEDGER_INVALID",
                detail: "server returned another user's ledger".into(),
            });
        }
        if let Some(pin) = store.ledger_pin(user_id)? {
            let pinned: LedgerView = serde_json::from_str(&pin)?;
            check_extends(&pinned, &view)?;
        }
        store.set_ledger_pin(user_id, &serde_json::to_string(&view)?)?;
        self.views.insert(user_id.to_string(), (view.clone(), now));
        Ok(view)
    }
}
