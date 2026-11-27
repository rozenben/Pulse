//! Time source. Production uses the wall clock; dev/test processes may shift
//! it with a signed offset (the dev clock RPC) so expiry paths are testable.

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Wall clock plus an adjustable offset.
#[derive(Debug, Clone, Default)]
pub struct Clock {
    offset_ms: Arc<AtomicI64>,
}

impl Clock {
    /// Wall clock with zero offset.
    pub fn new() -> Self {
        Self::default()
    }

    /// Current time, ms since the epoch.
    pub fn now_ms(&self) -> i64 {
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after 1970")
            .as_millis() as i64;
        wall + self.offset_ms.load(Ordering::SeqCst)
    }

    /// Current time, µs since the epoch (offset applied).
    pub fn now_us(&self) -> i64 {
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after 1970")
            .as_micros() as i64;
        wall + self.offset_ms.load(Ordering::SeqCst) * 1000
    }

    /// Add to the offset (may be negative).
    pub fn advance_ms(&self, delta: i64) {
        self.offset_ms.fetch_add(delta, Ordering::SeqCst);
    }

    /// Set the offset.
    pub fn set_offset_ms(&self, off: i64) {
        self.offset_ms.store(off, Ordering::SeqCst);
    }

    /// Current offset.
    pub fn offset_ms(&self) -> i64 {
        self.offset_ms.load(Ordering::SeqCst)
    }
}

/// ms since the epoch -> SystemTime (for TIMESTAMPTZ columns).
pub fn to_system_time(ms: i64) -> SystemTime {
    if ms >= 0 {
        UNIX_EPOCH + Duration::from_millis(ms as u64)
    } else {
        UNIX_EPOCH - Duration::from_millis(ms.unsigned_abs())
    }
}

/// SystemTime -> ms since the epoch.
pub fn from_system_time(t: SystemTime) -> i64 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_millis() as i64,
        Err(e) => -(e.duration().as_millis() as i64),
    }
}
