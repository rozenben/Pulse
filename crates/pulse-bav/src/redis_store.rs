//! Ephemeral BAV state in Redis (digest §9):
//!
//! * `chal:{challenge_id}` — JSON [`ChallengeRecord`], consumed with `GETDEL`
//!   (INV-5). The key outlives `expires_at` by a short tombstone window so a
//!   late submission is reported as `CHALLENGE_EXPIRED`;
//! * `chal:out:{credential_id}` — ZSET of outstanding challenge ids scored by
//!   expiry (cap 5, oldest evicted);
//! * `chal:burnt:{challenge_id}` — marker set at consumption (24 h);
//! * `chal:rate:{credential_id}:{minute}` — issuance counter (120/min);
//! * `seq:{credential_id}` — last accepted native `seq`, advanced by an atomic
//!   compare-and-set script (INV-9).
//!
//! Scripts build key names internally; that is fine for the single dev Redis
//! (a Redis Cluster deployment would hash-tag `{credential_id}`).

use std::time::Duration;

use r2d2::{CustomizeConnection, Pool};
use redis::{Client, Commands, Script};
use serde::{Deserialize, Serialize};

use crate::error::{BavError, BavResult};

/// A challenge as stored in Redis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChallengeRecord {
    pub challenge_id: String,
    /// b64url of the 32 random bytes.
    pub challenge: String,
    pub user_id: String,
    pub credential_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Bound action or management type (D-22).
    pub action_type: String,
    pub issued_at_ms: i64,
    pub expires_at_ms: i64,
}

#[derive(Debug)]
struct Timeouts;

impl CustomizeConnection<redis::Connection, redis::RedisError> for Timeouts {
    fn on_acquire(&self, conn: &mut redis::Connection) -> Result<(), redis::RedisError> {
        conn.set_read_timeout(Some(Duration::from_secs(2)))?;
        conn.set_write_timeout(Some(Duration::from_secs(2)))
    }
}

const ISSUE_LUA: &str = r#"
local out = KEYS[1]
redis.call('ZREMRANGEBYSCORE', out, '-inf', ARGV[1])
local n = (#ARGV - 3) / 3
local card = redis.call('ZCARD', out)
local excess = card + n - tonumber(ARGV[2])
if excess > 0 then
  local old = redis.call('ZRANGE', out, 0, excess - 1)
  for _, id in ipairs(old) do
    redis.call('DEL', 'chal:' .. id)
    redis.call('ZREM', out, id)
  end
end
for i = 4, #ARGV, 3 do
  redis.call('SET', 'chal:' .. ARGV[i], ARGV[i + 1], 'PX', ARGV[3])
  redis.call('ZADD', out, ARGV[i + 2], ARGV[i])
end
redis.call('PEXPIRE', out, ARGV[3])
return excess
"#;

// Returns 1 if advanced, 0 on regression, -1 if the key is missing and no
// durable seed was supplied (caller reads the database and retries).
const SEQ_CAS_LUA: &str = r#"
local cur = redis.call('GET', KEYS[1])
if not cur then
  if ARGV[2] == '' then return -1 end
  cur = ARGV[2]
end
if tonumber(ARGV[1]) > tonumber(cur) then
  redis.call('SET', KEYS[1], ARGV[1])
  return 1
end
if redis.call('EXISTS', KEYS[1]) == 0 then redis.call('SET', KEYS[1], cur) end
return 0
"#;

// Grace chain compare-and-set (§5.6.4 step 9). KEYS[1] = grace:{cred}.
// ARGV: anchor, ws_conn, expected index, expected prev digest, new digest.
// Returns 1 if advanced, 0 if index/digest did not match, -1 if the chain is
// missing or bound to another anchor/connection. The TTL is kept.
const GRACE_CAS_LUA: &str = r#"
local h = redis.call('HMGET', KEYS[1], 'anchor', 'ws_conn', 'next_index', 'last_digest')
if not h[1] then return -1 end
if h[1] ~= ARGV[1] or h[2] ~= ARGV[2] then return -1 end
if h[3] ~= ARGV[3] or h[4] ~= ARGV[4] then return 0 end
redis.call('HSET', KEYS[1], 'next_index', tostring(tonumber(ARGV[3]) + 1), 'last_digest', ARGV[5])
return 1
"#;

/// Redis-backed state.
#[derive(Clone)]
pub struct RedisStore {
    pool: Pool<Client>,
    issue: std::sync::Arc<Script>,
    seq_cas: std::sync::Arc<Script>,
    grace_cas: std::sync::Arc<Script>,
}

impl RedisStore {
    /// Connect lazily (a down Redis yields `BAV_UNAVAILABLE` per call).
    pub fn new(url: &str) -> BavResult<RedisStore> {
        let client = Client::open(url).map_err(BavError::from)?;
        let pool = Pool::builder()
            .max_size(16)
            .min_idle(Some(0))
            .connection_timeout(Duration::from_secs(2))
            .connection_customizer(Box::new(Timeouts))
            .build_unchecked(client);
        Ok(RedisStore {
            pool,
            issue: std::sync::Arc::new(Script::new(ISSUE_LUA)),
            seq_cas: std::sync::Arc::new(Script::new(SEQ_CAS_LUA)),
            grace_cas: std::sync::Arc::new(Script::new(GRACE_CAS_LUA)),
        })
    }

    fn conn(&self) -> BavResult<r2d2::PooledConnection<Client>> {
        self.pool.get().map_err(BavError::from)
    }

    /// Liveness probe.
    pub fn ping(&self) -> BavResult<()> {
        let mut c = self.conn()?;
        redis::cmd("PING").query::<String>(&mut *c)?;
        Ok(())
    }

    /// Count issuance against the per-minute bucket; returns the new count.
    pub fn count_issuance(&self, credential_id: &str, now_ms: i64, n: u64) -> BavResult<u64> {
        let mut c = self.conn()?;
        let key = format!("chal:rate:{credential_id}:{}", now_ms / 60_000);
        let v: u64 = c.incr(&key, n)?;
        let _: () = c.expire(&key, 120)?;
        Ok(v)
    }

    /// Store new challenges, evicting the oldest outstanding ones beyond
    /// `max_outstanding`. Scores order the outstanding set: they are expiry
    /// times in microseconds (unique and increasing in issuance order), and
    /// entries scored at or below `now_score` are no longer outstanding.
    pub fn store_challenges(
        &self,
        credential_id: &str,
        recs: &[(ChallengeRecord, i64)],
        now_score: i64,
        max_outstanding: usize,
        keep_ms: i64,
    ) -> BavResult<()> {
        let mut c = self.conn()?;
        let mut inv = self.issue.key(format!("chal:out:{credential_id}"));
        inv.arg(now_score).arg(max_outstanding).arg(keep_ms);
        for (r, score) in recs {
            let json = serde_json::to_string(r).expect("record serializes");
            inv.arg(&r.challenge_id).arg(json).arg(*score);
        }
        let _: i64 = inv.invoke(&mut *c)?;
        Ok(())
    }

    /// Atomically consume (`GETDEL`). `Ok(None)` means the key is missing,
    /// which the caller must treat as a replay or an unknown challenge.
    pub fn consume(
        &self,
        challenge_id: &str,
        burnt_ttl_ms: i64,
    ) -> BavResult<Option<ChallengeRecord>> {
        let mut c = self.conn()?;
        let raw: Option<String> = redis::cmd("GETDEL")
            .arg(format!("chal:{challenge_id}"))
            .query(&mut *c)?;
        let Some(raw) = raw else { return Ok(None) };
        let _: () = redis::cmd("SET")
            .arg(format!("chal:burnt:{challenge_id}"))
            .arg(1)
            .arg("PX")
            .arg(burnt_ttl_ms)
            .query(&mut *c)?;
        let rec: ChallengeRecord = serde_json::from_str(&raw)
            .map_err(|_| BavError::unavailable("corrupt challenge record"))?;
        let _: () = c.zrem(format!("chal:out:{}", rec.credential_id), challenge_id)?;
        Ok(Some(rec))
    }

    /// Whether a challenge was consumed recently (even by a rejected attempt).
    pub fn was_burnt(&self, challenge_id: &str) -> BavResult<bool> {
        let mut c = self.conn()?;
        Ok(c.exists(format!("chal:burnt:{challenge_id}"))?)
    }

    /// Compare-and-set the per-credential counter. `seed` is the durable
    /// last accepted value, used only if Redis lost the key. Returns
    /// `Ok(None)` if the key is missing and no seed was given.
    pub fn seq_cas(
        &self,
        credential_id: &str,
        seq: u64,
        seed: Option<u64>,
    ) -> BavResult<Option<bool>> {
        let mut c = self.conn()?;
        let r: i64 = self
            .seq_cas
            .key(format!("seq:{credential_id}"))
            .arg(seq)
            .arg(seed.map(|s| s.to_string()).unwrap_or_default())
            .invoke(&mut *c)?;
        Ok(match r {
            -1 => None,
            1 => Some(true),
            _ => Some(false),
        })
    }

    /// Append to a stream (Go `events.Bus` envelope: field `e` = JSON).
    pub fn xadd(&self, stream: &str, event_json: &str) -> BavResult<()> {
        let mut c = self.conn()?;
        let _: String = redis::cmd("XADD")
            .arg(stream)
            .arg("MAXLEN")
            .arg("~")
            .arg(1_000_000)
            .arg("*")
            .arg("e")
            .arg(event_json)
            .query(&mut *c)?;
        Ok(())
    }

    /// `SET key value PX ttl NX`; false if the key already exists.
    pub fn set_px_nx(&self, key: &str, value: &str, ttl_ms: i64) -> BavResult<bool> {
        let mut c = self.conn()?;
        let r: Option<String> = redis::cmd("SET")
            .arg(key)
            .arg(value)
            .arg("PX")
            .arg(ttl_ms.max(1))
            .arg("NX")
            .query(&mut *c)?;
        Ok(r.is_some())
    }

    /// Atomic single-use read (`GETDEL`).
    pub fn getdel(&self, key: &str) -> BavResult<Option<String>> {
        let mut c = self.conn()?;
        Ok(redis::cmd("GETDEL").arg(key).query(&mut *c)?)
    }

    // ---------------------------------------------------------------- grace

    /// Replace the chain at `key` atomically (one live chain per credential)
    /// and index it in `sets`.
    pub fn grace_put(
        &self,
        key: &str,
        fields: &[(&str, String)],
        ttl_ms: i64,
        sets: &[String],
    ) -> BavResult<()> {
        let mut c = self.conn()?;
        let mut p = redis::pipe();
        p.atomic().del(key).ignore();
        p.hset_multiple(key, fields).ignore();
        p.pexpire(key, ttl_ms.max(1)).ignore();
        for s in sets {
            p.sadd(s, key).ignore();
            p.pexpire(s, 86_400_000).ignore();
        }
        let _: () = p.query(&mut *c)?;
        Ok(())
    }

    /// Read a chain (empty map if missing).
    pub fn grace_get(&self, key: &str) -> BavResult<std::collections::HashMap<String, String>> {
        let mut c = self.conn()?;
        Ok(c.hgetall(key)?)
    }

    /// Delete a chain; true if it existed.
    pub fn grace_del(&self, key: &str) -> BavResult<bool> {
        let mut c = self.conn()?;
        let n: i64 = c.del(key)?;
        Ok(n > 0)
    }

    /// Atomic chain advance; see `GRACE_CAS_LUA`.
    pub fn grace_cas(
        &self,
        key: &str,
        anchor: &str,
        ws_conn: &str,
        index: u32,
        prev: &str,
        next_digest: &str,
    ) -> BavResult<i64> {
        let mut c = self.conn()?;
        Ok(self
            .grace_cas
            .key(key)
            .arg(anchor)
            .arg(ws_conn)
            .arg(index.to_string())
            .arg(prev)
            .arg(next_digest)
            .invoke(&mut *c)?)
    }

    /// Members of an index set (chain keys, possibly stale).
    pub fn smembers(&self, set: &str) -> BavResult<Vec<String>> {
        let mut c = self.conn()?;
        Ok(c.smembers(set)?)
    }

    /// Remove stale members from an index set.
    pub fn srem(&self, set: &str, member: &str) -> BavResult<()> {
        let mut c = self.conn()?;
        let _: i64 = c.srem(set, member)?;
        Ok(())
    }

    /// Runtime system maximums (kill switch), if set.
    pub fn grace_sysmax(&self) -> BavResult<Option<(u32, u32)>> {
        let mut c = self.conn()?;
        let v: Option<String> = c.get("grace:sysmax")?;
        Ok(v.and_then(|s| {
            let (x, y) = s.split_once(',')?;
            Some((x.parse().ok()?, y.parse().ok()?))
        }))
    }

    /// Set the runtime system maximums.
    pub fn set_grace_sysmax(&self, x: u32, y: u32) -> BavResult<()> {
        let mut c = self.conn()?;
        let _: () = c.set("grace:sysmax", format!("{x},{y}"))?;
        Ok(())
    }
}
