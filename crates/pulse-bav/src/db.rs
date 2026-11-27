//! PostgreSQL access: credentials (read), and the BAV-owned evidence tables
//! of migration 0003 (write).

use std::str::FromStr;
use std::time::{Duration, SystemTime};

use postgres::NoTls;
use r2d2::Pool;
use r2d2_postgres::PostgresConnectionManager;
use serde_json::Value;
use uuid::Uuid;

use crate::clock::{from_system_time, to_system_time};
use crate::error::{BavError, BavResult, Code};

type Manager = PostgresConnectionManager<NoTls>;

/// Credential lifecycle states (§6.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredStatus {
    Pending,
    Hold,
    Probation,
    Active,
    Frozen,
    Invalidated,
    Revoked,
}

impl FromStr for CredStatus {
    type Err = BavError;
    fn from_str(s: &str) -> BavResult<Self> {
        Ok(match s {
            "PENDING" => CredStatus::Pending,
            "HOLD" => CredStatus::Hold,
            "PROBATION" => CredStatus::Probation,
            "ACTIVE" => CredStatus::Active,
            "FROZEN" => CredStatus::Frozen,
            "INVALIDATED" => CredStatus::Invalidated,
            "REVOKED" => CredStatus::Revoked,
            _ => {
                return Err(BavError::unavailable(
                    "unknown credential status in database",
                ))
            }
        })
    }
}

impl CredStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            CredStatus::Pending => "PENDING",
            CredStatus::Hold => "HOLD",
            CredStatus::Probation => "PROBATION",
            CredStatus::Active => "ACTIVE",
            CredStatus::Frozen => "FROZEN",
            CredStatus::Invalidated => "INVALIDATED",
            CredStatus::Revoked => "REVOKED",
        }
    }
}

/// What the BAV needs to know about a credential.
#[derive(Debug, Clone)]
pub struct CredInfo {
    pub id: Uuid,
    pub user_id: Uuid,
    pub device_id: Uuid,
    pub kind: String,
    pub public_key_cose: Vec<u8>,
    pub status: CredStatus,
    pub role: String,
    pub onboarding_flow: Option<String>,
    pub attestation_verified: bool,
    pub attestation_strength: Option<String>,
    pub attested_at_ms: Option<i64>,
    pub flagged: bool,
    pub account_frozen: bool,
    pub device_revoked: bool,
    pub device_lost: bool,
    pub last_seq: i64,
    pub sign_count: i64,
}

/// A durable consumed-challenge record.
#[derive(Debug, Clone)]
pub struct Consumed {
    pub assertion_id: Uuid,
    pub user_id: Uuid,
    pub credential_id: Uuid,
    pub digest: Vec<u8>,
    pub result: Value,
}

/// One evidence row to insert.
#[derive(Debug, Clone)]
pub struct AssertionRow {
    pub batch_index: i16,
    pub action_type: String,
    pub is_mgmt: bool,
    pub target_type: String,
    pub target_id: String,
    pub content_hash: Vec<u8>,
    pub receipt_sig: Vec<u8>,
}

/// Fields shared by all rows of one assertion.
#[derive(Debug, Clone)]
pub struct AssertionCommon {
    pub assertion_id: Uuid,
    pub batch_size: i16,
    pub user_id: Uuid,
    pub device_id: Uuid,
    pub credential_id: Uuid,
    pub challenge_id: Uuid,
    pub bound_type: String,
    pub digest: Vec<u8>,
    pub signed_payload: Vec<u8>,
    pub format: String,
    pub client_action_id: Uuid,
    pub client_ts: i64,
    pub signature: Vec<u8>,
    pub authenticator_data: Option<Vec<u8>>,
    pub client_data_json: Option<Vec<u8>>,
    pub sign_count: Option<i64>,
    pub seq: Option<i64>,
    pub verified_at_ms: i64,
    /// Goes to `message_assertions` instead of `action_assertions`.
    pub message: bool,
    pub result: Value,
}

/// Postgres pool.
#[derive(Clone)]
pub struct Db {
    pool: Pool<Manager>,
}

fn is_unique_violation(e: &postgres::Error) -> Option<String> {
    let db = e.as_db_error()?;
    if db.code() == &postgres::error::SqlState::UNIQUE_VIOLATION {
        Some(db.constraint().unwrap_or_default().to_string())
    } else {
        None
    }
}

impl Db {
    /// Build a lazily connecting pool.
    pub fn new(url: &str) -> BavResult<Db> {
        let mut cfg = postgres::Config::from_str(url)
            .map_err(|e| BavError::unavailable(format_args!("bad database url: {e}")))?;
        cfg.connect_timeout(Duration::from_secs(2));
        cfg.options("-c timezone=UTC -c statement_timeout=5000");
        let pool = Pool::builder()
            .max_size(16)
            .min_idle(Some(0))
            .connection_timeout(Duration::from_secs(3))
            .build_unchecked(PostgresConnectionManager::new(cfg, NoTls));
        Ok(Db { pool })
    }

    fn conn(&self) -> BavResult<r2d2::PooledConnection<Manager>> {
        self.pool.get().map_err(BavError::from)
    }

    /// Liveness probe.
    pub fn ping(&self) -> BavResult<()> {
        self.conn()?.simple_query("SELECT 1")?;
        Ok(())
    }

    /// Load a credential with its user and device state.
    pub fn load_credential(&self, id: Uuid) -> BavResult<Option<CredInfo>> {
        let mut c = self.conn()?;
        let row = c.query_opt(
            "SELECT c.user_id, c.device_id, c.kind, c.public_key_cose, c.status, c.role,
                    c.onboarding_flow, c.attestation_verified, c.attestation_strength,
                    c.attested_at, c.flagged_at IS NOT NULL, u.frozen_at IS NOT NULL,
                    d.revoked_at IS NOT NULL, d.lost_at IS NOT NULL, c.last_seq, c.sign_count
               FROM credentials c
               JOIN users u ON u.id = c.user_id
               JOIN devices d ON d.id = c.device_id
              WHERE c.id = $1",
            &[&id],
        )?;
        let Some(r) = row else { return Ok(None) };
        let status: String = r.get(4);
        let attested_at: Option<SystemTime> = r.get(9);
        Ok(Some(CredInfo {
            id,
            user_id: r.get(0),
            device_id: r.get(1),
            kind: r.get(2),
            public_key_cose: r.get(3),
            status: status.parse()?,
            role: r.get(5),
            onboarding_flow: r.get(6),
            attestation_verified: r.get(7),
            attestation_strength: r.get(8),
            attested_at_ms: attested_at.map(from_system_time),
            flagged: r.get(10),
            account_frozen: r.get(11),
            device_revoked: r.get(12),
            device_lost: r.get(13),
            last_seq: r.get(14),
            sign_count: r.get(15),
        }))
    }

    /// Flag a credential for possible cloning (counter regression, §4.6 step 8).
    pub fn flag_credential(&self, id: Uuid, now_ms: i64) -> BavResult<()> {
        self.conn()?.execute(
            "UPDATE credentials SET flagged_at = COALESCE(flagged_at, $2) WHERE id = $1",
            &[&id, &to_system_time(now_ms)],
        )?;
        Ok(())
    }

    /// WebAuthn signCount compare-and-set: succeeds only if `n` is greater
    /// than the stored count, or both are zero.
    pub fn cas_sign_count(&self, id: Uuid, n: i64) -> BavResult<bool> {
        let rows = self.conn()?.execute(
            "UPDATE credentials SET sign_count = $2
              WHERE id = $1 AND (sign_count < $2 OR ($2 = 0 AND sign_count = 0))",
            &[&id, &n],
        )?;
        Ok(rows == 1)
    }

    /// Durable consumed-challenge lookup.
    pub fn find_consumed(&self, challenge_id: Uuid) -> BavResult<Option<Consumed>> {
        let row = self.conn()?.query_opt(
            "SELECT assertion_id, user_id, credential_id, digest, result
               FROM consumed_challenges WHERE challenge_id = $1",
            &[&challenge_id],
        )?;
        Ok(row.map(|r| Consumed {
            assertion_id: r.get(0),
            user_id: r.get(1),
            credential_id: r.get(2),
            digest: r.get(3),
            result: r.get(4),
        }))
    }

    /// Idempotency lookup: `(digest, assertion_id)` of a prior acceptance.
    pub fn find_idempotency(
        &self,
        user_id: Uuid,
        client_action_id: Uuid,
    ) -> BavResult<Option<(Vec<u8>, Uuid)>> {
        let row = self.conn()?.query_opt(
            "SELECT digest, assertion_id FROM assertion_idempotency
              WHERE user_id = $1 AND client_action_id = $2",
            &[&user_id, &client_action_id],
        )?;
        Ok(row.map(|r| (r.get(0), r.get(1))))
    }

    /// Stored result of an accepted assertion (via its consumed challenge).
    pub fn result_for_assertion(&self, assertion_id: Uuid) -> BavResult<Option<Value>> {
        let row = self.conn()?.query_opt(
            "SELECT result FROM consumed_challenges WHERE assertion_id = $1",
            &[&assertion_id],
        )?;
        Ok(row.map(|r| r.get(0)))
    }

    /// Persist an accepted assertion: consumed challenge, idempotency key,
    /// one evidence row per item and the credential's durable counter, in
    /// one transaction.
    pub fn persist(&self, a: &AssertionCommon, rows: &[AssertionRow]) -> BavResult<()> {
        let mut c = self.conn()?;
        let mut tx = c.transaction()?;
        let at = to_system_time(a.verified_at_ms);
        let map_unique = |e: postgres::Error| -> BavError {
            match is_unique_violation(&e) {
                Some(cons)
                    if cons.starts_with("consumed_challenges") || cons.contains("challenge_id") =>
                {
                    BavError::new(Code::ChallengeAlreadyUsed, "challenge already consumed")
                }
                Some(cons) if cons.contains("idempotency") || cons.contains("client_action_id") => {
                    BavError::new(Code::ClientActionIdReused, "client_action_id already used")
                }
                _ => BavError::from(e),
            }
        };
        tx.execute(
            "INSERT INTO consumed_challenges
                (challenge_id, assertion_id, user_id, credential_id, action_type, digest, result, consumed_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
            &[&a.challenge_id, &a.assertion_id, &a.user_id, &a.credential_id,
              &a.bound_type, &a.digest, &a.result, &at],
        )
        .map_err(map_unique)?;
        tx.execute(
            "INSERT INTO assertion_idempotency (user_id, client_action_id, assertion_id, digest, created_at)
             VALUES ($1,$2,$3,$4,$5)",
            &[&a.user_id, &a.client_action_id, &a.assertion_id, &a.digest, &at],
        )
        .map_err(map_unique)?;
        for r in rows {
            if a.message {
                tx.execute(
                    "INSERT INTO message_assertions
                        (assertion_id, batch_index, batch_size, user_id, device_id, credential_id,
                         challenge_id, action_type, target_type, target_id, content_hash, payload_hash,
                         signed_payload, format, client_action_id, client_ts, signature,
                         authenticator_data, client_data_json, uv_verified, sign_count, seq,
                         verified_at, bav_receipt_sig)
                     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,TRUE,$20,$21,$22,$23)",
                    &[&a.assertion_id, &r.batch_index, &a.batch_size, &a.user_id, &a.device_id,
                      &a.credential_id, &a.challenge_id, &r.action_type, &r.target_type, &r.target_id,
                      &r.content_hash, &a.digest, &a.signed_payload, &a.format, &a.client_action_id,
                      &a.client_ts, &a.signature, &a.authenticator_data, &a.client_data_json,
                      &a.sign_count, &a.seq, &at, &r.receipt_sig],
                )
                .map_err(map_unique)?;
            } else {
                tx.execute(
                    "INSERT INTO action_assertions
                        (assertion_id, batch_index, batch_size, user_id, device_id, credential_id,
                         challenge_id, action_type, is_mgmt, target_type, target_id, content_hash,
                         payload_hash, signed_payload, format, client_action_id, client_ts, signature,
                         authenticator_data, client_data_json, uv_verified, sign_count, seq,
                         verified_at, bav_receipt_sig)
                     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,TRUE,$21,$22,$23,$24)",
                    &[&a.assertion_id, &r.batch_index, &a.batch_size, &a.user_id, &a.device_id,
                      &a.credential_id, &a.challenge_id, &r.action_type, &r.is_mgmt, &r.target_type,
                      &r.target_id, &r.content_hash, &a.digest, &a.signed_payload, &a.format,
                      &a.client_action_id, &a.client_ts, &a.signature, &a.authenticator_data,
                      &a.client_data_json, &a.sign_count, &a.seq, &at, &r.receipt_sig],
                )
                .map_err(map_unique)?;
            }
        }
        tx.execute(
            "UPDATE credentials
                SET last_seq = GREATEST(last_seq, COALESCE($2, last_seq)),
                    sign_count = GREATEST(sign_count, COALESCE($3, sign_count)),
                    last_used_at = $4
              WHERE id = $1",
            &[&a.credential_id, &a.seq, &a.sign_count, &at],
        )?;
        tx.commit()?;
        Ok(())
    }

    // ---------------------------------------------------------------- grace

    /// DIRECT-conversation facts the grace checks need: `(kind, accepted,
    /// actor is a current member, the other current member)`.
    pub fn grace_conversation(
        &self,
        conversation_id: Uuid,
        actor: Uuid,
    ) -> BavResult<Option<GraceConversation>> {
        let row = self.conn()?.query_opt(
            "SELECT c.kind, c.accepted_at IS NOT NULL,
                    EXISTS (SELECT 1 FROM conversation_members m
                             WHERE m.conversation_id = c.id AND m.user_id = $2 AND m.left_at IS NULL),
                    (SELECT m.user_id FROM conversation_members m
                      WHERE m.conversation_id = c.id AND m.user_id <> $2 AND m.left_at IS NULL
                      ORDER BY m.user_id LIMIT 1),
                    (SELECT count(*) FROM conversation_members m
                      WHERE m.conversation_id = c.id AND m.left_at IS NULL)
               FROM conversations c WHERE c.id = $1",
            &[&conversation_id, &actor],
        )?;
        Ok(row.map(|r| {
            let n: i64 = r.get(4);
            GraceConversation {
                direct: r.get::<_, String>(0) == "DIRECT" && n == 2,
                accepted: r.get(1),
                actor_member: r.get(2),
                peer: r.get(3),
            }
        }))
    }

    /// A user's grace policy row for `scope` as `(x, y)`, if set.
    pub fn grace_policy_row(&self, user: Uuid, scope: &str) -> BavResult<Option<(u32, u32)>> {
        let row = self.conn()?.query_opt(
            "SELECT x, y FROM grace_policies WHERE user_id = $1 AND scope = $2",
            &[&user, &scope],
        )?;
        Ok(row.map(|r| (r.get::<_, i32>(0) as u32, r.get::<_, i32>(1) as u32)))
    }

    /// A user's current policy version (1 = the implicit default policy).
    pub fn grace_policy_head(&self, user: Uuid) -> BavResult<u64> {
        let row = self.conn()?.query_opt(
            "SELECT version FROM grace_policy_heads WHERE user_id = $1",
            &[&user],
        )?;
        Ok(row.map(|r| r.get::<_, i64>(0) as u64).unwrap_or(1))
    }

    /// Whether either user blocks the other.
    pub fn blocked_either(&self, a: Uuid, b: Uuid) -> BavResult<bool> {
        let row = self.conn()?.query_one(
            "SELECT EXISTS (SELECT 1 FROM blocks
                             WHERE (blocker_id = $1 AND blocked_id = $2)
                                OR (blocker_id = $2 AND blocked_id = $1))",
            &[&a, &b],
        )?;
        Ok(row.get(0))
    }

    /// Stored result of an accepted grace message: `(gk_pub, result)`.
    pub fn grace_result(&self, assertion_id: Uuid) -> BavResult<Option<(Vec<u8>, Value)>> {
        let row = self.conn()?.query_opt(
            "SELECT gk_pub, result FROM grace_assertion_results WHERE assertion_id = $1",
            &[&assertion_id],
        )?;
        Ok(row.map(|r| (r.get(0), r.get(1))))
    }

    /// Persist an accepted grace message: its own message_assertions row
    /// linked to the anchor, the idempotency key and the stored result.
    pub fn persist_grace(&self, g: &GraceRow) -> BavResult<()> {
        let mut c = self.conn()?;
        let mut tx = c.transaction()?;
        let at = to_system_time(g.verified_at_ms);
        let map_unique = |e: postgres::Error| -> BavError {
            match is_unique_violation(&e) {
                Some(cons) if cons.contains("anchor_assertion_id") => {
                    BavError::new(Code::GraceChainBroken, "grace index already used")
                }
                Some(cons) if cons.contains("idempotency") || cons.contains("client_action_id") => {
                    BavError::new(Code::ClientActionIdReused, "client_action_id already used")
                }
                _ => BavError::from(e),
            }
        };
        tx.execute(
            "INSERT INTO assertion_idempotency (user_id, client_action_id, assertion_id, digest, created_at)
             VALUES ($1,$2,$3,$4,$5)",
            &[&g.user_id, &g.client_action_id, &g.assertion_id, &g.digest, &at],
        )
        .map_err(map_unique)?;
        tx.execute(
            "INSERT INTO message_assertions
                (assertion_id, batch_index, batch_size, user_id, device_id, credential_id,
                 challenge_id, action_type, target_type, target_id, content_hash, payload_hash,
                 signed_payload, format, client_action_id, client_ts, signature,
                 uv_verified, verified_at, bav_receipt_sig, anchor_assertion_id, grace_index)
             VALUES ($1,0,1,$2,$3,$4,NULL,'MESSAGE_SEND_GRACE','conversation',$5,$6,$7,$8,
                     'pulse-grace-v1',$9,$10,$11,FALSE,$12,$13,$14,$15)",
            &[
                &g.assertion_id,
                &g.user_id,
                &g.device_id,
                &g.credential_id,
                &g.target_id,
                &g.content_hash,
                &g.digest,
                &g.signed_payload,
                &g.client_action_id,
                &g.client_ts,
                &g.signature,
                &at,
                &g.receipt_sig,
                &g.anchor_assertion_id,
                &g.grace_index,
            ],
        )
        .map_err(map_unique)?;
        tx.execute(
            "INSERT INTO grace_assertion_results
                (assertion_id, user_id, anchor_assertion_id, grace_index, digest, gk_pub, result, created_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
            &[&g.assertion_id, &g.user_id, &g.anchor_assertion_id, &g.grace_index, &g.digest,
              &g.gk_pub, &g.result, &at],
        )
        .map_err(map_unique)?;
        tx.execute(
            "UPDATE credentials SET last_used_at = $2 WHERE id = $1",
            &[&g.credential_id, &at],
        )?;
        tx.commit()?;
        Ok(())
    }
}

/// See [`Db::grace_conversation`].
#[derive(Debug, Clone)]
pub struct GraceConversation {
    /// DIRECT with exactly two current members.
    pub direct: bool,
    /// Not a pending message request.
    pub accepted: bool,
    pub actor_member: bool,
    pub peer: Option<Uuid>,
}

/// One accepted grace message (all fields of its evidence row).
#[derive(Debug, Clone)]
pub struct GraceRow {
    pub assertion_id: Uuid,
    pub user_id: Uuid,
    pub device_id: Uuid,
    pub credential_id: Uuid,
    pub target_id: String,
    pub content_hash: Vec<u8>,
    pub digest: Vec<u8>,
    pub signed_payload: Vec<u8>,
    pub client_action_id: Uuid,
    pub client_ts: i64,
    pub signature: Vec<u8>,
    pub verified_at_ms: i64,
    pub receipt_sig: Vec<u8>,
    pub anchor_assertion_id: Uuid,
    pub grace_index: i16,
    pub gk_pub: Vec<u8>,
    pub result: Value,
}
