-- 0008_queue_lifecycle: time-driven deletion for the store-and-forward
-- queue (DESIGN §17.7, §17.8, §17.12, §14.2; M12).
--
--   * Device revocation or dormancy deletes the device's inbox and pending
--     rows, and releases content that the device alone was still holding
--     (empty-set check). This is enforced by a trigger, so every code path
--     that revokes a device (onboarding expiry now, DELETE /devices,
--     recovery reset and stale-device jobs later) gets it for free.
--   * audit_merkle_roots is the WORM audit archive stand-in for the hourly
--     Merkle roots over message_assertions (S3 Object Lock → append-only
--     table). It never holds per-message rows (INV-32).

CREATE INDEX devices_last_seen_idx ON devices (last_seen_at) WHERE revoked_at IS NULL AND dormant_since IS NULL;
CREATE INDEX queued_messages_expires_idx ON queued_messages (expires_at);
CREATE INDEX queued_messages_server_ts_idx ON queued_messages (server_ts);

CREATE FUNCTION device_queue_release() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    msgs UUID[];
BEGIN
    -- Lock the affected content rows first, in the same order as acks do
    -- (queued_messages before message_pending), to avoid deadlocks.
    PERFORM 1 FROM queued_messages q
      WHERE q.message_id IN (SELECT p.message_id FROM message_pending p WHERE p.device_id = NEW.id)
      ORDER BY q.message_id FOR UPDATE;
    IF NEW.revoked_at IS NOT NULL THEN
        -- A revoked device receives nothing ever again.
        DELETE FROM device_inbox WHERE device_id = NEW.id;
    ELSE
        -- Dormant: message items go; notices stay until the backstop.
        DELETE FROM device_inbox WHERE device_id = NEW.id AND frame_kind = 'MESSAGE';
    END IF;
    WITH d AS (DELETE FROM message_pending WHERE device_id = NEW.id RETURNING message_id)
    SELECT coalesce(array_agg(message_id), '{}') INTO msgs FROM d;
    IF cardinality(msgs) > 0 THEN
        WITH rel AS (
            DELETE FROM queued_messages q
             WHERE q.message_id = ANY (msgs)
               AND NOT EXISTS (SELECT 1 FROM message_pending p WHERE p.message_id = q.message_id)
            RETURNING q.message_id)
        SELECT coalesce(array_agg(message_id), '{}') INTO msgs FROM rel;
        DELETE FROM queue_expiry WHERE message_id = ANY (msgs);
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER devices_queue_release AFTER UPDATE OF revoked_at, dormant_since ON devices
    FOR EACH ROW
    WHEN ((OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL)
       OR (OLD.dormant_since IS NULL AND NEW.dormant_since IS NOT NULL))
    EXECUTE FUNCTION device_queue_release();

-- Hourly Merkle roots over message_assertions (§14.2, §17.8). Each entry is
-- hash-chained to the previous one and signed with the audit-archive key
-- (KMS cross-signature stand-in). Append-only: UPDATE, DELETE and TRUNCATE
-- are refused.
CREATE TABLE audit_merkle_roots (
    seq             BIGINT      PRIMARY KEY CHECK (seq >= 1),
    source          TEXT        NOT NULL CHECK (source IN ('message_assertions')),
    hour_start      TIMESTAMPTZ NOT NULL,
    leaf_count      INT         NOT NULL CHECK (leaf_count >= 1),
    merkle_root     BYTEA       NOT NULL CHECK (length(merkle_root) = 32),
    prev_entry_hash BYTEA       NOT NULL CHECK (length(prev_entry_hash) = 32),
    entry_hash      BYTEA       NOT NULL UNIQUE CHECK (length(entry_hash) = 32),
    signature       BYTEA       NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL,
    UNIQUE (source, hour_start),
    CHECK (date_trunc('hour', hour_start AT TIME ZONE 'UTC') = hour_start AT TIME ZONE 'UTC')
);

CREATE FUNCTION audit_archive_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_merkle_roots is append-only (WORM archive)';
END $$;
CREATE TRIGGER audit_merkle_roots_worm BEFORE UPDATE OR DELETE ON audit_merkle_roots
    FOR EACH ROW EXECUTE FUNCTION audit_archive_append_only();
CREATE TRIGGER audit_merkle_roots_worm_truncate BEFORE TRUNCATE ON audit_merkle_roots
    FOR EACH STATEMENT EXECUTE FUNCTION audit_archive_append_only();
