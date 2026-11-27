-- 0007_messaging: conversations and the store-and-forward queue
-- (DESIGN §17.5, §17.6, §17.12; digest §6, §9). The plan names this file
-- 0004_messaging.sql; 0004 was already taken (see DEVIATIONS.md).
--
-- PostgreSQL holds routing and authorization state only. The queue tables
-- (queued_messages, message_pending, device_inbox, queue_expiry) stand in
-- for the ScyllaDB tables of §17.12: they hold sealed content C, never
-- plaintext (INV-29), and rows are deleted at the final ack or by the reaper
-- (30 days; 31-day backstop column; INV-30). There is no durable message
-- table and no per-conversation message index.

CREATE TABLE conversations (
    id              UUID        PRIMARY KEY,
    kind            TEXT        NOT NULL CHECK (kind IN ('DIRECT','GROUP')),
    e2ee_protocol   TEXT        NOT NULL CHECK (e2ee_protocol IN ('SIGNAL_DR','MLS')),
    direct_key      TEXT        UNIQUE,     -- 'lowUserId:highUserId' for DIRECT; dedupes 1:1 chats
    title_enc       BYTEA,
    mls_epoch       BIGINT,
    next_seq        BIGINT      NOT NULL DEFAULT 1 CHECK (next_seq >= 1),
    created_by      UUID        NOT NULL REFERENCES users(id),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- NULL while a DIRECT conversation is a pending message request; set
    -- when the recipient accepts or replies (needed by grace, INV-21).
    accepted_at     TIMESTAMPTZ,
    CHECK ((kind = 'DIRECT') = (direct_key IS NOT NULL)),
    CHECK ((kind = 'DIRECT' AND e2ee_protocol = 'SIGNAL_DR' AND mls_epoch IS NULL)
        OR (kind = 'GROUP' AND e2ee_protocol = 'MLS'))
);

CREATE TABLE conversation_members (
    conversation_id UUID        NOT NULL REFERENCES conversations(id),
    user_id         UUID        NOT NULL REFERENCES users(id),
    role            TEXT        NOT NULL DEFAULT 'MEMBER' CHECK (role IN ('OWNER','ADMIN','MEMBER')),
    joined_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    left_at         TIMESTAMPTZ,
    muted_until     TIMESTAMPTZ,
    PRIMARY KEY (conversation_id, user_id),
    CHECK (left_at IS NULL OR left_at >= joined_at)
);
CREATE INDEX conversation_members_user_idx ON conversation_members (user_id) WHERE left_at IS NULL;

-- One row per accepted message, held only until the delivery set has fully
-- acked or the reaper fires. assertion_id is NOT NULL and references the
-- BAV-written message_assertions row (INV-1, INV-32).
CREATE TABLE queued_messages (
    message_id         UUID        PRIMARY KEY,
    conversation_id    UUID        NOT NULL REFERENCES conversations(id),
    conversation_seq   BIGINT      NOT NULL CHECK (conversation_seq >= 1),
    sender_user_id     UUID        NOT NULL REFERENCES users(id),
    sender_device_id   UUID        NOT NULL REFERENCES devices(id),
    assertion_id       UUID        NOT NULL,
    batch_index        SMALLINT    NOT NULL DEFAULT 0,
    sealed_content     BYTEA       NOT NULL CHECK (length(sealed_content) BETWEEN 74 AND 1048704),
    -- INV-29: the stored hash is the hash of the stored bytes.
    content_hash       BYTEA       NOT NULL CHECK (length(content_hash) = 32
                                                   AND content_hash = sha256(sealed_content)),
    assertion_envelope BYTEA       NOT NULL,   -- {assertion, assertion_id, bav_receipt_sig}, forwarded
    group_capsule      BYTEA,                  -- MLS PrivateMessage; NULL for Signal 1:1
    mls_epoch          BIGINT,
    server_ts          TIMESTAMPTZ NOT NULL,
    expires_at         TIMESTAMPTZ NOT NULL,   -- server_ts + 30 days (reaper)
    backstop_at        TIMESTAMPTZ NOT NULL,   -- server_ts + 31 days (table TTL stand-in)
    UNIQUE (assertion_id, batch_index),
    UNIQUE (conversation_id, conversation_seq),
    FOREIGN KEY (assertion_id, batch_index) REFERENCES message_assertions (assertion_id, batch_index),
    CHECK (expires_at > server_ts AND backstop_at > expires_at)
);
CREATE INDEX queued_messages_backstop_idx ON queued_messages (backstop_at);

-- The queued content must be exactly what the assertion signed: same
-- content hash, conversation target and sender (defence in depth behind
-- the gated executor; INV-1, INV-4).
CREATE FUNCTION queued_message_matches_assertion() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    a message_assertions%ROWTYPE;
BEGIN
    SELECT * INTO a FROM message_assertions
     WHERE assertion_id = NEW.assertion_id AND batch_index = NEW.batch_index;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'queued message without an assertion row';
    END IF;
    IF a.content_hash <> NEW.content_hash OR a.user_id <> NEW.sender_user_id
       OR a.device_id <> NEW.sender_device_id OR a.target_type <> 'conversation' THEN
        RAISE EXCEPTION 'queued message does not match its assertion';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER queued_messages_match BEFORE INSERT OR UPDATE ON queued_messages
    FOR EACH ROW EXECUTE FUNCTION queued_message_matches_assertion();

-- Delivery set still outstanding (snapshotted at acceptance, never extended).
CREATE TABLE message_pending (
    message_id UUID     NOT NULL REFERENCES queued_messages(message_id) ON DELETE CASCADE,
    device_id  UUID     NOT NULL REFERENCES devices(id),
    user_id    UUID     NOT NULL REFERENCES users(id),
    nack_count INT      NOT NULL DEFAULT 0 CHECK (nack_count BETWEEN 0 AND 5),
    PRIMARY KEY (message_id, device_id)
);
CREATE INDEX message_pending_device_idx ON message_pending (device_id);

-- Per-device delivery queue. MESSAGE rows point at queued_messages and carry
-- the per-device capsule (NULL until supplied); CONTROL and NOTICE rows
-- carry an inline payload.
CREATE TABLE device_inbox (
    device_id        UUID        NOT NULL REFERENCES devices(id),
    day              DATE        NOT NULL,
    item_id          UUID        NOT NULL,
    frame_kind       TEXT        NOT NULL CHECK (frame_kind IN ('MESSAGE','CONTROL','NOTICE')),
    message_id       UUID        REFERENCES queued_messages(message_id) ON DELETE CASCADE,
    conversation_id  UUID        REFERENCES conversations(id),
    conversation_seq BIGINT,
    capsule          BYTEA,
    inline_payload   BYTEA,
    created_at       TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (device_id, day, item_id),
    CHECK ((frame_kind = 'MESSAGE') = (message_id IS NOT NULL)),
    CHECK (frame_kind = 'MESSAGE' OR (inline_payload IS NOT NULL AND capsule IS NULL)),
    CHECK (capsule IS NULL OR length(capsule) <= 65536)
);
CREATE UNIQUE INDEX device_inbox_message_idx ON device_inbox (device_id, message_id) WHERE message_id IS NOT NULL;
CREATE INDEX device_inbox_created_idx ON device_inbox (created_at);

-- Work list for the expiry reaper (M12).
CREATE TABLE queue_expiry (
    expiry_hour TIMESTAMPTZ NOT NULL,
    shard       SMALLINT    NOT NULL CHECK (shard BETWEEN 0 AND 255),
    message_id  UUID        NOT NULL,
    PRIMARY KEY (expiry_hour, shard, message_id)
);

-- Accepted-send result kept for idempotent retries (24 h, like the
-- consumed-challenge record). Routing metadata only; survives the final
-- ack so a retry after delivery returns the original result (INV-10).
CREATE TABLE message_send_results (
    assertion_id     UUID        NOT NULL,
    batch_index      SMALLINT    NOT NULL DEFAULT 0,
    message_id       UUID        NOT NULL,
    conversation_id  UUID        NOT NULL REFERENCES conversations(id),
    conversation_seq BIGINT      NOT NULL,
    server_ts        TIMESTAMPTZ NOT NULL,
    delivery_set     INT         NOT NULL,
    PRIMARY KEY (assertion_id, batch_index),
    FOREIGN KEY (assertion_id, batch_index) REFERENCES message_assertions (assertion_id, batch_index)
);
CREATE INDEX message_send_results_ts_idx ON message_send_results (server_ts);
