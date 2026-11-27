-- 0003_assertions: BAV-owned evidence tables (DESIGN §10.2, §17.8; digest §9).
-- Only the BAV writes these. Rejected assertions are never stored here; they
-- go to the audit stream only (D-17, INV-43). Domain action tables reference
-- assertion_id NOT NULL (INV-1).

-- Every accepted ASK assertion that is not a message: posts, comments,
-- reactions, calls and management assertions (13-month retention).
-- One row per batch item; items of one batch share assertion_id.
CREATE TABLE action_assertions (
    assertion_id       UUID        NOT NULL,
    batch_index        SMALLINT    NOT NULL DEFAULT 0 CHECK (batch_index BETWEEN 0 AND 9),
    batch_size         SMALLINT    NOT NULL DEFAULT 1 CHECK (batch_size BETWEEN 1 AND 10),
    user_id            UUID        NOT NULL REFERENCES users(id),
    device_id          UUID        NOT NULL REFERENCES devices(id),
    credential_id      UUID        NOT NULL REFERENCES credentials(id),
    challenge_id       UUID        NOT NULL,
    action_type        TEXT        NOT NULL CHECK (action_type IN (
                           'POST_CREATE','POST_EDIT','COMMENT_CREATE','REACTION_SET',
                           'CALL_PLACE','CALL_ANSWER',
                           'DEVICE_LINK','PRIMARY_TRANSFER','PRIMARY_SPONSOR','DEVICE_REVOKE',
                           'ONBOARDING_VETO','REENROLL_GRANT','RECOVERY_ATTEST','UNFREEZE',
                           'GRACE_POLICY_SET','CALL_MODIFY','GROUP_CHANGE','HANDLE_CHANGE',
                           'RECOVERY_CONTACTS_SET','STRICT_MODE_SET')),
    is_mgmt            BOOLEAN     NOT NULL,
    target_type        TEXT        NOT NULL,
    target_id          TEXT        NOT NULL,             -- wire id (cnv_…, pst_…)
    content_hash       BYTEA       NOT NULL CHECK (length(content_hash) = 32),
    payload_hash       BYTEA       NOT NULL CHECK (length(payload_hash) = 32),  -- AA digest = action_hash
    signed_payload     BYTEA       NOT NULL,             -- exact JCS bytes that were signed
    format             TEXT        NOT NULL CHECK (format IN ('pulse-native-v1','webauthn')),
    client_action_id   UUID        NOT NULL,
    client_ts          BIGINT      NOT NULL,             -- ms since the epoch (D-2)
    signature          BYTEA       NOT NULL,
    authenticator_data BYTEA,
    client_data_json   BYTEA,
    uv_verified        BOOLEAN     NOT NULL CHECK (uv_verified),   -- always true for accepted rows
    sign_count         BIGINT,
    seq                BIGINT,
    verified_at        TIMESTAMPTZ NOT NULL,
    bav_receipt_sig    BYTEA       NOT NULL,
    resource_id        TEXT,                             -- back-filled by the domain service
    PRIMARY KEY (assertion_id, batch_index),
    -- Single use of a challenge and of a client_action_id, per assertion.
    UNIQUE (challenge_id, batch_index),
    UNIQUE (user_id, client_action_id, batch_index),
    CHECK (batch_index < batch_size),
    -- Native assertions carry seq; WebAuthn ones carry authData + clientData (D-5).
    CHECK ((format = 'pulse-native-v1') = (seq IS NOT NULL)),
    CHECK ((format = 'webauthn') = (authenticator_data IS NOT NULL AND client_data_json IS NOT NULL))
);
CREATE INDEX action_assertions_user_idx ON action_assertions (user_id, verified_at DESC);
CREATE INDEX action_assertions_verified_idx ON action_assertions (verified_at);

-- MESSAGE_SEND and MESSAGE_SEND_GRACE assertions (35-day retention, never in
-- the WORM archive; D-25, INV-32).
CREATE TABLE message_assertions (
    assertion_id        UUID        NOT NULL,
    batch_index         SMALLINT    NOT NULL DEFAULT 0 CHECK (batch_index BETWEEN 0 AND 9),
    batch_size          SMALLINT    NOT NULL DEFAULT 1 CHECK (batch_size BETWEEN 1 AND 10),
    user_id             UUID        NOT NULL REFERENCES users(id),
    device_id           UUID        NOT NULL REFERENCES devices(id),
    credential_id       UUID        NOT NULL REFERENCES credentials(id),
    challenge_id        UUID,                            -- NULL only for grace messages
    action_type         TEXT        NOT NULL CHECK (action_type IN ('MESSAGE_SEND','MESSAGE_SEND_GRACE')),
    target_type         TEXT        NOT NULL CHECK (target_type = 'conversation'),
    target_id           TEXT        NOT NULL,
    content_hash        BYTEA       NOT NULL CHECK (length(content_hash) = 32),
    payload_hash        BYTEA       NOT NULL CHECK (length(payload_hash) = 32),
    signed_payload      BYTEA       NOT NULL,
    format              TEXT        NOT NULL CHECK (format IN ('pulse-native-v1','webauthn','pulse-grace-v1')),
    client_action_id    UUID        NOT NULL,
    client_ts           BIGINT      NOT NULL,
    signature           BYTEA       NOT NULL,
    authenticator_data  BYTEA,
    client_data_json    BYTEA,
    uv_verified         BOOLEAN     NOT NULL,
    sign_count          BIGINT,
    seq                 BIGINT,
    verified_at         TIMESTAMPTZ NOT NULL,
    bav_receipt_sig     BYTEA       NOT NULL,
    resource_id         TEXT,
    anchor_assertion_id UUID,
    grace_index         SMALLINT    CHECK (grace_index BETWEEN 1 AND 10),
    PRIMARY KEY (assertion_id, batch_index),
    UNIQUE (challenge_id, batch_index),
    UNIQUE (user_id, client_action_id, batch_index),
    -- INV-5/INV-24: each grace index of a chain is single-use.
    UNIQUE (anchor_assertion_id, grace_index),
    CHECK (batch_index < batch_size),
    -- Grace rows: GK-signed, chained to an anchor, no challenge, never batched.
    CHECK ((action_type = 'MESSAGE_SEND_GRACE') =
           (anchor_assertion_id IS NOT NULL AND grace_index IS NOT NULL)),
    CHECK ((action_type = 'MESSAGE_SEND_GRACE') = (format = 'pulse-grace-v1')),
    CHECK ((action_type = 'MESSAGE_SEND_GRACE') = (challenge_id IS NULL)),
    CHECK (action_type = 'MESSAGE_SEND' OR batch_size = 1),
    -- ASK-signed rows are always user-verified.
    CHECK (format = 'pulse-grace-v1' OR uv_verified),
    CHECK ((format = 'pulse-native-v1') = (seq IS NOT NULL))
);
CREATE INDEX message_assertions_verified_idx ON message_assertions (verified_at);

-- Durable single-use record for every successfully consumed challenge
-- (24-hour purge). Backstop for Redis GETDEL and source of the stored
-- result for identical retries (D-7).
CREATE TABLE consumed_challenges (
    challenge_id  UUID        PRIMARY KEY,
    assertion_id  UUID        NOT NULL,
    user_id       UUID        NOT NULL,
    credential_id UUID        NOT NULL,
    action_type   TEXT        NOT NULL,
    digest        BYTEA       NOT NULL CHECK (length(digest) = 32),
    result        JSONB       NOT NULL,
    consumed_at   TIMESTAMPTZ NOT NULL
);
CREATE INDEX consumed_challenges_at_idx ON consumed_challenges (consumed_at);

-- Idempotency by (actor, client_action_id) (§4.6 step 9; 24-hour purge).
CREATE TABLE assertion_idempotency (
    user_id          UUID        NOT NULL,
    client_action_id UUID        NOT NULL,
    assertion_id     UUID        NOT NULL,
    digest           BYTEA       NOT NULL CHECK (length(digest) = 32),
    created_at       TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (user_id, client_action_id)
);
CREATE INDEX assertion_idempotency_at_idx ON assertion_idempotency (created_at);

-- Assertion evidence is append-only apart from the domain back-fill of
-- resource_id and the retention purges (DELETE).
CREATE FUNCTION assertion_rows_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (to_jsonb(NEW) - 'resource_id') <> (to_jsonb(OLD) - 'resource_id') THEN
        RAISE EXCEPTION '% rows are immutable except resource_id', TG_TABLE_NAME;
    END IF;
    IF OLD.resource_id IS NOT NULL AND NEW.resource_id IS DISTINCT FROM OLD.resource_id THEN
        RAISE EXCEPTION '% resource_id is write-once', TG_TABLE_NAME;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER action_assertions_immutable BEFORE UPDATE ON action_assertions
    FOR EACH ROW EXECUTE FUNCTION assertion_rows_immutable();
CREATE TRIGGER message_assertions_immutable BEFORE UPDATE ON message_assertions
    FOR EACH ROW EXECUTE FUNCTION assertion_rows_immutable();
