-- 0009_grace: grace-period policy and chain evidence (DESIGN §5.6; M14).
--
--   * grace_policies holds each user's recipient policy (account default and
--     per-chat overrides) and their sender cap. Every row is backed by a
--     BAV-verified GRACE_POLICY_SET management assertion (NOT NULL FK) and
--     keeps the signed record (the JCS content the assertion hashed).
--   * grace_policy_heads is the per-user monotonic policy_version. An anchor
--     grant must name the recipient's current version (INV-22); every policy
--     write bumps it, which also ends live chains (INV-26).
--   * grace_assertion_results stores the result of each accepted grace
--     message for idempotent retries (INV-10); the evidence row itself is
--     the message_assertions row (anchor_assertion_id, grace_index), whose
--     columns and UNIQUE constraint already exist since 0003.
--   * blocks is the minimal block list grace needs (INV-26); the social
--     graph milestone extends it.

CREATE TABLE grace_policies (
    user_id               UUID        NOT NULL REFERENCES users(id),
    -- 'default', 'sender_cap' or a conversation UUID (text form).
    scope                 TEXT        NOT NULL CHECK (scope IN ('default','sender_cap')
                                          OR scope ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
    x                     INT         NOT NULL CHECK (x = 0 OR x BETWEEN 15 AND 120),
    y                     INT         NOT NULL CHECK (y BETWEEN 0 AND 10),
    policy_version        BIGINT      NOT NULL CHECK (policy_version >= 1),
    assertion_id          UUID        NOT NULL,
    assertion_batch_index SMALLINT    NOT NULL DEFAULT 0 CHECK (assertion_batch_index = 0),
    signed_record         BYTEA       NOT NULL,
    updated_at            TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (user_id, scope),
    UNIQUE (assertion_id),
    FOREIGN KEY (assertion_id, assertion_batch_index)
        REFERENCES action_assertions (assertion_id, batch_index),
    -- Y = 0 means Off; Off is stored as x = 0 too so it is unambiguous.
    CHECK ((x = 0) = (y = 0))
);

CREATE TABLE grace_policy_heads (
    user_id    UUID        PRIMARY KEY REFERENCES users(id),
    version    BIGINT      NOT NULL CHECK (version >= 1),
    updated_at TIMESTAMPTZ NOT NULL
);

-- A policy row must carry the version its head was bumped to.
CREATE FUNCTION grace_policy_version_check() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    v BIGINT;
BEGIN
    SELECT version INTO v FROM grace_policy_heads WHERE user_id = NEW.user_id;
    IF v IS NULL OR v <> NEW.policy_version THEN
        RAISE EXCEPTION 'grace policy version % is not the current head', NEW.policy_version;
    END IF;
    RETURN NEW;
END $$;
CREATE CONSTRAINT TRIGGER grace_policies_version AFTER INSERT OR UPDATE ON grace_policies
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION grace_policy_version_check();

CREATE TABLE grace_assertion_results (
    assertion_id        UUID        PRIMARY KEY,
    user_id             UUID        NOT NULL REFERENCES users(id),
    anchor_assertion_id UUID        NOT NULL,
    grace_index         SMALLINT    NOT NULL CHECK (grace_index BETWEEN 1 AND 10),
    digest              BYTEA       NOT NULL CHECK (length(digest) = 32),
    gk_pub              BYTEA       NOT NULL,
    result              JSONB       NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL,
    UNIQUE (anchor_assertion_id, grace_index),
    batch_index         SMALLINT    NOT NULL DEFAULT 0 CHECK (batch_index = 0),
    FOREIGN KEY (assertion_id, batch_index)
        REFERENCES message_assertions (assertion_id, batch_index) ON DELETE CASCADE
);
CREATE INDEX grace_assertion_results_at_idx ON grace_assertion_results (created_at);

CREATE TABLE blocks (
    blocker_id UUID        NOT NULL REFERENCES users(id),
    blocked_id UUID        NOT NULL REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (blocker_id, blocked_id),
    CHECK (blocker_id <> blocked_id)
);
CREATE INDEX blocks_blocked_idx ON blocks (blocked_id);
