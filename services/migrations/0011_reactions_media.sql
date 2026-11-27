-- M17: reactions (single and batch REACTION_SET), reaction counts and the
-- media blob metadata (DESIGN §10.4, §11.8, §5.4, §17.7).
--
-- Every reaction row references the BAV's REACTION_SET assertion row for
-- exactly (assertion_id, batch_index, user, target, content_hash) (INV-1,
-- INV-28). assertion_id is NOT NULL but not unique: a batch assertion
-- covers several targets, told apart by batch_index.

CREATE TABLE reactions (
    target_type  TEXT        NOT NULL CHECK (target_type IN ('POST','COMMENT')),
    target_id    UUID        NOT NULL,
    user_id      UUID        NOT NULL REFERENCES users(id),
    reaction     TEXT        NOT NULL CHECK (reaction IN ('LIKE','LOVE','HAHA','WOW','SAD','ANGRY','NONE')),
    target_ref   TEXT        NOT NULL,   -- wire id as signed (pst_…, cmt_…)
    content_hash BYTEA       NOT NULL CHECK (length(content_hash) = 32),
    assertion_id UUID        NOT NULL,
    batch_index  SMALLINT    NOT NULL DEFAULT 0 CHECK (batch_index BETWEEN 0 AND 9),
    updated_at   TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (target_type, target_id, user_id),   -- one reaction per user per target
    UNIQUE (assertion_id, batch_index)
);
CREATE INDEX reactions_user_idx ON reactions (user_id);

CREATE TABLE reaction_counts (
    target_type TEXT   NOT NULL,
    target_id   UUID   NOT NULL,
    reaction    TEXT   NOT NULL CHECK (reaction <> 'NONE'),
    cnt         BIGINT NOT NULL CHECK (cnt >= 0),
    PRIMARY KEY (target_type, target_id, reaction)
);

-- INV-1: a reaction row (insert or change) needs the matching verified item.
CREATE FUNCTION reactions_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND (NEW.target_type <> OLD.target_type OR NEW.target_id <> OLD.target_id
                             OR NEW.user_id <> OLD.user_id) THEN
        RAISE EXCEPTION 'reaction identity columns are immutable' USING ERRCODE = 'check_violation';
    END IF;
    IF TG_OP = 'UPDATE' AND NEW.assertion_id = OLD.assertion_id AND NEW.batch_index = OLD.batch_index THEN
        RAISE EXCEPTION 'a reaction change needs a new assertion' USING ERRCODE = 'check_violation';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM action_assertions
                   WHERE assertion_id = NEW.assertion_id AND batch_index = NEW.batch_index
                     AND action_type = 'REACTION_SET' AND user_id = NEW.user_id
                     AND target_id = NEW.target_ref AND content_hash = NEW.content_hash) THEN
        RAISE EXCEPTION 'no verified REACTION_SET item % / % for this user, target and content',
            NEW.assertion_id, NEW.batch_index USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER reactions_guard BEFORE INSERT OR UPDATE ON reactions
    FOR EACH ROW EXECUTE FUNCTION reactions_guard();

-- Counts follow the reaction rows in the same transaction.
CREATE FUNCTION reactions_count() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND OLD.reaction <> 'NONE' THEN
        UPDATE reaction_counts SET cnt = cnt - 1
         WHERE target_type = OLD.target_type AND target_id = OLD.target_id AND reaction = OLD.reaction;
    END IF;
    IF NEW.reaction <> 'NONE' THEN
        INSERT INTO reaction_counts (target_type, target_id, reaction, cnt)
        VALUES (NEW.target_type, NEW.target_id, NEW.reaction, 1)
        ON CONFLICT (target_type, target_id, reaction) DO UPDATE SET cnt = reaction_counts.cnt + 1;
    END IF;
    RETURN NULL;
END $$;
CREATE TRIGGER reactions_count AFTER INSERT OR UPDATE ON reactions
    FOR EACH ROW EXECUTE FUNCTION reactions_count();

GRANT SELECT ON reactions, reaction_counts TO pulse_social, pulse_graph;
GRANT INSERT, UPDATE ON reactions, reaction_counts TO pulse_social;

-- ------------------------------------------------------------------ media
-- Blob metadata; bytes live in the filesystem blob store (S3 stand-in).
-- E2EE blobs expire 30 days after upload (§17.7); PUBLIC blobs (post media)
-- have no expiry.
CREATE TABLE media_blobs (
    id          UUID        PRIMARY KEY,
    owner_id    UUID        NOT NULL REFERENCES users(id),
    kind        TEXT        NOT NULL CHECK (kind IN ('E2EE','PUBLIC')),
    sha256      BYTEA       NOT NULL CHECK (length(sha256) = 32),
    size_bytes  BIGINT      NOT NULL CHECK (size_bytes > 0),
    created_at  TIMESTAMPTZ NOT NULL,
    expires_at  TIMESTAMPTZ,
    CHECK ((kind = 'E2EE') = (expires_at IS NOT NULL))
);
CREATE INDEX media_blobs_expiry_idx ON media_blobs (expires_at) WHERE expires_at IS NOT NULL;
