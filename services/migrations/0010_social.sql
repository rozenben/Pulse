-- 0010_social: social graph, posts, edits and comments (DESIGN §10.4, §10.5;
-- digest §9). Numbered 0010 because 0006 was taken by the key directory
-- (docs/DEVIATIONS.md).
--
-- INV-1 at the schema level: every post, revision and comment carries a
-- NOT NULL UNIQUE assertion_id, and an insert trigger requires the BAV's
-- action_assertions row for that id, of the right action type, by the same
-- author and over the same content_hash. (No FK: action_assertions is purged
-- after 13 months while posts are durable.)
--
-- Ownership (DB roles): pulse_social is the only role with write grants on
-- posts, post_revisions and comments; pulse_graph the only one on the graph
-- tables. The services SET LOCAL ROLE to their role for their writes.

-- ------------------------------------------------------------------ roles
DO $$ BEGIN
    CREATE ROLE pulse_social NOLOGIN;
EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL;
END $$;
DO $$ BEGIN
    CREATE ROLE pulse_graph NOLOGIN;
EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL;
END $$;
DO $$ BEGIN
    IF NOT (SELECT rolsuper FROM pg_roles WHERE rolname = current_user) THEN
        EXECUTE format('GRANT pulse_social, pulse_graph TO %I', current_user);
    END IF;
EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL;
END $$;

-- ------------------------------------------------------------- containers
-- Minimal social groups and pages: the containers a post can live in.
-- Creation is session-only; membership changes beyond creation are
-- GROUP_CHANGE management assertions (later milestone).
CREATE TABLE social_groups (
    id         UUID        PRIMARY KEY,
    name       TEXT        NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    created_by UUID        NOT NULL REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL
);
CREATE TABLE social_group_members (
    group_id  UUID        NOT NULL REFERENCES social_groups(id),
    user_id   UUID        NOT NULL REFERENCES users(id),
    role      TEXT        NOT NULL CHECK (role IN ('ADMIN','MEMBER')),
    joined_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (group_id, user_id)
);
CREATE INDEX social_group_members_user_idx ON social_group_members (user_id);
CREATE TABLE pages (
    id         UUID        PRIMARY KEY,
    name       TEXT        NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    owner_id   UUID        NOT NULL REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL
);

-- ------------------------------------------------------------------ graph
-- Symmetric friendship stored once per pair (§10.5).
CREATE TABLE friendships (
    user_low     UUID        NOT NULL REFERENCES users(id),
    user_high    UUID        NOT NULL REFERENCES users(id),
    status       TEXT        NOT NULL CHECK (status IN ('PENDING','ACCEPTED','DECLINED','BLOCKED')),
    requested_by UUID        NOT NULL REFERENCES users(id),
    blocked_by   UUID        REFERENCES users(id),
    created_at   TIMESTAMPTZ NOT NULL,
    responded_at TIMESTAMPTZ,
    PRIMARY KEY (user_low, user_high),
    CHECK (user_low < user_high),
    CHECK (requested_by IN (user_low, user_high)),
    CHECK ((status = 'BLOCKED') = (blocked_by IS NOT NULL))
);
CREATE INDEX friendships_high_idx ON friendships (user_high, status);

-- Asymmetric follow edges (users with public profiles, pages).
CREATE TABLE follows (
    follower_id   UUID        NOT NULL REFERENCES users(id),
    followee_id   UUID        NOT NULL,
    followee_kind TEXT        NOT NULL CHECK (followee_kind IN ('USER','PAGE')),
    created_at    TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (follower_id, followee_id),
    CHECK (follower_id <> followee_id)
);
CREATE INDEX follows_followee_idx ON follows (followee_id);

-- ------------------------------------------------------------------ posts
CREATE TABLE posts (
    id                     UUID        PRIMARY KEY,
    author_id              UUID        NOT NULL REFERENCES users(id),
    container_type         TEXT        NOT NULL CHECK (container_type IN ('PROFILE','GROUP','PAGE')),
    container_id           UUID        NOT NULL,
    visibility             TEXT        NOT NULL CHECK (visibility IN ('PUBLIC','FRIENDS','GROUP','ONLY_ME')),
    body                   TEXT        NOT NULL DEFAULT '',
    media                  JSONB       NOT NULL DEFAULT '[]',
    content_hash           BYTEA       NOT NULL CHECK (length(content_hash) = 32),
    assertion_id           UUID        NOT NULL UNIQUE,     -- POST_CREATE
    revision               INT         NOT NULL DEFAULT 1 CHECK (revision >= 1),
    last_edit_assertion_id UUID        UNIQUE,              -- latest POST_EDIT
    created_at             TIMESTAMPTZ NOT NULL,
    edited_at              TIMESTAMPTZ,
    deleted_at             TIMESTAMPTZ,
    CHECK ((revision = 1) = (last_edit_assertion_id IS NULL)),
    CHECK ((container_type = 'GROUP') = (visibility = 'GROUP')),
    CHECK (container_type <> 'PROFILE' OR container_id = author_id),
    CHECK (container_type <> 'PAGE' OR visibility = 'PUBLIC')
);
CREATE INDEX posts_author_idx ON posts (author_id, created_at DESC) WHERE deleted_at IS NULL;
CREATE INDEX posts_container_idx ON posts (container_type, container_id, created_at DESC);

-- Immutable edit history: every revision is individually biometric-authorized.
CREATE TABLE post_revisions (
    post_id      UUID        NOT NULL REFERENCES posts(id),
    revision     INT         NOT NULL CHECK (revision >= 1),
    body         TEXT        NOT NULL,
    media        JSONB       NOT NULL,
    visibility   TEXT        NOT NULL,
    content_hash BYTEA       NOT NULL CHECK (length(content_hash) = 32),
    assertion_id UUID        NOT NULL UNIQUE,   -- POST_CREATE (rev 1) or POST_EDIT (rev > 1)
    created_at   TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (post_id, revision)
);

CREATE TABLE comments (
    id                UUID        PRIMARY KEY,
    post_id           UUID        NOT NULL REFERENCES posts(id),
    parent_comment_id UUID        REFERENCES comments(id),
    author_id         UUID        NOT NULL REFERENCES users(id),
    body              TEXT        NOT NULL,
    media             JSONB       NOT NULL DEFAULT '[]',
    content_hash      BYTEA       NOT NULL CHECK (length(content_hash) = 32),
    assertion_id      UUID        NOT NULL UNIQUE,   -- COMMENT_CREATE
    created_at        TIMESTAMPTZ NOT NULL,
    deleted_at        TIMESTAMPTZ,
    CHECK (parent_comment_id IS DISTINCT FROM id)
);
CREATE INDEX comments_post_idx ON comments (post_id, created_at);
CREATE INDEX comments_parent_idx ON comments (parent_comment_id) WHERE parent_comment_id IS NOT NULL;

-- ------------------------------------------------------- INV-1 triggers
-- The BAV's evidence row must exist for (assertion_id, type, author,
-- content_hash) before a domain row can reference it.
CREATE FUNCTION social_require_assertion(aid UUID, types TEXT[], author UUID, chash BYTEA)
RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM action_assertions
                   WHERE assertion_id = aid AND batch_index = 0 AND batch_size = 1
                     AND action_type = ANY (types) AND user_id = author AND content_hash = chash) THEN
        RAISE EXCEPTION 'no verified % assertion % for this author and content', types, aid
            USING ERRCODE = 'check_violation';
    END IF;
END $$;

CREATE FUNCTION posts_insert_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM social_require_assertion(NEW.assertion_id, ARRAY['POST_CREATE'], NEW.author_id, NEW.content_hash);
    RETURN NEW;
END $$;
CREATE TRIGGER posts_insert_guard BEFORE INSERT ON posts
    FOR EACH ROW EXECUTE FUNCTION posts_insert_guard();

-- Content changes only by a new, individually authorized revision.
CREATE FUNCTION posts_update_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.id <> OLD.id OR NEW.author_id <> OLD.author_id OR NEW.container_type <> OLD.container_type
       OR NEW.container_id <> OLD.container_id OR NEW.assertion_id <> OLD.assertion_id
       OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'post identity columns are immutable' USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.body IS DISTINCT FROM OLD.body OR NEW.media IS DISTINCT FROM OLD.media
       OR NEW.visibility IS DISTINCT FROM OLD.visibility OR NEW.content_hash IS DISTINCT FROM OLD.content_hash
       OR NEW.revision IS DISTINCT FROM OLD.revision
       OR NEW.last_edit_assertion_id IS DISTINCT FROM OLD.last_edit_assertion_id THEN
        IF NEW.revision <> OLD.revision + 1 OR NEW.last_edit_assertion_id IS NULL
           OR NEW.last_edit_assertion_id IS NOT DISTINCT FROM OLD.last_edit_assertion_id THEN
            RAISE EXCEPTION 'a post edit must add exactly one revision with a new assertion'
                USING ERRCODE = 'check_violation';
        END IF;
        PERFORM social_require_assertion(NEW.last_edit_assertion_id, ARRAY['POST_EDIT'], NEW.author_id, NEW.content_hash);
        IF NOT EXISTS (SELECT 1 FROM post_revisions WHERE post_id = NEW.id AND revision = NEW.revision
                       AND assertion_id = NEW.last_edit_assertion_id AND content_hash = NEW.content_hash) THEN
            RAISE EXCEPTION 'post edit without its revision row' USING ERRCODE = 'check_violation';
        END IF;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER posts_update_guard BEFORE UPDATE ON posts
    FOR EACH ROW EXECUTE FUNCTION posts_update_guard();

CREATE FUNCTION post_revisions_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE author UUID;
BEGIN
    IF TG_OP = 'UPDATE' THEN
        RAISE EXCEPTION 'post_revisions rows are immutable' USING ERRCODE = 'check_violation';
    END IF;
    SELECT author_id INTO author FROM posts WHERE id = NEW.post_id;
    PERFORM social_require_assertion(NEW.assertion_id,
        CASE WHEN NEW.revision = 1 THEN ARRAY['POST_CREATE'] ELSE ARRAY['POST_EDIT'] END,
        author, NEW.content_hash);
    RETURN NEW;
END $$;
CREATE TRIGGER post_revisions_guard BEFORE INSERT OR UPDATE ON post_revisions
    FOR EACH ROW EXECUTE FUNCTION post_revisions_guard();

-- Comments: authorized, one level deep, immutable apart from soft delete.
CREATE FUNCTION comments_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF (to_jsonb(NEW) - 'deleted_at') <> (to_jsonb(OLD) - 'deleted_at') THEN
            RAISE EXCEPTION 'comments are immutable apart from deleted_at' USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
    PERFORM social_require_assertion(NEW.assertion_id, ARRAY['COMMENT_CREATE'], NEW.author_id, NEW.content_hash);
    IF NEW.parent_comment_id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM comments p WHERE p.id = NEW.parent_comment_id
          AND p.post_id = NEW.post_id AND p.parent_comment_id IS NULL) THEN
        RAISE EXCEPTION 'replies must target a top-level comment of the same post'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER comments_guard BEFORE INSERT OR UPDATE ON comments
    FOR EACH ROW EXECUTE FUNCTION comments_guard();

-- ------------------------------------------------------------------ grants
-- Reads are open to both service roles; writes only to the owner. No role
-- other than the migration owner may DELETE posts, revisions or comments
-- (soft delete is an UPDATE of deleted_at).
GRANT SELECT ON ALL TABLES IN SCHEMA public TO pulse_social, pulse_graph;
GRANT INSERT, UPDATE ON posts, post_revisions, comments TO pulse_social;
GRANT INSERT, UPDATE, DELETE ON friendships, follows, blocks,
      social_groups, social_group_members, pages TO pulse_graph;
