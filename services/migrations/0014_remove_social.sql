-- 0014_remove_social: DESIGN Revision 3 removes the social feed entirely
-- (posts, edits, comments, reactions, feed, follows, friend requests and
-- public post media). Applied migrations 0010/0011 are append-only, so this
-- forward migration drops their social objects. Blocks (0009) and the
-- E2EE media blob store stay.

DROP TRIGGER IF EXISTS reactions_count ON reactions;
DROP TRIGGER IF EXISTS reactions_guard ON reactions;
DROP TABLE IF EXISTS reaction_counts;
DROP TABLE IF EXISTS reactions;
DROP FUNCTION IF EXISTS reactions_count();
DROP FUNCTION IF EXISTS reactions_guard();

DROP TABLE IF EXISTS comments;
DROP TABLE IF EXISTS post_revisions;
DROP TABLE IF EXISTS posts;
DROP FUNCTION IF EXISTS comments_guard();
DROP FUNCTION IF EXISTS post_revisions_guard();
DROP FUNCTION IF EXISTS posts_update_guard();
DROP FUNCTION IF EXISTS posts_insert_guard();
DROP FUNCTION IF EXISTS social_require_assertion(UUID, TEXT[], UUID, BYTEA);

DROP TABLE IF EXISTS follows;
DROP TABLE IF EXISTS friendships;
DROP TABLE IF EXISTS social_group_members;
DROP TABLE IF EXISTS social_groups;
DROP TABLE IF EXISTS pages;

-- Media keeps only E2EE message blobs (30-day expiry).
DELETE FROM media_blobs WHERE kind <> 'E2EE';
DO $$
DECLARE c TEXT;
BEGIN
    FOR c IN SELECT conname FROM pg_constraint
             WHERE conrelid = 'media_blobs'::regclass AND contype = 'c' LOOP
        EXECUTE format('ALTER TABLE media_blobs DROP CONSTRAINT %I', c);
    END LOOP;
END $$;
ALTER TABLE media_blobs ADD CONSTRAINT media_blobs_e2ee_only CHECK (kind = 'E2EE');
ALTER TABLE media_blobs ADD CONSTRAINT media_blobs_sha256_len CHECK (length(sha256) = 32);
ALTER TABLE media_blobs ADD CONSTRAINT media_blobs_size_pos CHECK (size_bytes > 0);
ALTER TABLE media_blobs ALTER COLUMN expires_at SET NOT NULL;
