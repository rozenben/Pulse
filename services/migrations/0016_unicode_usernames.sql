-- UX3: @usernames may be generated from display names in any script
-- (NFKC + lowercase, letters/digits/marks of one script, '_' separators).
-- Normalisation is done by the service (internal/profile); the database
-- keeps a length bound and rejects separators that are never valid.
ALTER TABLE contacts DROP CONSTRAINT IF EXISTS contacts_username_check;
ALTER TABLE contacts ADD CONSTRAINT contacts_username_check
    CHECK (char_length(username) BETWEEN 3 AND 32 AND username !~ '[[:space:]@%/]');
ALTER TABLE users ADD CONSTRAINT users_handle_shape
    CHECK (char_length(handle) BETWEEN 3 AND 32 AND handle !~ '[[:space:]@%/]') NOT VALID;
