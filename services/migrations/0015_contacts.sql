-- DESIGN Revision 3 §10.5a: private, owner-only Contacts. Not a relationship:
-- nothing is written for, shown to or notified to the contact.
CREATE TABLE contacts (
    id               UUID        PRIMARY KEY,
    owner_user_id    UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    display_name     TEXT        NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 100),
    phone_e164       TEXT        CHECK (phone_e164 ~ '^\+[1-9][0-9]{6,14}$'),
    -- Lower-cased, without '@'. Existing handles may contain '.', so the
    -- pattern admits it (docs/DEVIATIONS.md).
    username         TEXT        CHECK (username ~ '^[a-z0-9_.]{3,32}$'),
    note             TEXT        CHECK (char_length(note) <= 500),
    linked_user_id   UUID        REFERENCES users(id) ON DELETE SET NULL,
    source           TEXT        NOT NULL CHECK (source IN ('MANUAL','CHAT','PICKER','VCF','CSV')),
    version          INTEGER     NOT NULL DEFAULT 1,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (phone_e164 IS NOT NULL OR username IS NOT NULL),
    CHECK (linked_user_id IS NULL OR linked_user_id <> owner_user_id)
);
CREATE UNIQUE INDEX contacts_owner_phone ON contacts (owner_user_id, phone_e164) WHERE phone_e164 IS NOT NULL;
CREATE UNIQUE INDEX contacts_owner_username ON contacts (owner_user_id, username) WHERE username IS NOT NULL;
CREATE INDEX contacts_owner ON contacts (owner_user_id, display_name);

-- §11.6a: users may opt out of discovery by phone number.
ALTER TABLE users ADD COLUMN discoverable_by_phone BOOLEAN NOT NULL DEFAULT TRUE;
