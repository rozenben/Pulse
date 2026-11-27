-- 0004_onboarding_ledger: columns the Auth/Device service needs for OTP
-- onboarding and FIRST-flow enrollment (DESIGN §6.3, §6.8, §6.9), the
-- served form of the hash-chained device ledger (§6.7, digest D-21), and the
-- append-only leaves of the key-transparency log (§6.7; the Merkle tree
-- head and proofs arrive in M28).

-- Which handle the onboarding OTP went to (E.164 phone or lower-case email).
ALTER TABLE onboarding_sessions
    ADD COLUMN otp_channel TEXT CHECK (otp_channel IN ('SMS','EMAIL')),
    ADD COLUMN otp_handle  TEXT,
    ADD COLUMN completed_at TIMESTAMPTZ;
CREATE INDEX onboarding_open_idx ON onboarding_sessions (expires_at)
    WHERE state IN ('OTP_PENDING','ENROLLING','AWAITING_APPROVAL','HOLD');

-- Credential key in SPKI form (what the ledger and clients use) plus the
-- verified §6.8 enrollment binding and its ASK signature (the genesis ledger
-- entry is self-signed by exactly this signature).
ALTER TABLE credentials
    ADD COLUMN public_key_spki    BYTEA,
    ADD COLUMN enrollment_binding BYTEA,   -- JCS bytes of the binding
    ADD COLUMN binding_signature  BYTEA,
    ADD COLUMN enrollment_receipt TEXT,    -- BAV PULSE-BAV-ENR-v1 receipt
    ADD CONSTRAINT credentials_binding_complete CHECK (
        (enrollment_binding IS NULL) = (binding_signature IS NULL));

-- E2EE public keys are stored at enrollment but published (served by the key
-- directory and /users/{id}/credentials) only once the credential leaves
-- PENDING/HOLD (§6.8 step 3).
ALTER TABLE devices
    ADD COLUMN e2ee_keys         JSONB,
    ADD COLUMN e2ee_published_at TIMESTAMPTZ,
    ADD COLUMN name              TEXT;

-- The exact hashed entry body (JCS bytes) and the signed document (JCS bytes
-- of the enrollment binding or management assertion payload). The table is
-- append-only (trigger from 0001); these columns are written once at insert.
ALTER TABLE device_ledger
    ADD COLUMN entry_body BYTEA NOT NULL,
    ADD COLUMN auth_doc   BYTEA,
    ADD CONSTRAINT device_ledger_auth_doc_signed CHECK (auth_doc IS NULL OR signature IS NOT NULL);

-- Key-transparency log leaves (stand-in for a dedicated KT service; see
-- docs/DEVIATIONS.md). leaf_hash = SHA-256(0x00 ‖ payload) per RFC 6962.
CREATE TABLE kt_log (
    leaf_index BIGSERIAL   PRIMARY KEY,
    kind       TEXT        NOT NULL CHECK (kind IN ('CREDENTIAL_KEY','LEDGER_HEAD','BAV_RECEIPT_KEY')),
    user_id    UUID        REFERENCES users(id),
    payload    BYTEA       NOT NULL,   -- JCS bytes
    leaf_hash  BYTEA       NOT NULL UNIQUE CHECK (length(leaf_hash) = 32),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK ((kind = 'BAV_RECEIPT_KEY') = (user_id IS NULL))
);
CREATE INDEX kt_log_user_idx ON kt_log (user_id, leaf_index);

CREATE FUNCTION kt_log_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'kt_log is append-only' USING ERRCODE = 'insufficient_privilege';
END $$;
CREATE TRIGGER kt_log_no_update BEFORE UPDATE OR DELETE ON kt_log
    FOR EACH ROW EXECUTE FUNCTION kt_log_append_only();
CREATE TRIGGER kt_log_no_truncate BEFORE TRUNCATE ON kt_log
    FOR EACH STATEMENT EXECUTE FUNCTION kt_log_append_only();
