-- 0001_identity: users, devices, credentials (DESIGN §10.1 as amended by
-- §6.15, Rev 2 states and roles), onboarding, recovery, device ledger and the
-- dev outbox. Applied once by the migration runner (services/internal/db).

CREATE EXTENSION IF NOT EXISTS citext;

CREATE TABLE users (
    id                   UUID PRIMARY KEY,
    handle               CITEXT      NOT NULL UNIQUE,
    display_name         TEXT        NOT NULL,
    phone_e164           TEXT        UNIQUE CHECK (phone_e164 ~ '^\+[1-9][0-9]{6,14}$'),
    email                CITEXT      UNIQUE,
    avatar_media_id      UUID,
    bio                  TEXT,
    status               TEXT        NOT NULL DEFAULT 'ACTIVE'
                         CHECK (status IN ('ACTIVE','LOCKED','RECOVERY','SUSPENDED','DELETED')),
    region               TEXT        NOT NULL DEFAULT 'dev',
    frozen_at            TIMESTAMPTZ,
    strict_single_device BOOLEAN     NOT NULL DEFAULT FALSE,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at           TIMESTAMPTZ
);

CREATE TABLE devices (
    id                 UUID PRIMARY KEY,
    user_id            UUID        NOT NULL REFERENCES users(id),
    platform           TEXT        NOT NULL CHECK (platform IN ('IOS','ANDROID','WEB','DESKTOP')),
    kind               TEXT        NOT NULL DEFAULT 'SIGNING' CHECK (kind IN ('SIGNING','COMPANION')),
    model              TEXT,
    os_version         TEXT,
    app_version        TEXT,
    app_attest_status  TEXT        NOT NULL DEFAULT 'UNVERIFIED'
                       CHECK (app_attest_status IN ('VERIFIED','UNVERIFIED','FAILED')),
    e2ee_identity_key  BYTEA       NOT NULL,   -- E2EE identity public key
    e2ee_key_cross_sig BYTEA       NOT NULL,   -- cross-signature binding it to the ASK
    push_token         TEXT,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at       TIMESTAMPTZ,
    dormant_since      TIMESTAMPTZ,
    lost_at            TIMESTAMPTZ,
    revoked_at         TIMESTAMPTZ
);
CREATE INDEX devices_user_idx ON devices (user_id) WHERE revoked_at IS NULL;

-- One biometric-bound, hardware-backed signing key per device; rotations and
-- re-enrollments create new rows.
CREATE TABLE credentials (
    id                        UUID PRIMARY KEY,
    user_id                   UUID        NOT NULL REFERENCES users(id),
    device_id                 UUID        NOT NULL REFERENCES devices(id),
    kind                      TEXT        NOT NULL
                              CHECK (kind IN ('WEBAUTHN','ANDROID_KEYSTORE','IOS_SECURE_ENCLAVE')),
    webauthn_cred_id          BYTEA       UNIQUE,      -- NULL for native keys
    public_key_cose           BYTEA       NOT NULL,
    alg                       INT         NOT NULL DEFAULT -7 CHECK (alg = -7),  -- ES256 only
    key_security_level        TEXT        NOT NULL
                              CHECK (key_security_level IN ('STRONGBOX','TEE','SECURE_ENCLAVE','PLATFORM_AUTHENTICATOR')),
    biometric_bound           BOOLEAN     NOT NULL,
    uv_biometric_assured      BOOLEAN     NOT NULL DEFAULT TRUE,
    aaguid                    UUID,
    attestation_format        TEXT        NOT NULL,
    attestation_verified      BOOLEAN     NOT NULL,
    attestation_strength      TEXT
                              CHECK (attestation_strength IN ('ANDROID_KEY_ATTESTED','IOS_APP_ATTESTED',
                                                              'WEBAUTHN_ATTESTED','DEV_TEST_ATTESTED')),
    attestation_blob          BYTEA,
    attested_at               TIMESTAMPTZ,
    backup_eligible           BOOLEAN     NOT NULL DEFAULT FALSE,
    sign_count                BIGINT      NOT NULL DEFAULT 0 CHECK (sign_count >= 0),
    last_seq                  BIGINT      NOT NULL DEFAULT 0 CHECK (last_seq >= 0),
    status                    TEXT        NOT NULL DEFAULT 'PENDING',
    role                      TEXT        NOT NULL DEFAULT 'LINKED',
    onboarding_flow           TEXT        CHECK (onboarding_flow IN ('FIRST','A','B','C','REENROLL')),
    hold_until                TIMESTAMPTZ,
    probation_until           TIMESTAMPTZ,
    approved_by_credential_id UUID        REFERENCES credentials(id),
    flagged_at                TIMESTAMPTZ,  -- counter regression / risk flag
    revoke_reason             TEXT,
    created_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at              TIMESTAMPTZ,
    revoked_at                TIMESTAMPTZ,
    CONSTRAINT credentials_status_check
        CHECK (status IN ('PENDING','HOLD','PROBATION','ACTIVE','FROZEN','INVALIDATED','REVOKED')),
    CONSTRAINT credentials_role_check CHECK (role IN ('PRIMARY','LINKED')),
    -- INV-13: no unattested or syncable (backup-eligible) keys, ever.
    CONSTRAINT credentials_attested_not_synced CHECK (attestation_verified AND NOT backup_eligible),
    -- A HOLD credential always has a hold deadline; a REVOKED one a timestamp.
    CONSTRAINT credentials_hold_has_deadline CHECK (status <> 'HOLD' OR hold_until IS NOT NULL),
    CONSTRAINT credentials_revoked_has_time CHECK (status <> 'REVOKED' OR revoked_at IS NOT NULL),
    -- WebAuthn credentials carry their credential id; native keys do not.
    CONSTRAINT credentials_webauthn_id CHECK ((kind = 'WEBAUTHN') = (webauthn_cred_id IS NOT NULL))
);
-- INV-17: one live credential per device, one live primary per user.
CREATE UNIQUE INDEX credentials_one_live_per_device
    ON credentials (device_id)
    WHERE status IN ('PROBATION','ACTIVE','FROZEN');
CREATE UNIQUE INDEX credentials_one_primary_per_user
    ON credentials (user_id)
    WHERE role = 'PRIMARY' AND status IN ('PROBATION','ACTIVE','FROZEN');
CREATE INDEX credentials_user_idx ON credentials (user_id);
-- The cap of 4 signing credentials (3 linked) is enforced by the Auth/Device
-- service in the activating transaction (SELECT ... FOR UPDATE on users).

CREATE TABLE onboarding_sessions (
    id                      UUID PRIMARY KEY,
    user_id                 UUID        REFERENCES users(id),   -- NULL for unknown handles
    dpop_key_thumb          BYTEA       NOT NULL,
    credential_id           UUID        REFERENCES credentials(id),
    flow                    TEXT        CHECK (flow IN ('FIRST','A','B','C','REENROLL')),
    requested_role          TEXT        CHECK (requested_role IN ('PRIMARY','LINKED')),
    state                   TEXT        NOT NULL DEFAULT 'OTP_PENDING'
                            CHECK (state IN ('OTP_PENDING','ENROLLING','AWAITING_APPROVAL',
                                             'HOLD','COMPLETED','VETOED','CANCELLED','EXPIRED')),
    handles_verified        JSONB       NOT NULL DEFAULT '[]',
    device_model            TEXT,
    ip_prefix               INET,
    hold_until              TIMESTAMPTZ,
    vetoed_by_credential_id UUID        REFERENCES credentials(id),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at              TIMESTAMPTZ NOT NULL,
    CONSTRAINT onboarding_hold_has_deadline CHECK (state <> 'HOLD' OR hold_until IS NOT NULL),
    CONSTRAINT onboarding_veto_has_signer CHECK (state <> 'VETOED' OR vetoed_by_credential_id IS NOT NULL)
);
CREATE INDEX onboarding_user_idx ON onboarding_sessions (user_id, created_at DESC);
-- OTP codes live in Redis: otp:{onboarding_id}:{handle} -> {code_hash, attempts}, TTL 300 s.

CREATE TABLE recovery_contacts (
    user_id            UUID        NOT NULL REFERENCES users(id),
    contact_user_id    UUID        NOT NULL REFERENCES users(id),
    added_assertion_id UUID        NOT NULL,   -- RECOVERY_CONTACTS_SET from the primary
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, contact_user_id),
    CHECK (user_id <> contact_user_id)
);

CREATE TABLE recovery_attestations (
    onboarding_id   UUID        NOT NULL REFERENCES onboarding_sessions(id),
    contact_user_id UUID        NOT NULL REFERENCES users(id),
    assertion_id    UUID        NOT NULL UNIQUE,   -- RECOVERY_ATTEST
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (onboarding_id, contact_user_id)
);

-- INV-20: append-only, hash-chained device ledger.
CREATE TABLE device_ledger (
    user_id              UUID        NOT NULL REFERENCES users(id),
    seq                  BIGINT      NOT NULL CHECK (seq >= 1),
    event                TEXT        NOT NULL
                         CHECK (event IN ('ADD','PROMOTE','REVOKE','INVALIDATE','RECOVERY_RESET')),
    credential_id        UUID        NOT NULL REFERENCES credentials(id),
    role                 TEXT        CHECK (role IN ('PRIMARY','LINKED')),
    prev_hash            BYTEA       NOT NULL CHECK (length(prev_hash) = 32),
    entry_hash           BYTEA       NOT NULL UNIQUE CHECK (length(entry_hash) = 32),
    signer_credential_id UUID        REFERENCES credentials(id),
    signature            BYTEA,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, seq),
    -- Only a server-initiated REVOKE or a RECOVERY_RESET may be unsigned
    -- (INV-20). A genesis ADD is self-signed by the new credential.
    CONSTRAINT ledger_signed CHECK (
        (signer_credential_id IS NULL) = (signature IS NULL)
        AND (signer_credential_id IS NOT NULL OR event IN ('REVOKE','RECOVERY_RESET'))
    )
);

CREATE FUNCTION device_ledger_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'device_ledger is append-only' USING ERRCODE = 'insufficient_privilege';
END $$;
CREATE TRIGGER device_ledger_no_update BEFORE UPDATE OR DELETE ON device_ledger
    FOR EACH ROW EXECUTE FUNCTION device_ledger_append_only();

-- Dev/test stand-in for SMS/email OTP providers and push services
-- (docs/DEVIATIONS.md). Only readable through GET /v1/dev/outbox in dev/test.
CREATE TABLE dev_outbox (
    id         BIGSERIAL   PRIMARY KEY,
    channel    TEXT        NOT NULL CHECK (channel IN ('SMS','EMAIL','PUSH','IN_APP')),
    recipient  TEXT        NOT NULL,
    kind       TEXT        NOT NULL,
    body       JSONB       NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX dev_outbox_recipient_idx ON dev_outbox (recipient, id);
