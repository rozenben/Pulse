-- 0012_device_links: flow A device linking and primary transfer, companion
-- devices and management-assertion-backed revocation (DESIGN §6.5, §6.9,
-- §6.11, §6.14, §6.15).

-- QR link sessions (5-minute TTL). A SIGNING link session names the PENDING
-- credential it would approve; a COMPANION link session carries the
-- companion's E2EE identity key (companions hold no ASK, §6.5).
CREATE TABLE link_sessions (
    id                     UUID        PRIMARY KEY,
    user_id                UUID        NOT NULL REFERENCES users(id),
    onboarding_id          UUID        NOT NULL REFERENCES onboarding_sessions(id),
    device_kind            TEXT        NOT NULL CHECK (device_kind IN ('SIGNING','COMPANION')),
    credential_id          UUID        REFERENCES credentials(id),
    requested_role         TEXT        CHECK (requested_role IN ('PRIMARY','LINKED')),
    key_hash               BYTEA       NOT NULL CHECK (length(key_hash) = 32),
    companion_platform     TEXT        CHECK (companion_platform IN ('WEB','DESKTOP')),
    companion_identity_key BYTEA,
    companion_identity_sig BYTEA,
    companion_keys         JSONB,
    companion_name         TEXT,
    state                  TEXT        NOT NULL DEFAULT 'OPEN'
                           CHECK (state IN ('OPEN','APPROVED','CANCELLED')),
    approval_assertion_id  UUID,
    device_id              UUID        REFERENCES devices(id),
    created_at             TIMESTAMPTZ NOT NULL,
    expires_at             TIMESTAMPTZ NOT NULL,
    CHECK (expires_at <= created_at + interval '5 minutes'),
    CHECK ((device_kind = 'SIGNING') = (credential_id IS NOT NULL AND requested_role IS NOT NULL)),
    CHECK ((device_kind = 'COMPANION') = (companion_identity_key IS NOT NULL AND companion_identity_sig IS NOT NULL
                                          AND companion_platform IS NOT NULL)),
    CHECK (state <> 'APPROVED' OR (approval_assertion_id IS NOT NULL AND device_id IS NOT NULL))
);
CREATE UNIQUE INDEX link_sessions_one_open ON link_sessions (onboarding_id) WHERE state = 'OPEN';

-- INV-1/INV-15: every device added by approval references the BAV-verified
-- management assertion that approved it.
CREATE TABLE device_approvals (
    assertion_id           UUID        NOT NULL,
    assertion_batch_index  SMALLINT    NOT NULL DEFAULT 0 CHECK (assertion_batch_index = 0),
    mgmt_type              TEXT        NOT NULL
                           CHECK (mgmt_type IN ('DEVICE_LINK','PRIMARY_TRANSFER','PRIMARY_SPONSOR','REENROLL_GRANT')),
    user_id                UUID        NOT NULL REFERENCES users(id),
    approver_credential_id UUID        NOT NULL REFERENCES credentials(id),
    link_session_id        UUID        REFERENCES link_sessions(id),
    credential_id          UUID        REFERENCES credentials(id),   -- NULL for a companion
    device_id              UUID        NOT NULL REFERENCES devices(id),
    created_at             TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (assertion_id),
    UNIQUE (device_id),
    FOREIGN KEY (assertion_id, assertion_batch_index) REFERENCES action_assertions (assertion_id, batch_index),
    CHECK (approver_credential_id IS DISTINCT FROM credential_id)
);

-- Revocations authorized by a management assertion (DEVICE_REVOKE, or the
-- PRIMARY_TRANSFER that retires the old primary). Server-initiated
-- revocations (expired PENDING, 90 days unseen) are not listed here.
CREATE TABLE device_revocations (
    device_id              UUID        PRIMARY KEY REFERENCES devices(id),
    credential_id          UUID        REFERENCES credentials(id),
    assertion_id           UUID        NOT NULL,
    assertion_batch_index  SMALLINT    NOT NULL DEFAULT 0 CHECK (assertion_batch_index = 0),
    mgmt_type              TEXT        NOT NULL CHECK (mgmt_type IN ('DEVICE_REVOKE','PRIMARY_TRANSFER')),
    revoker_credential_id  UUID        NOT NULL REFERENCES credentials(id),
    created_at             TIMESTAMPTZ NOT NULL,
    FOREIGN KEY (assertion_id, assertion_batch_index) REFERENCES action_assertions (assertion_id, batch_index)
);
CREATE INDEX device_revocations_assertion_idx ON device_revocations (assertion_id);

ALTER TABLE onboarding_sessions
    ADD COLUMN device_id         UUID REFERENCES devices(id),
    ADD COLUMN session_issued_at TIMESTAMPTZ;

-- INV-15 in the schema: a credential may leave PENDING/HOLD for a signing
-- state only as the first credential of a FIRST-flow account, or with a
-- device_approvals row naming it. Deferred, so the approval row may be
-- written later in the same transaction.
CREATE FUNCTION credentials_activation_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.status IN ('PENDING','HOLD') AND NEW.status IN ('PROBATION','ACTIVE') THEN
        IF NEW.onboarding_flow = 'FIRST' AND NOT EXISTS (
               SELECT 1 FROM credentials c WHERE c.user_id = NEW.user_id AND c.id <> NEW.id) THEN
            RETURN NULL;
        END IF;
        IF NOT EXISTS (SELECT 1 FROM device_approvals a WHERE a.credential_id = NEW.id) THEN
            RAISE EXCEPTION 'credential % activated without an approving management assertion', NEW.id
                USING ERRCODE = 'check_violation';
        END IF;
    END IF;
    RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER credentials_activation_guard AFTER UPDATE OF status ON credentials
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION credentials_activation_guard();

-- A companion device exists only by approval (DEVICE_LINK from the primary).
CREATE FUNCTION companion_insert_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.kind = 'COMPANION' AND NOT EXISTS (
           SELECT 1 FROM device_approvals a WHERE a.device_id = NEW.id AND a.mgmt_type = 'DEVICE_LINK') THEN
        RAISE EXCEPTION 'companion % inserted without a DEVICE_LINK approval', NEW.id
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER companion_insert_guard AFTER INSERT ON devices
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION companion_insert_guard();
