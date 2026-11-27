-- 0002_sessions: DPoP-bound session token families (DESIGN §6.11).
-- A family is one login (or one onboarding session). Refresh tokens rotate
-- inside the family; presenting an already-used refresh token revokes the
-- whole family (reuse detection).

CREATE TABLE session_families (
    id                  UUID PRIMARY KEY,
    scope               TEXT        NOT NULL CHECK (scope IN ('session','onboarding')),
    user_id             UUID        REFERENCES users(id),
    device_id           UUID        REFERENCES devices(id),
    credential_id       UUID        REFERENCES credentials(id),
    onboarding_id       UUID        REFERENCES onboarding_sessions(id),
    device_kind         TEXT        CHECK (device_kind IN ('SIGNING','COMPANION')),
    dpop_jkt            TEXT        NOT NULL CHECK (length(dpop_jkt) = 43),  -- RFC 7638 SHA-256 b64url
    created_at          TIMESTAMPTZ NOT NULL,
    last_used_at        TIMESTAMPTZ NOT NULL,
    idle_timeout_s      INTEGER     NOT NULL CHECK (idle_timeout_s > 0),
    absolute_expires_at TIMESTAMPTZ,
    revoked_at          TIMESTAMPTZ,
    revoke_reason       TEXT,
    -- A full session is always a user's device; an onboarding token never is.
    CONSTRAINT session_scope_shape CHECK (
        (scope = 'session' AND user_id IS NOT NULL AND device_id IS NOT NULL
             AND device_kind IS NOT NULL AND onboarding_id IS NULL)
        OR (scope = 'onboarding' AND onboarding_id IS NOT NULL AND device_id IS NULL
             AND credential_id IS NULL AND absolute_expires_at IS NOT NULL)
    ),
    CONSTRAINT session_revoked_reason CHECK ((revoked_at IS NULL) = (revoke_reason IS NULL))
);
CREATE INDEX session_families_user_idx ON session_families (user_id) WHERE revoked_at IS NULL;
CREATE INDEX session_families_device_idx ON session_families (device_id) WHERE revoked_at IS NULL;

CREATE TABLE refresh_tokens (
    token_hash  BYTEA       PRIMARY KEY CHECK (length(token_hash) = 32),  -- SHA-256 of the token
    family_id   UUID        NOT NULL REFERENCES session_families(id) ON DELETE CASCADE,
    generation  INTEGER     NOT NULL CHECK (generation >= 1),
    issued_at   TIMESTAMPTZ NOT NULL,
    expires_at  TIMESTAMPTZ NOT NULL,
    used_at     TIMESTAMPTZ,
    UNIQUE (family_id, generation)
);
