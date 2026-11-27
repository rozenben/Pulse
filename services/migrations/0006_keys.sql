-- 0006_keys: E2EE Key Directory (DESIGN §7.1, §7.4). Holds the public half
-- of each device's X3DH prekeys. The identity key and its cross-signature
-- over the ASK stay on `devices` (written once at enrollment, §6.8); the
-- enrollment signed prekey stays in `devices.e2ee_keys` and is served until
-- a newer one is uploaded here.
--
-- The server never vouches for these keys: clients verify every bundle
-- against the owner's hash-chained device ledger (pulse-core::ratchet).

-- Identity-signed X25519 prekeys; the newest row per device is current, a
-- few older ones are kept for in-flight prekey messages.
CREATE TABLE e2ee_signed_prekeys (
    device_id  UUID        NOT NULL REFERENCES devices(id),
    key_id     BIGINT      NOT NULL CHECK (key_id BETWEEN 0 AND 4294967295),
    public_key BYTEA       NOT NULL CHECK (length(public_key) = 32),
    signature  BYTEA       NOT NULL CHECK (length(signature) = 64),
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (device_id, key_id)
);
CREATE INDEX e2ee_signed_prekeys_current_idx ON e2ee_signed_prekeys (device_id, created_at DESC, key_id DESC);

-- Single-use prekeys: a bundle fetch claims (deletes) one per device, so
-- each one-time prekey is served at most once.
CREATE TABLE e2ee_one_time_prekeys (
    device_id  UUID        NOT NULL REFERENCES devices(id),
    key_id     BIGINT      NOT NULL CHECK (key_id BETWEEN 0 AND 4294967295),
    public_key BYTEA       NOT NULL CHECK (length(public_key) = 32),
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (device_id, key_id)
);
-- Key ids are never reused per device, even after a key was claimed.
CREATE TABLE e2ee_one_time_prekey_ids (
    device_id UUID   NOT NULL REFERENCES devices(id),
    key_id    BIGINT NOT NULL,
    PRIMARY KEY (device_id, key_id)
);
