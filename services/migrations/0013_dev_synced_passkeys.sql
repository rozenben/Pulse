-- Synced (backup-eligible) passkeys stay refused, except on WebAuthn credentials
-- the BAV labelled DEV_TEST_ATTESTED: those exist only in dev/test, where a
-- reviewer enrolls a laptop whose platform creates synced passkeys by default
-- (PULSE_WEBAUTHN_DEV_ALLOW_SYNCED). The BAV refuses DEV_TEST_ATTESTED
-- credentials outside dev/test, so production behaviour is unchanged.
ALTER TABLE credentials DROP CONSTRAINT credentials_attested_not_synced;
ALTER TABLE credentials ADD CONSTRAINT credentials_attested_not_synced CHECK (
    attestation_verified
    AND (NOT backup_eligible
         OR (kind = 'WEBAUTHN' AND coalesce(attestation_strength, '') = 'DEV_TEST_ATTESTED'))
);
