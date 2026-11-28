package migrations_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"pulse/services/internal/db"
	"pulse/services/internal/ids"
	"pulse/services/internal/testenv"
)

type fixture struct {
	t    *testing.T
	pool *pgxpool.Pool
	ctx  context.Context
}

func newFixture(t *testing.T) *fixture {
	return &fixture{t: t, pool: testenv.FreshDB(t, true), ctx: context.Background()}
}

func (f *fixture) user() ids.UUID {
	f.t.Helper()
	u := ids.NewV7(time.Now())
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO users (id, handle, display_name) VALUES ($1, $2, 'x')`,
		u, "h"+u.String()[24:]); err != nil {
		f.t.Fatalf("insert user: %v", err)
	}
	return u
}

func (f *fixture) device(user ids.UUID) ids.UUID {
	f.t.Helper()
	d := ids.NewV7(time.Now())
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO devices (id, user_id, platform, e2ee_identity_key, e2ee_key_cross_sig)
		VALUES ($1, $2, 'ANDROID', '\x01', '\x02')`, d, user); err != nil {
		f.t.Fatalf("insert device: %v", err)
	}
	return d
}

type cred struct {
	verified, backup bool
	status, role     string
}

func (f *fixture) cred(user, dev ids.UUID, c cred) error {
	_, err := f.pool.Exec(f.ctx, `INSERT INTO credentials
		(id, user_id, device_id, kind, public_key_cose, key_security_level, biometric_bound,
		 attestation_format, attestation_verified, backup_eligible, status, role, attestation_strength)
		VALUES ($1, $2, $3, 'ANDROID_KEYSTORE', '\x04', 'TEE', true, 'android-key', $4, $5, $6, $7, 'DEV_TEST_ATTESTED')`,
		ids.NewV7(time.Now()), user, dev, c.verified, c.backup, c.status, c.role)
	return err
}

func TestCredentialAttestationCheck(t *testing.T) {
	f := newFixture(t)
	u := f.user()
	d := f.device(u)
	for _, c := range []cred{
		{verified: false, backup: false, status: "PENDING", role: "LINKED"},
		{verified: true, backup: true, status: "PENDING", role: "LINKED"},
		{verified: false, backup: true, status: "PENDING", role: "LINKED"},
	} {
		err := f.cred(u, d, c)
		if !db.IsCheckViolation(err) || db.ConstraintName(err) != "credentials_attested_not_synced" {
			t.Errorf("%+v: expected CHECK violation, got %v", c, err)
		}
	}
	if err := f.cred(u, d, cred{verified: true, status: "PENDING", role: "LINKED"}); err != nil {
		t.Fatalf("valid credential refused: %v", err)
	}
}

// A synced (backup-eligible) key is allowed only for a dev-attested WebAuthn
// credential (reviewers' laptops, PULSE_WEBAUTHN_DEV_ALLOW_SYNCED); a synced
// WebAuthn key with production-grade attestation is still refused.
func TestCredentialSyncedOnlyForDevWebAuthn(t *testing.T) {
	f := newFixture(t)
	u := f.user()
	ins := func(strength string) error {
		_, err := f.pool.Exec(f.ctx, `INSERT INTO credentials
			(id, user_id, device_id, kind, public_key_cose, key_security_level, biometric_bound,
			 attestation_format, attestation_verified, backup_eligible, status, role, attestation_strength,
			 webauthn_cred_id)
			VALUES ($1, $2, $3, 'WEBAUTHN', '\x04', 'PLATFORM_AUTHENTICATOR', false, 'webauthn-none', true, true,
			        'PENDING', 'LINKED', $4, decode(md5(random()::text), 'hex'))`,
			ids.NewV7(time.Now()), u, f.device(u), strength)
		return err
	}
	if err := ins("DEV_TEST_ATTESTED"); err != nil {
		t.Fatalf("dev-attested synced WebAuthn credential refused: %v", err)
	}
	if err := ins("WEBAUTHN_ATTESTED"); !db.IsCheckViolation(err) || db.ConstraintName(err) != "credentials_attested_not_synced" {
		t.Fatalf("production-attested synced credential: expected CHECK violation, got %v", err)
	}
}

func TestCredentialStatusDefaultsAndDomain(t *testing.T) {
	f := newFixture(t)
	u := f.user()
	d := f.device(u)
	var status, role string
	err := f.pool.QueryRow(f.ctx, `INSERT INTO credentials
		(id, user_id, device_id, kind, public_key_cose, key_security_level, biometric_bound,
		 attestation_format, attestation_verified)
		VALUES ($1, $2, $3, 'IOS_SECURE_ENCLAVE', '\x04', 'SECURE_ENCLAVE', true, 'apple-appattest', true)
		RETURNING status, role`, ids.NewV7(time.Now()), u, d).Scan(&status, &role)
	if err != nil || status != "PENDING" || role != "LINKED" {
		t.Fatalf("defaults: %s %s %v", status, role, err)
	}
	for _, s := range []string{"QUARANTINED", "SUSPENDED", "active"} {
		if err := f.cred(u, d, cred{verified: true, status: s, role: "LINKED"}); !db.IsCheckViolation(err) {
			t.Errorf("status %q accepted: %v", s, err)
		}
	}
	if err := f.cred(u, d, cred{verified: true, status: "PENDING", role: "COMPANION"}); !db.IsCheckViolation(err) {
		t.Errorf("role COMPANION accepted: %v", err)
	}
	if err := f.cred(u, d, cred{verified: true, status: "HOLD", role: "LINKED"}); !db.IsCheckViolation(err) {
		t.Errorf("HOLD without hold_until accepted: %v", err)
	}
}

func TestOnePrimaryPerUser(t *testing.T) {
	f := newFixture(t)
	u := f.user()
	d1, d2 := f.device(u), f.device(u)
	if err := f.cred(u, d1, cred{verified: true, status: "ACTIVE", role: "PRIMARY"}); err != nil {
		t.Fatal(err)
	}
	for _, st := range []string{"ACTIVE", "PROBATION", "FROZEN"} {
		err := f.cred(u, d2, cred{verified: true, status: st, role: "PRIMARY"})
		if !db.IsUniqueViolation(err) || db.ConstraintName(err) != "credentials_one_primary_per_user" {
			t.Errorf("second live primary (%s): %v", st, err)
		}
	}
	// A PENDING primary candidate is allowed (it is not live yet).
	if err := f.cred(u, d2, cred{verified: true, status: "PENDING", role: "PRIMARY"}); err != nil {
		t.Fatalf("pending primary candidate refused: %v", err)
	}
	// Another user may have its own primary.
	u2 := f.user()
	if err := f.cred(u2, f.device(u2), cred{verified: true, status: "ACTIVE", role: "PRIMARY"}); err != nil {
		t.Fatal(err)
	}
}

func TestOneLiveCredentialPerDevice(t *testing.T) {
	f := newFixture(t)
	u := f.user()
	d := f.device(u)
	if err := f.cred(u, d, cred{verified: true, status: "PROBATION", role: "LINKED"}); err != nil {
		t.Fatal(err)
	}
	err := f.cred(u, d, cred{verified: true, status: "ACTIVE", role: "LINKED"})
	if !db.IsUniqueViolation(err) || db.ConstraintName(err) != "credentials_one_live_per_device" {
		t.Fatalf("second live credential on device: %v", err)
	}
	// Dead/not-yet-live credentials do not count.
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO credentials
		(id, user_id, device_id, kind, public_key_cose, key_security_level, biometric_bound,
		 attestation_format, attestation_verified, status, revoked_at)
		VALUES ($1, $2, $3, 'ANDROID_KEYSTORE', '\x04', 'TEE', true, 'android-key', true, 'REVOKED', now())`,
		ids.NewV7(time.Now()), u, d); err != nil {
		t.Fatalf("revoked row refused: %v", err)
	}
	if err := f.cred(u, d, cred{verified: true, status: "INVALIDATED", role: "LINKED"}); err != nil {
		t.Fatalf("invalidated row refused: %v", err)
	}
}

func TestDeviceLedgerAppendOnlyAndSigned(t *testing.T) {
	f := newFixture(t)
	u := f.user()
	d := f.device(u)
	c := ids.NewV7(time.Now())
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO credentials
		(id, user_id, device_id, kind, public_key_cose, key_security_level, biometric_bound,
		 attestation_format, attestation_verified, status, role)
		VALUES ($1, $2, $3, 'ANDROID_KEYSTORE', '\x04', 'TEE', true, 'android-key', true, 'PROBATION', 'PRIMARY')`,
		c, u, d); err != nil {
		t.Fatal(err)
	}
	h := make([]byte, 32)
	ins := func(seq int, event string, signer any, sig any, entry byte) error {
		e := make([]byte, 32)
		e[0] = entry
		_, err := f.pool.Exec(f.ctx, `INSERT INTO device_ledger
			(user_id, seq, event, credential_id, role, prev_hash, entry_hash, signer_credential_id, signature, entry_body)
			VALUES ($1,$2,$3,$4,'PRIMARY',$5,$6,$7,$8,'\x7b7d')`, u, seq, event, c, h, e, signer, sig)
		return err
	}
	if err := ins(1, "ADD", nil, nil, 1); !db.IsCheckViolation(err) {
		t.Fatalf("unsigned ADD accepted: %v", err)
	}
	if err := ins(1, "ADD", c, []byte{1}, 1); err != nil {
		t.Fatal(err)
	}
	if err := ins(2, "REVOKE", nil, nil, 2); err != nil {
		t.Fatalf("server REVOKE refused: %v", err)
	}
	if _, err := f.pool.Exec(f.ctx, `UPDATE device_ledger SET event='PROMOTE' WHERE seq=1`); err == nil {
		t.Fatal("ledger UPDATE allowed")
	}
	if _, err := f.pool.Exec(f.ctx, `DELETE FROM device_ledger`); err == nil {
		t.Fatal("ledger DELETE allowed")
	}
}

func TestSessionFamilyShape(t *testing.T) {
	f := newFixture(t)
	u := f.user()
	jkt := "0123456789012345678901234567890123456789012"
	// A session-scope family must name a device.
	_, err := f.pool.Exec(f.ctx, `INSERT INTO session_families
		(id, scope, user_id, dpop_jkt, created_at, last_used_at, idle_timeout_s)
		VALUES ($1, 'session', $2, $3, now(), now(), 60)`, ids.NewV7(time.Now()), u, jkt)
	if !db.IsCheckViolation(err) {
		t.Fatalf("device-less session accepted: %v", err)
	}
}
