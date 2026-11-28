package migrations_test

import (
	"testing"
	"time"

	"pulse/services/internal/db"
	"pulse/services/internal/ids"
)

// assertionRow describes one evidence row; zero values are filled by insert.
type assertionRow struct {
	table            string // action_assertions | message_assertions
	assertionID      ids.UUID
	batchIndex       int
	batchSize        int
	challengeID      ids.UUID
	clientActionID   ids.UUID
	receipt          []byte
	uv               bool
	user, dev, credn ids.UUID
}

func (f *fixture) liveCred(user, dev ids.UUID) ids.UUID {
	f.t.Helper()
	c := ids.NewV7(time.Now())
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO credentials
		(id, user_id, device_id, kind, public_key_cose, key_security_level, biometric_bound,
		 attestation_format, attestation_verified, status, role)
		VALUES ($1, $2, $3, 'ANDROID_KEYSTORE', '\x04', 'TEE', true, 'android-key', true, 'PROBATION', 'PRIMARY')`,
		c, user, dev); err != nil {
		f.t.Fatal(err)
	}
	return c
}

func (f *fixture) newRow(table string) assertionRow {
	u := f.user()
	d := f.device(u)
	now := time.Now()
	return assertionRow{table: table, assertionID: ids.NewV7(now), batchSize: 1,
		challengeID: ids.NewV7(now), clientActionID: ids.NewV7(now),
		receipt: []byte{1}, uv: true, user: u, dev: d, credn: f.liveCred(u, d)}
}

func (f *fixture) insertAssertion(r assertionRow) error {
	h := make([]byte, 32)
	var err error
	if r.table == "message_assertions" {
		_, err = f.pool.Exec(f.ctx, `INSERT INTO message_assertions
			(assertion_id, batch_index, batch_size, user_id, device_id, credential_id, challenge_id,
			 action_type, target_type, target_id, content_hash, payload_hash, signed_payload, format,
			 client_action_id, client_ts, signature, uv_verified, seq, verified_at, bav_receipt_sig)
			VALUES ($1,$2,$3,$4,$5,$6,$7,'MESSAGE_SEND','conversation','cnv_x',$8,$8,'\x7b7d',
			        'pulse-native-v1',$9,1,'\x30',$10,1,now(),$11)`,
			r.assertionID, r.batchIndex, r.batchSize, r.user, r.dev, r.credn, r.challengeID, h,
			r.clientActionID, r.uv, r.receipt)
	} else {
		_, err = f.pool.Exec(f.ctx, `INSERT INTO action_assertions
			(assertion_id, batch_index, batch_size, user_id, device_id, credential_id, challenge_id,
			 action_type, is_mgmt, target_type, target_id, content_hash, payload_hash, signed_payload,
			 format, client_action_id, client_ts, signature, uv_verified, seq, verified_at, bav_receipt_sig)
			VALUES ($1,$2,$3,$4,$5,$6,$7,'CALL_PLACE',false,'conversation','cnv_x',$8,$8,'\x7b7d',
			        'pulse-native-v1',$9,1,'\x30',$10,1,now(),$11)`,
			r.assertionID, r.batchIndex, r.batchSize, r.user, r.dev, r.credn, r.challengeID, h,
			r.clientActionID, r.uv, r.receipt)
	}
	return err
}

func TestAssertionSingleUseConstraints(t *testing.T) {
	f := newFixture(t)
	for _, table := range []string{"action_assertions", "message_assertions"} {
		base := f.newRow(table)
		if err := f.insertAssertion(base); err != nil {
			t.Fatalf("%s: valid row refused: %v", table, err)
		}
		// INV-5: a challenge is used by one assertion only.
		dup := base
		dup.assertionID, dup.clientActionID = ids.NewV7(time.Now()), ids.NewV7(time.Now())
		if err := f.insertAssertion(dup); !db.IsUniqueViolation(err) ||
			db.ConstraintName(err) != table+"_challenge_id_batch_index_key" {
			t.Errorf("%s: duplicate challenge_id: %v (%s)", table, err, db.ConstraintName(err))
		}
		// INV-10: one assertion per (user, client_action_id).
		dup = base
		dup.assertionID, dup.challengeID = ids.NewV7(time.Now()), ids.NewV7(time.Now())
		if err := f.insertAssertion(dup); !db.IsUniqueViolation(err) ||
			db.ConstraintName(err) != table+"_user_id_client_action_id_batch_index_key" {
			t.Errorf("%s: duplicate client_action_id: %v (%s)", table, err, db.ConstraintName(err))
		}
		// Same (assertion_id, batch_index) twice.
		dup = base
		dup.challengeID, dup.clientActionID = ids.NewV7(time.Now()), ids.NewV7(time.Now())
		if err := f.insertAssertion(dup); !db.IsUniqueViolation(err) {
			t.Errorf("%s: duplicate primary key: %v", table, err)
		}
		// INV-42: every stored assertion carries a receipt.
		bad := f.newRow(table)
		bad.receipt = nil
		if err := f.insertAssertion(bad); db.SQLState(err) != "23502" {
			t.Errorf("%s: NULL bav_receipt_sig: %v", table, err)
		}
		// ASK-signed rows are always user-verified.
		bad = f.newRow(table)
		bad.uv = false
		if err := f.insertAssertion(bad); !db.IsCheckViolation(err) {
			t.Errorf("%s: uv_verified = false: %v", table, err)
		}
		// batch_index must be inside the batch.
		bad = f.newRow(table)
		bad.batchIndex = 1
		if err := f.insertAssertion(bad); !db.IsCheckViolation(err) {
			t.Errorf("%s: batch_index >= batch_size: %v", table, err)
		}
	}
}

func TestAssertionRowsImmutable(t *testing.T) {
	f := newFixture(t)
	for _, table := range []string{"action_assertions", "message_assertions"} {
		r := f.newRow(table)
		if err := f.insertAssertion(r); err != nil {
			t.Fatal(err)
		}
		for _, set := range []string{
			`content_hash = decode(repeat('ff', 32), 'hex')`,
			`signature = '\x00'`,
			`bav_receipt_sig = '\x00'`,
			`user_id = user_id, target_id = 'pst_other'`,
		} {
			if _, err := f.pool.Exec(f.ctx, `UPDATE `+table+` SET `+set+` WHERE assertion_id = $1`,
				r.assertionID); err == nil {
				t.Errorf("%s: UPDATE SET %s allowed", table, set)
			}
		}
		// resource_id back-fill is allowed once, then frozen.
		if _, err := f.pool.Exec(f.ctx, `UPDATE `+table+` SET resource_id = 'cmt_1' WHERE assertion_id = $1`,
			r.assertionID); err != nil {
			t.Fatalf("%s: resource_id back-fill refused: %v", table, err)
		}
		if _, err := f.pool.Exec(f.ctx, `UPDATE `+table+` SET resource_id = 'cmt_2' WHERE assertion_id = $1`,
			r.assertionID); err == nil {
			t.Errorf("%s: resource_id rewritten", table)
		}
	}
}

func TestConsumedChallengeAndIdempotencyKeys(t *testing.T) {
	f := newFixture(t)
	now := time.Now()
	ch, u, cai := ids.NewV7(now), ids.NewV7(now), ids.NewV7(now)
	h := make([]byte, 32)
	consume := func() error {
		_, err := f.pool.Exec(f.ctx, `INSERT INTO consumed_challenges
			(challenge_id, assertion_id, user_id, credential_id, action_type, digest, result, consumed_at)
			VALUES ($1,$2,$3,$4,'CALL_PLACE',$5,'{}',now())`, ch, ids.NewV7(time.Now()), u, ids.NewV7(time.Now()), h)
		return err
	}
	if err := consume(); err != nil {
		t.Fatal(err)
	}
	if err := consume(); !db.IsUniqueViolation(err) || db.ConstraintName(err) != "consumed_challenges_pkey" {
		t.Fatalf("challenge consumed twice: %v", err)
	}
	idem := func() error {
		_, err := f.pool.Exec(f.ctx, `INSERT INTO assertion_idempotency
			(user_id, client_action_id, assertion_id, digest, created_at) VALUES ($1,$2,$3,$4,now())`,
			u, cai, ids.NewV7(time.Now()), h)
		return err
	}
	if err := idem(); err != nil {
		t.Fatal(err)
	}
	if err := idem(); !db.IsUniqueViolation(err) || db.ConstraintName(err) != "assertion_idempotency_pkey" {
		t.Fatalf("client_action_id recorded twice: %v", err)
	}
}
