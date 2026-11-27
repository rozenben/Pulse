package migrations_test

import (
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"pulse/services/internal/ids"
)

func pgCode(err error) string {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		return pe.Code
	}
	return ""
}

func wantCode(t *testing.T, err error, codes ...string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected SQLSTATE %v, got success", codes)
	}
	got := pgCode(err)
	for _, c := range codes {
		if got == c {
			return
		}
	}
	t.Fatalf("expected SQLSTATE %v, got %q (%v)", codes, got, err)
}

// socialAssertion seeds a verified action_assertions row of actionType for
// r.user with content hash h and returns its assertion_id.
func (f *fixture) socialAssertion(r assertionRow, actionType string, h []byte) ids.UUID {
	f.t.Helper()
	now := time.Now()
	aid := ids.NewV7(now)
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO action_assertions
		(assertion_id, batch_index, batch_size, user_id, device_id, credential_id, challenge_id,
		 action_type, is_mgmt, target_type, target_id, content_hash, payload_hash, signed_payload,
		 format, client_action_id, client_ts, signature, uv_verified, seq, verified_at, bav_receipt_sig)
		VALUES ($1,0,1,$2,$3,$4,$5,$6,false,'post','pst_x',$7,$7,'\x7b7d',
		        'pulse-native-v1',$8,1,'\x30',true,1,now(),'\x01')`,
		aid, r.user, r.dev, r.credn, ids.NewV7(now), actionType, h, ids.NewV7(now)); err != nil {
		f.t.Fatalf("seed %s assertion: %v", actionType, err)
	}
	return aid
}

func (f *fixture) insertPost(id, author ids.UUID, h []byte, aid *ids.UUID) error {
	_, err := f.pool.Exec(f.ctx, `INSERT INTO posts (id, author_id, container_type, container_id, visibility,
		body, content_hash, assertion_id, created_at) VALUES ($1,$2,'PROFILE',$2,'PUBLIC','hi',$3,$4,now())`,
		id, author, h, aid)
	return err
}

func TestSocialRowsRequireAssertion(t *testing.T) {
	f := newFixture(t)
	r := f.newRow("action_assertions")
	h := sha256.Sum256([]byte("post"))
	pid := ids.NewV7(time.Now())

	// NULL assertion_id: rejected by the schema (trigger or NOT NULL).
	wantCode(t, f.insertPost(pid, r.user, h[:], nil), "23502", "23514")
	// An assertion id with no evidence row is rejected.
	ghost := ids.NewV7(time.Now())
	wantCode(t, f.insertPost(pid, r.user, h[:], &ghost), "23514")
	// An assertion of the wrong type is rejected.
	wrong := f.socialAssertion(r, "COMMENT_CREATE", h[:])
	wantCode(t, f.insertPost(pid, r.user, h[:], &wrong), "23514")
	// A content hash that differs from the signed one is rejected.
	aid := f.socialAssertion(r, "POST_CREATE", h[:])
	other := sha256.Sum256([]byte("other"))
	wantCode(t, f.insertPost(pid, r.user, other[:], &aid), "23514")

	if err := f.insertPost(pid, r.user, h[:], &aid); err != nil {
		t.Fatalf("valid post: %v", err)
	}
	// Reusing the assertion for a second post fails UNIQUE.
	wantCode(t, f.insertPost(ids.NewV7(time.Now()), r.user, h[:], &aid), "23505")

	// post_revisions: NULL, then valid, then duplicate assertion.
	_, err := f.pool.Exec(f.ctx, `INSERT INTO post_revisions (post_id, revision, body, media, visibility,
		content_hash, assertion_id, created_at) VALUES ($1,1,'hi','[]','PUBLIC',$2,NULL,now())`, pid, h[:])
	wantCode(t, err, "23502", "23514")
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO post_revisions (post_id, revision, body, media, visibility,
		content_hash, assertion_id, created_at) VALUES ($1,1,'hi','[]','PUBLIC',$2,$3,now())`, pid, h[:], aid); err != nil {
		t.Fatalf("revision 1: %v", err)
	}
	editH := sha256.Sum256([]byte("edit"))
	editAid := f.socialAssertion(r, "POST_EDIT", editH[:])
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO post_revisions (post_id, revision, body, media, visibility,
		content_hash, assertion_id, created_at) VALUES ($1,2,'x','[]','PUBLIC',$2,$3,now())`, pid, editH[:], editAid); err != nil {
		t.Fatalf("revision 2: %v", err)
	}
	// Same POST_EDIT assertion and hash for a third revision: only UNIQUE(assertion_id) can stop it.
	_, err = f.pool.Exec(f.ctx, `INSERT INTO post_revisions (post_id, revision, body, media, visibility,
		content_hash, assertion_id, created_at) VALUES ($1,3,'x','[]','PUBLIC',$2,$3,now())`, pid, editH[:], editAid)
	wantCode(t, err, "23505")

	// A content change on posts without a new revision is rejected.
	_, err = f.pool.Exec(f.ctx, `UPDATE posts SET body = 'tampered' WHERE id = $1`, pid)
	wantCode(t, err, "23514")
	// Soft delete is allowed without an assertion.
	if _, err := f.pool.Exec(f.ctx, `UPDATE posts SET deleted_at = now() WHERE id = $1`, pid); err != nil {
		t.Fatalf("soft delete: %v", err)
	}
	if _, err := f.pool.Exec(f.ctx, `UPDATE posts SET deleted_at = NULL WHERE id = $1`, pid); err != nil {
		t.Fatalf("restore: %v", err)
	}

	// comments: NULL, valid, duplicate.
	ch := sha256.Sum256([]byte("comment"))
	insertComment := func(aid *ids.UUID) error {
		_, err := f.pool.Exec(f.ctx, `INSERT INTO comments (id, post_id, author_id, body, content_hash,
			assertion_id, created_at) VALUES ($1,$2,$3,'c',$4,$5,now())`, ids.NewV7(time.Now()), pid, r.user, ch[:], aid)
		return err
	}
	wantCode(t, insertComment(nil), "23502", "23514")
	caid := f.socialAssertion(r, "COMMENT_CREATE", ch[:])
	if err := insertComment(&caid); err != nil {
		t.Fatalf("valid comment: %v", err)
	}
	wantCode(t, insertComment(&caid), "23505")
	// A POST_CREATE assertion cannot back a comment.
	pcaid := f.socialAssertion(r, "POST_CREATE", ch[:])
	wantCode(t, insertComment(&pcaid), "23514")
}

func TestSocialRoleGrants(t *testing.T) {
	f := newFixture(t)
	r := f.newRow("action_assertions")
	h := sha256.Sum256([]byte("post"))
	aid := f.socialAssertion(r, "POST_CREATE", h[:])

	inRole := func(role, sql string, args ...any) error {
		tx, err := f.pool.Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(f.ctx)
		if _, err := tx.Exec(f.ctx, "SET LOCAL ROLE "+role); err != nil {
			t.Fatal(err)
		}
		_, err = tx.Exec(f.ctx, sql, args...)
		return err
	}
	insPost := `INSERT INTO posts (id, author_id, container_type, container_id, visibility,
		body, content_hash, assertion_id, created_at) VALUES ($1,$2,'PROFILE',$2,'PUBLIC','hi',$3,$4,now())`
	// The graph service cannot write content tables.
	wantCode(t, inRole("pulse_graph", insPost, ids.NewV7(time.Now()), r.user, h[:], aid), "42501")
	// The social service can.
	if err := inRole("pulse_social", insPost, ids.NewV7(time.Now()), r.user, h[:], aid); err != nil {
		t.Fatalf("pulse_social insert post: %v", err)
	}
	other := f.user()
	insBlock := `INSERT INTO blocks (blocker_id, blocked_id) VALUES ($1, $2)`
	// The social service cannot write graph tables, nor forge evidence.
	wantCode(t, inRole("pulse_social", insBlock, r.user, other), "42501")
	wantCode(t, inRole("pulse_social", `DELETE FROM action_assertions`), "42501")
	if err := inRole("pulse_graph", insBlock, r.user, other); err != nil {
		t.Fatalf("pulse_graph insert block: %v", err)
	}
}
