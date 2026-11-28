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

// DESIGN Revision 3 removed the social feed: migration 0014 drops every
// social table and leaves only E2EE media blobs.
func TestSocialTablesDropped(t *testing.T) {
	f := newFixture(t)
	for _, tbl := range []string{"posts", "post_revisions", "comments", "reactions", "reaction_counts",
		"follows", "friendships", "pages", "social_groups", "social_group_members"} {
		var reg *string
		if err := f.pool.QueryRow(f.ctx, `SELECT to_regclass($1)::text`, "public."+tbl).Scan(&reg); err != nil {
			t.Fatal(err)
		}
		if reg != nil {
			t.Errorf("table %s still exists", tbl)
		}
	}
	for _, fn := range []string{"social_require_assertion", "reactions_guard", "posts_insert_guard", "comments_guard"} {
		var n int
		if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM pg_proc WHERE proname = $1`, fn).Scan(&n); err != nil || n != 0 {
			t.Errorf("function %s still exists (%d, %v)", fn, n, err)
		}
	}
	// Blocks stay (chat requests and grace depend on them).
	var reg *string
	if err := f.pool.QueryRow(f.ctx, `SELECT to_regclass('public.blocks')::text`).Scan(&reg); err != nil || reg == nil {
		t.Fatalf("blocks table missing: %v", err)
	}
}

func TestMediaBlobsAreE2EEOnly(t *testing.T) {
	f := newFixture(t)
	u := f.user()
	h := sha256.Sum256([]byte("blob"))
	ins := `INSERT INTO media_blobs (id, owner_id, kind, sha256, size_bytes, created_at, expires_at)
		VALUES ($1,$2,$3,$4,10,now(),$5)`
	exp := time.Now().Add(time.Hour)
	_, err := f.pool.Exec(f.ctx, ins, ids.NewV7(time.Now()), u, "PUBLIC", h[:], nil)
	wantCode(t, err, "23514", "23502")
	_, err = f.pool.Exec(f.ctx, ins, ids.NewV7(time.Now()), u, "PUBLIC", h[:], exp)
	wantCode(t, err, "23514")
	_, err = f.pool.Exec(f.ctx, ins, ids.NewV7(time.Now()), u, "E2EE", h[:], nil)
	wantCode(t, err, "23502")
	if _, err := f.pool.Exec(f.ctx, ins, ids.NewV7(time.Now()), u, "E2EE", h[:], exp); err != nil {
		t.Fatalf("E2EE blob: %v", err)
	}
}

func TestGraphRoleWritesBlocks(t *testing.T) {
	f := newFixture(t)
	a, b := f.user(), f.user()
	tx, err := f.pool.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(f.ctx)
	if _, err := tx.Exec(f.ctx, "SET LOCAL ROLE pulse_graph"); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(f.ctx, `INSERT INTO blocks (blocker_id, blocked_id) VALUES ($1, $2)`, a, b); err != nil {
		t.Fatalf("pulse_graph insert block: %v", err)
	}
	_, err = tx.Exec(f.ctx, `DELETE FROM action_assertions`)
	wantCode(t, err, "42501")
}
