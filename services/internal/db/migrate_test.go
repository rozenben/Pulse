package db_test

import (
	"context"
	"strings"
	"testing"
	"testing/fstest"

	"pulse/services/internal/db"
	"pulse/services/internal/testenv"
	"pulse/services/migrations"
)

func TestMigrationsApplyCleanlyTwice(t *testing.T) {
	pool := testenv.FreshDB(t, false)
	ctx := context.Background()
	first, err := db.Migrate(ctx, pool, migrations.FS)
	if err != nil {
		t.Fatalf("first run: %v", err)
	}
	all, _ := db.Load(migrations.FS)
	if len(first) != len(all) || len(all) < 2 || first[0] != "0001_identity" {
		t.Fatalf("first run applied %v of %d", first, len(all))
	}
	second, err := db.Migrate(ctx, pool, migrations.FS)
	if err != nil {
		t.Fatalf("second run: %v", err)
	}
	if len(second) != 0 {
		t.Fatalf("second run re-applied %v", second)
	}
	var n int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM schema_migrations").Scan(&n); err != nil || n != len(all) {
		t.Fatalf("schema_migrations rows=%d err=%v", n, err)
	}
}

func TestModifiedMigrationRefused(t *testing.T) {
	pool := testenv.FreshDB(t, false)
	ctx := context.Background()
	fs1 := fstest.MapFS{"0001_a.sql": {Data: []byte("CREATE TABLE a (x int);")}}
	if _, err := db.Migrate(ctx, pool, fs1); err != nil {
		t.Fatal(err)
	}
	fs2 := fstest.MapFS{"0001_a.sql": {Data: []byte("CREATE TABLE a (x int, y int);")}}
	if _, err := db.Migrate(ctx, pool, fs2); err == nil || !strings.Contains(err.Error(), "modified") {
		t.Fatalf("expected modified-migration error, got %v", err)
	}
}

func TestFailedMigrationRollsBack(t *testing.T) {
	pool := testenv.FreshDB(t, false)
	ctx := context.Background()
	bad := fstest.MapFS{
		"0001_ok.sql":  {Data: []byte("CREATE TABLE ok1 (x int);")},
		"0002_bad.sql": {Data: []byte("CREATE TABLE half (x int); SELECT no_such_fn();")},
	}
	done, err := db.Migrate(ctx, pool, bad)
	if err == nil || len(done) != 1 {
		t.Fatalf("expected failure after 1 applied: %v %v", done, err)
	}
	var exists bool
	_ = pool.QueryRow(ctx, "SELECT to_regclass('half') IS NOT NULL").Scan(&exists)
	if exists {
		t.Fatal("partial migration was not rolled back")
	}
}

func TestDuplicateNumbersRejected(t *testing.T) {
	_, err := db.Load(fstest.MapFS{
		"0001_a.sql": {Data: []byte("")}, "0001_b.sql": {Data: []byte("")},
	})
	if err == nil {
		t.Fatal("duplicate migration numbers accepted")
	}
}
