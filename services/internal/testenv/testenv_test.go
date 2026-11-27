package testenv

import (
	"context"
	"testing"
)

func TestPostgresSelect1(t *testing.T) {
	pool := Postgres(t)
	var one int
	if err := pool.QueryRow(context.Background(), "SELECT 1").Scan(&one); err != nil || one != 1 {
		t.Fatalf("SELECT 1: %v %d", err, one)
	}
	var ver int
	if err := pool.QueryRow(context.Background(),
		"SELECT current_setting('server_version_num')::int").Scan(&ver); err != nil {
		t.Fatal(err)
	}
	if ver/10000 != 16 {
		t.Fatalf("expected PostgreSQL 16, got %d", ver)
	}
}

func TestRedisPingAndGetDel(t *testing.T) {
	r := Redis(t)
	ctx := context.Background()
	if err := r.Set(ctx, "testenv:probe", "v", 0).Err(); err != nil {
		t.Fatal(err)
	}
	// GETDEL (Redis >= 6.2) is required for single-use challenges (INV-5).
	v, err := r.GetDel(ctx, "testenv:probe").Result()
	if err != nil || v != "v" {
		t.Fatalf("GETDEL: %v %q", err, v)
	}
	if _, err := r.GetDel(ctx, "testenv:probe").Result(); err == nil {
		t.Fatal("second GETDEL must miss")
	}
}
