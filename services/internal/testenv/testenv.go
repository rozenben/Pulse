// Package testenv is the shared integration-test harness: it connects to the
// dev Postgres and Redis started by scripts/dev-up.sh, using the *test*
// database and Redis DB 1 so tests never touch dev data.
//
// When PULSE_REQUIRE_INFRA=1 (set by `make test`), missing infrastructure is
// a test failure; otherwise integration tests are skipped.
package testenv

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"pulse/services/internal/config"
	"pulse/services/internal/db"
	"pulse/services/migrations"
)

func unavailable(t testing.TB, format string, args ...any) {
	t.Helper()
	if os.Getenv("PULSE_REQUIRE_INFRA") == "1" {
		t.Fatalf(format, args...)
	}
	t.Skipf(format+" (run scripts/dev-up.sh)", args...)
}

// Config loads the dev/test configuration.
func Config(t testing.TB) config.Config {
	t.Helper()
	c, err := config.Load()
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	return c
}

// Postgres returns a pool on the test database, closed at test cleanup.
func Postgres(t testing.TB) *pgxpool.Pool {
	t.Helper()
	c := Config(t)
	if c.TestDatabaseURL == "" {
		unavailable(t, "PULSE_TEST_DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, c.TestDatabaseURL)
	if err != nil {
		unavailable(t, "postgres: %v", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		unavailable(t, "postgres ping: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// Redis returns a client on the test Redis DB, closed at test cleanup.
func Redis(t testing.TB) *redis.Client {
	t.Helper()
	c := Config(t)
	if c.TestRedisURL == "" {
		unavailable(t, "PULSE_TEST_REDIS_URL not set")
	}
	opt, err := redis.ParseURL(c.TestRedisURL)
	if err != nil {
		t.Fatalf("redis url: %v", err)
	}
	cl := redis.NewClient(opt)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := cl.Ping(ctx).Err(); err != nil {
		_ = cl.Close()
		unavailable(t, "redis ping: %v", err)
	}
	t.Cleanup(func() { _ = cl.Close() })
	return cl
}

// FreshDB creates an empty, uniquely named scratch database next to the test
// database, applies the embedded migrations, and drops it at cleanup. Use it
// when a test needs schema-level isolation from other packages running in
// parallel. Pass migrate=false to get an empty database.
func FreshDB(t testing.TB, migrate bool) *pgxpool.Pool {
	t.Helper()
	admin := Postgres(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var rnd [6]byte
	_, _ = rand.Read(rnd[:])
	name := fmt.Sprintf("pulse_t_%x", rnd)
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatalf("create scratch db: %v", err)
	}
	cfg := admin.Config().Copy()
	cfg.ConnConfig.Database = name
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("connect scratch db: %v", err)
	}
	t.Cleanup(func() {
		pool.Close()
		c, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_, _ = admin.Exec(c, "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
	})
	if migrate {
		if _, err := db.Migrate(ctx, pool, migrations.FS); err != nil {
			t.Fatalf("migrate: %v", err)
		}
	}
	return pool
}
