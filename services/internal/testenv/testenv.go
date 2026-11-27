// Package testenv is the shared integration-test harness: it connects to the
// dev Postgres and Redis started by scripts/dev-up.sh, using the *test*
// database and Redis DB 1 so tests never touch dev data.
//
// When PULSE_REQUIRE_INFRA=1 (set by `make test`), missing infrastructure is
// a test failure; otherwise integration tests are skipped.
package testenv

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"pulse/services/internal/config"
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
