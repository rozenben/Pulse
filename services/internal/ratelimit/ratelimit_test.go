package ratelimit_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"pulse/services/internal/clock"
	"pulse/services/internal/problem"
	"pulse/services/internal/ratelimit"
	"pulse/services/internal/testenv"
)

func prefix() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return "t" + hex.EncodeToString(b) + ":"
}

func TestBucketDeterministic(t *testing.T) {
	rdb := testenv.Redis(t)
	clk := clock.NewManual(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	l := ratelimit.New(rdb, clk, prefix())
	ctx := context.Background()
	lim := ratelimit.ChallengeIssuance // 120 / min, 2 per second

	for i := 0; i < 24; i++ {
		d, err := l.Allow(ctx, lim, "cred_a", 5)
		if err != nil || !d.Allowed {
			t.Fatalf("request %d: %+v %v", i, d, err)
		}
	}
	d, err := l.Allow(ctx, lim, "cred_a", 1)
	if err != nil || d.Allowed || d.RetryAfter != 500*time.Millisecond {
		t.Fatalf("121st token must be refused with 500ms retry: %+v %v", d, err)
	}
	// Another subject has its own bucket.
	if d, _ := l.Allow(ctx, lim, "cred_b", 5); !d.Allowed {
		t.Fatal("independent subject refused")
	}
	// Refill is continuous: 1 s gives 2 tokens.
	clk.Advance(time.Second)
	if d, _ := l.Allow(ctx, lim, "cred_a", 2); !d.Allowed {
		t.Fatal("refilled tokens refused")
	}
	if d, _ := l.Allow(ctx, lim, "cred_a", 1); d.Allowed {
		t.Fatal("over-admitted after refill")
	}
	// A cost above capacity is never admitted.
	if d, _ := l.Allow(ctx, lim, "cred_c", 121); d.Allowed {
		t.Fatal("cost above capacity admitted")
	}
	clk.Advance(time.Minute)
	if d, _ := l.Allow(ctx, lim, "cred_a", 120); !d.Allowed {
		t.Fatal("full bucket refused after a window")
	}
}

func TestCheckProblems(t *testing.T) {
	rdb := testenv.Redis(t)
	clk := clock.NewManual(time.Now())
	l := ratelimit.New(rdb, clk, prefix())
	lim := ratelimit.Limit{Name: "x", Capacity: 1, Window: time.Minute}
	ctx := context.Background()
	if err := l.Check(ctx, lim, "s", 1); err != nil {
		t.Fatal(err)
	}
	err := l.Check(ctx, lim, "s", 1)
	p, ok := problem.As(err)
	if !ok || p.Code != problem.RateLimited || p.RetryAfter < time.Second {
		t.Fatalf("want RATE_LIMITED with Retry-After, got %v", err)
	}
	// Fail closed when Redis is unreachable.
	dead := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", DialTimeout: 200 * time.Millisecond, MaxRetries: -1})
	defer dead.Close()
	err = ratelimit.New(dead, clk, "").Check(ctx, lim, "s", 1)
	if p, ok := problem.As(err); !ok || p.Code != problem.BAVUnavailable {
		t.Fatalf("want BAV_UNAVAILABLE, got %v", err)
	}
}

func TestScaled(t *testing.T) {
	if got := ratelimit.MessageSend.Scaled(0.25).Capacity; got != 15 {
		t.Fatalf("25%% of 60 = %d", got)
	}
	if got := (ratelimit.Limit{Name: "a", Capacity: 2, Window: time.Second}).Scaled(0.25).Capacity; got != 1 {
		t.Fatalf("floor at 1, got %d", got)
	}
}

func TestForAccountScalesNewAccounts(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if got := ratelimit.ForAccount(ratelimit.MessageSend, now.Add(-time.Hour), now).Capacity; got != 15 {
		t.Fatalf("new account MESSAGE_SEND capacity %d, want 15", got)
	}
	if got := ratelimit.ForAccount(ratelimit.MessageSend, now.Add(-8*24*time.Hour), now).Capacity; got != 60 {
		t.Fatalf("old account MESSAGE_SEND capacity %d, want 60", got)
	}
	if got := ratelimit.ForAccount(ratelimit.CallPlaceMinute, now, now).Capacity; got != 2 {
		t.Fatalf("new account CALL_PLACE:m capacity %d, want 2", got)
	}
}
