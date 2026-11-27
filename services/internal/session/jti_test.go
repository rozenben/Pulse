package session_test

import (
	"context"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"pulse/services/internal/ids"
	"pulse/services/internal/session"
	"pulse/services/internal/testenv"
)

func TestRedisJTICacheDetectsReplay(t *testing.T) {
	rdb := testenv.Redis(t)
	c := session.NewRedisJTICache(rdb, session.NewMemoryJTICache(time.Now))
	ctx := context.Background()
	jkt, jti := "thumb-"+ids.NewV7(time.Now()).String(), ids.NewV7(time.Now()).String()
	if seen, err := c.Seen(ctx, jkt, jti); err != nil || seen {
		t.Fatalf("first: seen=%v err=%v", seen, err)
	}
	// A second process (fresh local cache) still sees the replay via Redis.
	c2 := session.NewRedisJTICache(rdb, session.NewMemoryJTICache(time.Now))
	if seen, _ := c2.Seen(ctx, jkt, jti); !seen {
		t.Fatal("replay across processes not detected")
	}
}

func TestRedisJTICacheFallsBackWhenRedisDown(t *testing.T) {
	// Unreachable Redis: proofs still verify (reads continue, INV-2) and the
	// in-process cache still catches replays.
	dead := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", DialTimeout: 200 * time.Millisecond, MaxRetries: -1})
	defer dead.Close()
	c := session.NewRedisJTICache(dead, session.NewMemoryJTICache(time.Now))
	ctx := context.Background()
	if seen, err := c.Seen(ctx, "k", "j1"); err != nil || seen {
		t.Fatalf("first: seen=%v err=%v", seen, err)
	}
	if seen, _ := c.Seen(ctx, "k", "j1"); !seen {
		t.Fatal("local fallback missed replay")
	}
}
