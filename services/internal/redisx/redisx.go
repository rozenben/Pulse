// Package redisx opens Redis clients and holds small helpers shared by the
// services (key naming, availability classification).
package redisx

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

// Open parses a redis:// URL, connects and pings.
func Open(ctx context.Context, url string) (*redis.Client, error) {
	if url == "" {
		return nil, errors.New("redisx: empty Redis URL")
	}
	opt, err := redis.ParseURL(url)
	if err != nil {
		return nil, fmt.Errorf("redisx: parse url: %w", err)
	}
	// Fail fast: callers on the write path must fail closed quickly (INV-2).
	opt.DialTimeout = 2 * time.Second
	opt.ReadTimeout = 2 * time.Second
	opt.WriteTimeout = 2 * time.Second
	cl := redis.NewClient(opt)
	pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := cl.Ping(pctx).Err(); err != nil {
		_ = cl.Close()
		return nil, fmt.Errorf("redisx: ping: %w", err)
	}
	return cl, nil
}

// Key joins parts with ':' (e.g. Key("chal", id) == "chal:<id>").
func Key(parts ...string) string { return strings.Join(parts, ":") }

// IsMiss reports a redis.Nil (key absent) result.
func IsMiss(err error) bool { return errors.Is(err, redis.Nil) }

// IsUnavailable reports an error meaning Redis could not be reached or did
// not answer (as opposed to a logical miss). Write paths map it to
// 503 BAV_UNAVAILABLE.
func IsUnavailable(err error) bool {
	if err == nil || IsMiss(err) {
		return false
	}
	if errors.Is(err, redis.ErrClosed) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	if errors.As(err, &ne) {
		return true
	}
	var oe *net.OpError
	return errors.As(err, &oe) || strings.Contains(err.Error(), "connection refused")
}
