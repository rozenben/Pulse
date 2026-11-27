// Package ratelimit implements Redis token buckets (DESIGN §14, digest §12).
//
// A bucket holds up to Capacity tokens and refills continuously at
// Capacity/Window. Each check atomically refills, then takes `cost` tokens
// if enough are available (a Lua script, so concurrent requests on several
// nodes never over-admit). Time comes from the injected clock, so tests are
// deterministic under clock.Manual.
//
// Failure policy: Check returns 503 BAV_UNAVAILABLE when Redis cannot be
// reached. Gated writes therefore fail closed (INV-2); read paths must not
// consult a limiter whose failure would block them.
package ratelimit

import (
	"context"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"

	"pulse/services/internal/clock"
	"pulse/services/internal/problem"
)

// Limit describes one bucket family.
type Limit struct {
	// Name namespaces the keys, e.g. "challenge" or "MESSAGE_SEND".
	Name string
	// Capacity is the burst size and the number of tokens per Window.
	Capacity int
	// Window is the time to refill a full bucket.
	Window time.Duration
}

// Well-known limits (digest §12).
var (
	// ChallengeIssuance: 120 challenges per minute per credential.
	ChallengeIssuance = Limit{Name: "challenge", Capacity: 120, Window: time.Minute}
	MessageSend       = Limit{Name: "MESSAGE_SEND", Capacity: 60, Window: time.Minute}
	ReactionSet       = Limit{Name: "REACTION_SET", Capacity: 120, Window: time.Minute}
	CommentCreate     = Limit{Name: "COMMENT_CREATE", Capacity: 20, Window: time.Minute}
	PostCreate        = Limit{Name: "POST_CREATE", Capacity: 30, Window: time.Hour}
	CallPlaceMinute   = Limit{Name: "CALL_PLACE:m", Capacity: 10, Window: time.Minute}
	CallPlaceHour     = Limit{Name: "CALL_PLACE:h", Capacity: 60, Window: time.Hour}
)

// Scaled returns l with its capacity scaled (e.g. 0.25 for new accounts and
// probation after flows B/C). The result never drops below 1.
func (l Limit) Scaled(f float64) Limit {
	c := int(math.Floor(float64(l.Capacity) * f))
	if c < 1 {
		c = 1
	}
	l.Capacity = c
	return l
}

// Decision is the outcome of one check.
type Decision struct {
	Allowed    bool
	Remaining  int
	RetryAfter time.Duration
}

// Limiter checks buckets in Redis.
type Limiter struct {
	rdb    *redis.Client
	clk    clock.Clock
	prefix string
}

// New returns a Limiter. prefix namespaces keys (tests use a unique one).
func New(rdb *redis.Client, clk clock.Clock, prefix string) *Limiter {
	if clk == nil {
		clk = clock.Real{}
	}
	return &Limiter{rdb: rdb, clk: clk, prefix: prefix}
}

// script: KEYS[1] bucket; ARGV capacity, refill per ms, now ms, cost, ttl ms.
// Returns {allowed (0/1), remaining tokens (floored), retry_after_ms}.
var bucket = redis.NewScript(`
local cap = tonumber(ARGV[1])
local rate = tonumber(ARGV[2])
local now = tonumber(ARGV[3])
local cost = tonumber(ARGV[4])
local ttl = tonumber(ARGV[5])
local s = redis.call('HMGET', KEYS[1], 't', 'ts')
local tokens = tonumber(s[1])
local ts = tonumber(s[2])
if tokens == nil or ts == nil then
  tokens = cap
  ts = now
end
if now > ts then
  tokens = math.min(cap, tokens + (now - ts) * rate)
  ts = now
end
local allowed = 0
local retry = 0
if tokens >= cost then
  tokens = tokens - cost
  allowed = 1
else
  retry = math.ceil((cost - tokens) / rate)
end
redis.call('HSET', KEYS[1], 't', tostring(tokens), 'ts', tostring(ts))
redis.call('PEXPIRE', KEYS[1], ttl)
return {allowed, math.floor(tokens), retry}
`)

// Key builds the bucket key for limit l and subject parts.
func (r *Limiter) Key(l Limit, subject ...string) string {
	return r.prefix + "rl:" + l.Name + ":" + strings.Join(subject, ":")
}

// Allow takes cost tokens from the bucket of (l, subject).
func (r *Limiter) Allow(ctx context.Context, l Limit, subject string, cost int) (Decision, error) {
	if l.Capacity <= 0 || l.Window <= 0 {
		return Decision{}, fmt.Errorf("ratelimit: invalid limit %+v", l)
	}
	if cost <= 0 {
		cost = 1
	}
	if cost > l.Capacity {
		return Decision{Allowed: false, RetryAfter: l.Window}, nil
	}
	rate := float64(l.Capacity) / float64(l.Window.Milliseconds())
	now := r.clk.Now().UnixMilli()
	res, err := bucket.Run(ctx, r.rdb, []string{r.Key(l, subject)},
		l.Capacity, rate, now, cost, l.Window.Milliseconds()*2).Int64Slice()
	if err != nil {
		return Decision{}, fmt.Errorf("ratelimit: %w", err)
	}
	if len(res) != 3 {
		return Decision{}, fmt.Errorf("ratelimit: unexpected script result %v", res)
	}
	return Decision{Allowed: res[0] == 1, Remaining: int(res[1]),
		RetryAfter: time.Duration(res[2]) * time.Millisecond}, nil
}

// Check is Allow mapped to problems: 429 RATE_LIMITED with Retry-After when
// the bucket is empty, 503 BAV_UNAVAILABLE when Redis fails (fail closed).
func (r *Limiter) Check(ctx context.Context, l Limit, subject string, cost int) error {
	d, err := r.Allow(ctx, l, subject, cost)
	if err != nil {
		return problem.New(problem.BAVUnavailable, "rate-limit store unavailable")
	}
	if !d.Allowed {
		p := problem.New(problem.RateLimited, "rate limit %s exceeded", l.Name)
		p.RetryAfter = d.RetryAfter
		if p.RetryAfter < time.Second {
			p.RetryAfter = time.Second
		}
		return p
	}
	return nil
}

// NewAccountPeriod is how long an account counts as new (digest §12:
// "new accounts 25% for 7 days").
const NewAccountPeriod = 7 * 24 * time.Hour

// NewAccountFactor scales action limits for new accounts.
const NewAccountFactor = 0.25

// ForAccount returns l scaled to 25% while the account is younger than
// NewAccountPeriod. The bucket key is unchanged, so an account graduating
// keeps its consumption history.
func ForAccount(l Limit, accountCreated, now time.Time) Limit {
	if now.Sub(accountCreated) < NewAccountPeriod {
		return l.Scaled(NewAccountFactor)
	}
	return l
}
