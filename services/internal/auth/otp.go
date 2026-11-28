package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"
	"time"

	"github.com/redis/go-redis/v9"

	"pulse/services/internal/redisx"
)

// OTP parameters (DESIGN §6.3, digest §12).
const (
	OTPDigits      = 6
	OTPTTL         = 5 * time.Minute
	OTPMaxAttempts = 5
	OTPSendsHour   = 3
	OTPSendsDay    = 10
)

// OTPResult is the outcome of a code check.
type OTPResult int

const (
	OTPOk OTPResult = iota
	OTPWrong
	OTPLocked  // 5 wrong attempts: the code is dead
	OTPMissing // never sent, already used, or evicted
	OTPExpired
)

// OTPStore keeps codes in Redis under otp:{onboarding_id}:{handle} as a
// hash {code_hash, attempts, exp_ms}. Only an HMAC of the code (bound to the
// onboarding id, the handle and the requesting DPoP key, §6.3 item 3) is
// stored. Expiry is checked against the service clock so the dev test clock
// governs; the Redis TTL is only a garbage-collection backstop.
type OTPStore struct {
	rdb *redis.Client
	key []byte // keystore-master derived HMAC key
}

// NewOTPStore returns a store; secret must be at least 32 bytes.
func NewOTPStore(rdb *redis.Client, secret []byte) (*OTPStore, error) {
	if len(secret) < 32 {
		return nil, fmt.Errorf("auth: OTP secret too short")
	}
	m := hmac.New(sha256.New, secret)
	m.Write([]byte("PULSE-OTP-v1"))
	return &OTPStore{rdb: rdb, key: m.Sum(nil)}, nil
}

func otpKey(onb, handle string) string { return redisx.Key("otp", onb, handle) }
func sendsKey(handle string) string    { return redisx.Key("otp", "sends", handle) }

func (s *OTPStore) codeHash(onb, handle, jkt, code string) string {
	m := hmac.New(sha256.New, s.key)
	m.Write([]byte(onb + "\x00" + handle + "\x00" + jkt + "\x00" + code))
	return hex.EncodeToString(m.Sum(nil))
}

// NewCode returns a uniformly random 6-digit code.
func NewCode() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}

// reserveSend atomically enforces 3 sends/hour and 10/day per handle and
// records the send. It returns 0 if allowed, else the retry-after in ms.
var reserveSend = redis.NewScript(`
local now = tonumber(ARGV[1])
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now - 86400000)
local day = redis.call('ZRANGE', KEYS[1], 0, -1, 'WITHSCORES')
local inday = #day / 2
local inhour = 0
local oldest_hour = nil
for i = 2, #day, 2 do
  local t = tonumber(day[i])
  if t > now - 3600000 then
    inhour = inhour + 1
    if oldest_hour == nil or t < oldest_hour then oldest_hour = t end
  end
end
if inday >= tonumber(ARGV[4]) then
  return tonumber(day[2]) + 86400000 - now
end
if inhour >= tonumber(ARGV[3]) then
  return oldest_hour + 3600000 - now
end
redis.call('ZADD', KEYS[1], now, ARGV[2])
redis.call('PEXPIRE', KEYS[1], 90000000)
return 0`)

// ReserveSend applies the per-handle send limits at service time now.
func (s *OTPStore) ReserveSend(ctx context.Context, handle string, now time.Time) (time.Duration, error) {
	var nonce [8]byte
	_, _ = rand.Read(nonce[:])
	ms := now.UnixMilli()
	r, err := reserveSend.Run(ctx, s.rdb, []string{sendsKey(handle)},
		ms, fmt.Sprintf("%d-%x", ms, nonce), OTPSendsHour, OTPSendsDay).Int64()
	if err != nil {
		return 0, err
	}
	if r > 0 {
		return time.Duration(r) * time.Millisecond, nil
	}
	return 0, nil
}

// ResetSendBudget forgets the sends counted against handle. DEV/REVIEW
// TOOLING ONLY (cmd/pulse-review, which refuses to run outside
// PULSE_ENV=dev): it is called when the review helper has just created the
// simulated primary for a number with no account, so the helper's own code
// request (standing in for a native phone that signed up long ago) is not
// charged to the visitor, and when the helper retires such an account and
// releases its number. No HTTP route reaches it.
func ResetSendBudget(ctx context.Context, rdb *redis.Client, handle string) error {
	return rdb.Del(ctx, sendsKey(handle)).Err()
}

// Put stores a fresh code for (onboarding, handle), replacing any previous
// one (a resend invalidates the old code and resets the attempt counter).
func (s *OTPStore) Put(ctx context.Context, onb, handle, jkt, code string, now time.Time) error {
	k := otpKey(onb, handle)
	_, err := s.rdb.TxPipelined(ctx, func(p redis.Pipeliner) error {
		p.Del(ctx, k)
		p.HSet(ctx, k, "code_hash", s.codeHash(onb, handle, jkt, code), "attempts", 0,
			"exp_ms", now.Add(OTPTTL).UnixMilli())
		p.PExpire(ctx, k, OTPTTL+time.Minute)
		return nil
	})
	return err
}

// checkCode atomically compares, counts and consumes.
//
//	1 ok (key deleted), 0 wrong (attempt counted), -1 locked, -2 missing, -3 expired
var checkCode = redis.NewScript(`
if redis.call('EXISTS', KEYS[1]) == 0 then return -2 end
local att = tonumber(redis.call('HGET', KEYS[1], 'attempts'))
if att >= tonumber(ARGV[3]) then return -1 end
if tonumber(ARGV[2]) > tonumber(redis.call('HGET', KEYS[1], 'exp_ms')) then
  redis.call('DEL', KEYS[1])
  return -3
end
if redis.call('HGET', KEYS[1], 'code_hash') == ARGV[1] then
  redis.call('DEL', KEYS[1])
  return 1
end
redis.call('HINCRBY', KEYS[1], 'attempts', 1)
return 0`)

// Check verifies a code presented with the DPoP key jkt.
func (s *OTPStore) Check(ctx context.Context, onb, handle, jkt, code string, now time.Time) (OTPResult, error) {
	cand := s.codeHash(onb, handle, jkt, code)
	r, err := checkCode.Run(ctx, s.rdb, []string{otpKey(onb, handle)}, cand, now.UnixMilli(), OTPMaxAttempts).Int64()
	if err != nil {
		return OTPMissing, err
	}
	switch r {
	case 1:
		return OTPOk, nil
	case 0:
		return OTPWrong, nil
	case -1:
		return OTPLocked, nil
	case -3:
		return OTPExpired, nil
	default:
		return OTPMissing, nil
	}
}
