package session

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"

	"pulse/services/internal/keystore"
	"pulse/services/internal/redisx"
)

// DPoP proof parameters (RFC 9449).
const (
	// ProofMaxAge is how far a proof's iat may be from server time.
	ProofMaxAge = 60 * time.Second
	// jtiTTL covers the full acceptance window on both sides of iat.
	jtiTTL = 2*ProofMaxAge + 5*time.Second
)

// ErrProof is returned for every DPoP proof failure. The detail is kept
// internal; callers answer 401 SESSION_INVALID.
var ErrProof = errors.New("session: invalid DPoP proof")

// Proof is a verified DPoP proof.
type Proof struct {
	JKT string // RFC 7638 thumbprint of the proof key
	JTI string
	IAT time.Time
}

type proofHeader struct {
	Typ string    `json:"typ"`
	Alg string    `json:"alg"`
	JWK publicJWK `json:"jwk"`
}

type proofClaims struct {
	JTI string `json:"jti"`
	HTM string `json:"htm"`
	HTU string `json:"htu"`
	IAT int64  `json:"iat"`
	ATH string `json:"ath,omitempty"`
}

// AccessTokenHash is the `ath` claim value for an access token.
func AccessTokenHash(accessToken string) string {
	sum := sha256.Sum256([]byte(accessToken))
	return b64.EncodeToString(sum[:])
}

// normalizeHTU drops query and fragment and lowercases scheme and host
// (RFC 9449 §4.3 item 9).
func normalizeHTU(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", false
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host) + path, true
}

// JTICache detects replayed proofs. Seen returns true if jti was already
// recorded for jkt; otherwise it records it.
type JTICache interface {
	Seen(ctx context.Context, jkt, jti string) (bool, error)
}

// verifyProof checks a DPoP proof for method/htu at now. If accessToken is
// non-empty the proof must carry the matching `ath`; if empty, `ath` must be
// absent (token endpoint).
func verifyProof(ctx context.Context, cache JTICache, proof, method, htu, accessToken string, now time.Time) (Proof, error) {
	hb, cb, sig, input, err := splitJWS(proof)
	if err != nil {
		return Proof{}, ErrProof
	}
	var h proofHeader
	if err := json.Unmarshal(hb, &h); err != nil || h.Typ != "dpop+jwt" || h.Alg != "ES256" {
		return Proof{}, ErrProof
	}
	pub, err := h.JWK.toKey()
	if err != nil {
		return Proof{}, ErrProof
	}
	if !verifyES256(pub, input, sig) {
		return Proof{}, ErrProof
	}
	var c proofClaims
	if err := json.Unmarshal(cb, &c); err != nil {
		return Proof{}, ErrProof
	}
	if c.JTI == "" || len(c.JTI) > 128 || c.HTM != method {
		return Proof{}, ErrProof
	}
	want, ok1 := normalizeHTU(htu)
	got, ok2 := normalizeHTU(c.HTU)
	if !ok1 || !ok2 || want != got {
		return Proof{}, ErrProof
	}
	iat := time.Unix(c.IAT, 0)
	if d := now.Sub(iat); d > ProofMaxAge || d < -ProofMaxAge {
		return Proof{}, ErrProof
	}
	if accessToken != "" {
		if c.ATH != AccessTokenHash(accessToken) {
			return Proof{}, ErrProof
		}
	} else if c.ATH != "" {
		return Proof{}, ErrProof
	}
	jkt := keystore.Thumbprint(pub)
	seen, err := cache.Seen(ctx, jkt, c.JTI)
	if err != nil || seen {
		return Proof{}, ErrProof
	}
	return Proof{JKT: jkt, JTI: c.JTI, IAT: iat}, nil
}

// NewProof builds a DPoP proof (used by tests, the simulator driver and
// dev tooling; clients produce their own).
func NewProof(key *ecdsa.PrivateKey, method, htu, accessToken, jti string, iat time.Time) (string, error) {
	j := keystore.JWK(&key.PublicKey)
	h := map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": j}
	c := proofClaims{JTI: jti, HTM: method, HTU: htu, IAT: iat.Unix()}
	if accessToken != "" {
		c.ATH = AccessTokenHash(accessToken)
	}
	return signES256(key, h, c)
}

// RedisJTICache records proof ids in Redis (SET NX with TTL) and falls back
// to an in-process cache when Redis is unreachable, so reads keep working
// during a Redis outage (INV-2) without losing in-process replay detection.
type RedisJTICache struct {
	rdb   *redis.Client
	local *MemoryJTICache
}

// NewRedisJTICache returns a Redis-backed cache with a local fallback.
func NewRedisJTICache(rdb *redis.Client, local *MemoryJTICache) *RedisJTICache {
	return &RedisJTICache{rdb: rdb, local: local}
}

// Seen implements JTICache.
func (c *RedisJTICache) Seen(ctx context.Context, jkt, jti string) (bool, error) {
	// Always record locally too, so a fallback never forgets recent ids.
	localSeen, _ := c.local.Seen(ctx, jkt, jti)
	ok, err := c.rdb.SetNX(ctx, redisx.Key("dpop", "jti", jkt, jti), 1, jtiTTL).Result()
	if err != nil {
		if redisx.IsUnavailable(err) {
			return localSeen, nil
		}
		return false, err
	}
	return !ok || localSeen, nil
}

// MemoryJTICache is an in-process replay cache keyed by (jkt, jti).
type MemoryJTICache struct {
	mu   sync.Mutex
	now  func() time.Time
	seen map[string]time.Time
}

// NewMemoryJTICache returns an empty cache using now for expiry.
func NewMemoryJTICache(now func() time.Time) *MemoryJTICache {
	return &MemoryJTICache{now: now, seen: map[string]time.Time{}}
}

// Seen implements JTICache.
func (m *MemoryJTICache) Seen(_ context.Context, jkt, jti string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	if len(m.seen) > 100_000 {
		for k, exp := range m.seen {
			if now.After(exp) {
				delete(m.seen, k)
			}
		}
	}
	k := jkt + "|" + jti
	if exp, ok := m.seen[k]; ok && now.Before(exp) {
		return true, nil
	}
	m.seen[k] = now.Add(jtiTTL)
	return false, nil
}

// VerifyProof checks a DPoP proof that is not accompanied by an access
// token (onboarding start and OTP verification, §6.3: "None (DPoP key)")
// and returns the RFC 7638 thumbprint of the proof key. The proof must not
// carry `ath`, must match method and htu, be fresh and unseen.
func (m *Manager) VerifyProof(ctx context.Context, proof, method, htu string) (string, error) {
	p, err := verifyProof(ctx, m.jti, proof, method, htu, "", now(m.clk))
	if err != nil {
		return "", err
	}
	return p.JKT, nil
}
