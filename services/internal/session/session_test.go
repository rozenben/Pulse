package session_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"

	"pulse/services/internal/clock"
	"pulse/services/internal/events"
	"pulse/services/internal/ids"
	"pulse/services/internal/keystore"
	"pulse/services/internal/problem"
	"pulse/services/internal/session"
	"pulse/services/internal/testenv"

	"github.com/jackc/pgx/v5/pgxpool"
)

const htu = "https://api.pulse.test/v1/sessions/current"
const refreshURL = "https://api.pulse.test/v1/sessions/refresh"

type fx struct {
	t    *testing.T
	ctx  context.Context
	pool *pgxpool.Pool
	clk  *clock.Manual
	rec  *events.Recorder
	m    *session.Manager
	n    int
}

func newFx(t *testing.T) *fx {
	t.Helper()
	pool := testenv.FreshDB(t, true)
	clk := clock.NewManual(time.Now().UTC().Truncate(time.Second))
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rec := events.NewRecorder()
	m := session.NewManager(pool, clk, key, session.NewMemoryJTICache(clk.Now), rec)
	return &fx{t: t, ctx: context.Background(), pool: pool, clk: clk, rec: rec, m: m}
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func (f *fx) user() ids.UUID {
	f.t.Helper()
	u := ids.NewV7(time.Now())
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO users (id, handle, display_name) VALUES ($1, $2, 'x')`,
		u, "h"+u.String()[24:]); err != nil {
		f.t.Fatalf("insert user: %v", err)
	}
	return u
}

func (f *fx) device(user ids.UUID) ids.UUID {
	f.t.Helper()
	d := ids.NewV7(time.Now())
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO devices (id, user_id, platform, e2ee_identity_key, e2ee_key_cross_sig)
		VALUES ($1, $2, 'ANDROID', '\x01', '\x02')`, d, user); err != nil {
		f.t.Fatalf("insert device: %v", err)
	}
	return d
}

func (f *fx) onboarding(key *ecdsa.PrivateKey) ids.UUID {
	f.t.Helper()
	o := ids.NewV7(time.Now())
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO onboarding_sessions (id, dpop_key_thumb, expires_at)
		VALUES ($1, $2, $3)`, o, []byte(keystore.Thumbprint(&key.PublicKey)), f.clk.Now().Add(24*time.Hour)); err != nil {
		f.t.Fatalf("insert onboarding: %v", err)
	}
	return o
}

// login issues a session for a new device of user with a fresh DPoP key.
func (f *fx) login(user ids.UUID, kind string) (session.Tokens, *ecdsa.PrivateKey, ids.UUID) {
	f.t.Helper()
	key := newKey(f.t)
	dev := f.device(user)
	toks, err := f.m.IssueSession(f.ctx, session.SessionParams{
		UserID: user, DeviceID: dev, DeviceKind: kind, JKT: keystore.Thumbprint(&key.PublicKey),
	})
	if err != nil {
		f.t.Fatalf("issue: %v", err)
	}
	return toks, key, dev
}

func (f *fx) proof(key *ecdsa.PrivateKey, method, url, at string) string {
	f.t.Helper()
	f.n++
	p, err := session.NewProof(key, method, url, at, ids.NewV7(time.Now()).String(), f.clk.Now())
	if err != nil {
		f.t.Fatal(err)
	}
	return p
}

func (f *fx) auth(at string, key *ecdsa.PrivateKey) (session.Principal, error) {
	return f.m.Authenticate(f.ctx, at, f.proof(key, "GET", htu, at), "GET", htu)
}

func wantCode(t *testing.T, err error, code problem.Code) {
	t.Helper()
	p, ok := problem.As(err)
	if !ok || p.Code != code {
		t.Fatalf("want %s, got %v", code, err)
	}
}

func TestIssueAndAuthenticate(t *testing.T) {
	f := newFx(t)
	u := f.user()
	toks, key, dev := f.login(u, session.KindSigning)
	if toks.TokenType != "DPoP" || toks.ExpiresIn != 900 || toks.Scope != session.ScopeSession {
		t.Fatalf("tokens: %+v", toks)
	}
	p, err := f.auth(toks.AccessToken, key)
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	if p.UserID != u || p.DeviceID != dev || p.Scope != session.ScopeSession || p.DeviceKind != session.KindSigning {
		t.Fatalf("principal: %+v", p)
	}
}

func TestWrongDPoPProofRejected(t *testing.T) {
	f := newFx(t)
	toks, key, _ := f.login(f.user(), session.KindSigning)
	at := toks.AccessToken
	other := newKey(t)
	jti := ids.NewV7(time.Now()).String()
	replayed, _ := session.NewProof(key, "GET", htu, at, jti, f.clk.Now())
	if _, err := f.m.Authenticate(f.ctx, at, replayed, "GET", htu); err != nil {
		t.Fatalf("first use: %v", err)
	}
	stale, _ := session.NewProof(key, "GET", htu, at, "stale-1", f.clk.Now().Add(-2*time.Minute))
	future, _ := session.NewProof(key, "GET", htu, at, "future-1", f.clk.Now().Add(2*time.Minute))
	cases := map[string]string{
		"other key":      f.proof(other, "GET", htu, at),
		"wrong method":   f.proof(key, "POST", htu, at),
		"wrong htu":      f.proof(key, "GET", "https://api.pulse.test/v1/conversations", at),
		"wrong host":     f.proof(key, "GET", "https://evil.test/v1/sessions/current", at),
		"no ath":         f.proof(key, "GET", htu, ""),
		"ath other tok":  f.proof(key, "GET", htu, at+"x"),
		"stale iat":      stale,
		"future iat":     future,
		"replayed jti":   replayed,
		"garbage":        "not.a.jwt",
		"empty":          "",
		"access as dpop": at,
	}
	for name, proof := range cases {
		if _, err := f.m.Authenticate(f.ctx, at, proof, "GET", htu); err == nil {
			t.Errorf("%s: accepted", name)
		} else {
			wantCode(t, err, problem.SessionInvalid)
		}
	}
}

func TestTamperedAndExpiredAccessToken(t *testing.T) {
	f := newFx(t)
	toks, key, _ := f.login(f.user(), session.KindSigning)
	b := []byte(toks.AccessToken)
	b[len(b)/2] ^= 1
	if _, err := f.auth(string(b), key); err == nil {
		t.Fatal("tampered token accepted")
	}
	// A token minted by a different signing key is rejected.
	other := session.NewManager(f.pool, f.clk, newKey(t), session.NewMemoryJTICache(f.clk.Now), nil)
	if _, err := other.Authenticate(f.ctx, toks.AccessToken, f.proof(key, "GET", htu, toks.AccessToken), "GET", htu); err == nil {
		t.Fatal("token from foreign key accepted")
	}
	f.clk.Advance(14 * time.Minute)
	if _, err := f.auth(toks.AccessToken, key); err != nil {
		t.Fatalf("token at 14 min: %v", err)
	}
	f.clk.Advance(time.Minute)
	if _, err := f.auth(toks.AccessToken, key); err == nil {
		t.Fatal("token accepted after 15 min")
	} else {
		wantCode(t, err, problem.SessionInvalid)
	}
}
