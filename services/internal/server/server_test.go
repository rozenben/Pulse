package server_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"pulse/services/internal/clock"
	"pulse/services/internal/config"
	"pulse/services/internal/ids"
	"pulse/services/internal/keystore"
	"pulse/services/internal/outbox"
	"pulse/services/internal/server"
	"pulse/services/internal/session"
	"pulse/services/internal/testenv"
)

type env struct {
	t    *testing.T
	srv  *httptest.Server
	m    *session.Manager
	clk  clock.Clock
	ob   *outbox.PG
	pool *pgxpool.Pool
	user ids.UUID
	dev  ids.UUID
}

func start(t *testing.T, e config.Env, clk clock.Clock) *env {
	t.Helper()
	pool := testenv.FreshDB(t, true)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	m := session.NewManager(pool, clk, key, session.NewMemoryJTICache(clk.Now), nil)
	ob := outbox.NewPG(pool)
	srv := httptest.NewServer(server.New(server.Deps{Config: config.Config{Env: e}, Clock: clk, Sessions: m, Outbox: ob}))
	t.Cleanup(srv.Close)
	ctx := context.Background()
	u, d := ids.NewV7(time.Now()), ids.NewV7(time.Now())
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, handle, display_name) VALUES ($1, 'alice', 'Alice')`, u); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO devices (id, user_id, platform, e2ee_identity_key, e2ee_key_cross_sig)
		VALUES ($1, $2, 'IOS', '\x01', '\x02')`, d, u); err != nil {
		t.Fatal(err)
	}
	return &env{t: t, srv: srv, m: m, clk: clk, ob: ob, pool: pool, user: u, dev: d}
}

func (e *env) do(method, path string, body string, hdr map[string]string) (int, map[string]any, http.Header) {
	e.t.Helper()
	req, _ := http.NewRequest(method, e.srv.URL+path, strings.NewReader(body))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out, resp.Header
}

func (e *env) proof(key *ecdsa.PrivateKey, method, path, at string) string {
	p, err := session.NewProof(key, method, e.srv.URL+path, at, ids.NewV7(time.Now()).String(), e.clk.Now())
	if err != nil {
		e.t.Fatal(err)
	}
	return p
}

func TestHTTPSessionAuth(t *testing.T) {
	e := start(t, config.EnvTest, clock.NewOffset())
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	toks, err := e.m.IssueSession(context.Background(), session.SessionParams{
		UserID: e.user, DeviceID: e.dev, DeviceKind: session.KindSigning, JKT: keystore.Thumbprint(&key.PublicKey)})
	if err != nil {
		t.Fatal(err)
	}
	const path = "/v1/sessions/current"
	st, body, _ := e.do("GET", path, "", map[string]string{
		"Authorization": "DPoP " + toks.AccessToken, "DPoP": e.proof(key, "GET", path, toks.AccessToken)})
	if st != 200 || body["user_id"] != ids.Wire(ids.User, e.user) {
		t.Fatalf("valid request: %d %v", st, body)
	}

	// Valid token, wrong DPoP proof -> 401 SESSION_INVALID.
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for name, hdr := range map[string]map[string]string{
		"other key":  {"Authorization": "DPoP " + toks.AccessToken, "DPoP": e.proof(other, "GET", path, toks.AccessToken)},
		"wrong path": {"Authorization": "DPoP " + toks.AccessToken, "DPoP": e.proof(key, "GET", "/v1/sessions", toks.AccessToken)},
		"no proof":   {"Authorization": "DPoP " + toks.AccessToken},
		"no token":   {"DPoP": e.proof(key, "GET", path, "")},
	} {
		st, body, h := e.do("GET", path, "", hdr)
		if st != 401 || body["code"] != "SESSION_INVALID" || !strings.HasPrefix(h.Get("Content-Type"), "application/problem+json") {
			t.Errorf("%s: %d %v", name, st, body)
		}
	}

	// Refresh over HTTP, then reuse of the old refresh token kills the family.
	rp := "/v1/sessions/refresh"
	st, body, _ = e.do("POST", rp, `{"refresh_token":"`+toks.RefreshToken+`"}`, map[string]string{"DPoP": e.proof(key, "POST", rp, "")})
	if st != 200 || body["access_token"] == nil {
		t.Fatalf("refresh: %d %v", st, body)
	}
	newAT := body["access_token"].(string)
	st, body, _ = e.do("POST", rp, `{"refresh_token":"`+toks.RefreshToken+`"}`, map[string]string{"DPoP": e.proof(key, "POST", rp, "")})
	if st != 401 || body["code"] != "SESSION_INVALID" {
		t.Fatalf("reuse: %d %v", st, body)
	}
	st, _, _ = e.do("GET", path, "", map[string]string{"Authorization": "DPoP " + newAT, "DPoP": e.proof(key, "GET", path, newAT)})
	if st != 401 {
		t.Fatalf("access after reuse: %d", st)
	}
}

func TestHTTPOnboardingScopeForbidden(t *testing.T) {
	e := start(t, config.EnvTest, clock.NewOffset())
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	onb := ids.NewV7(time.Now())
	ctx := context.Background()
	if _, err := e.pool.Exec(ctx, `INSERT INTO onboarding_sessions (id, dpop_key_thumb, expires_at) VALUES ($1, '\x00', now() + interval '1 day')`, onb); err != nil {
		t.Fatal(err)
	}
	toks, err := e.m.IssueOnboarding(ctx, onb, ids.UUID{}, keystore.Thumbprint(&key.PublicKey), time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/v1/sessions/current", "/v1/sessions"} {
		st, body, _ := e.do("GET", path, "", map[string]string{
			"Authorization": "DPoP " + toks.AccessToken, "DPoP": e.proof(key, "GET", path, toks.AccessToken)})
		if st != 403 || body["code"] != "ONBOARDING_SCOPE" {
			t.Errorf("%s: %d %v", path, st, body)
		}
	}
}

func TestDevEndpointsByEnv(t *testing.T) {
	dev := start(t, config.EnvDev, clock.NewOffset())
	if err := dev.ob.Send(context.Background(), outbox.Message{Channel: outbox.SMS, Recipient: "+15550001111", Kind: "otp", Body: map[string]string{"code": "123456"}}); err != nil {
		t.Fatal(err)
	}
	st, body, _ := dev.do("POST", "/v1/dev/clock/advance", `{"seconds": 3600}`, nil)
	if st != 200 || body["offset_ms"].(float64) != 3600000 {
		t.Fatalf("dev advance: %d %v", st, body)
	}
	if st, _, _ := dev.do("POST", "/v1/dev/clock/advance", `{"seconds": -5}`, nil); st != 400 {
		t.Fatalf("negative advance: %d", st)
	}
	st, body, _ = dev.do("GET", "/v1/dev/outbox?recipient=%2B15550001111", "", nil)
	if entries, _ := body["entries"].([]any); st != 200 || len(entries) != 1 {
		t.Fatalf("dev outbox: %d %v", st, body)
	}

	// Production: every dev route is a problem+json 404, and the clock is
	// the wall clock (not advanceable).
	prod := start(t, config.EnvProduction, clock.Real{})
	for _, r := range [][2]string{{"POST", "/v1/dev/clock/advance"}, {"GET", "/v1/dev/clock"}, {"GET", "/v1/dev/outbox"}} {
		st, body, _ := prod.do(r[0], r[1], `{"seconds": 3600}`, nil)
		if st != 404 || body["code"] != "NOT_FOUND" {
			t.Errorf("production %s %s: %d %v", r[0], r[1], st, body)
		}
	}
	// Even an advanceable clock is not exposed under production config.
	prod2 := start(t, config.EnvProduction, clock.NewOffset())
	if st, _, _ := prod2.do("POST", "/v1/dev/clock/advance", `{"seconds": 1}`, nil); st != 404 {
		t.Fatalf("production with offset clock: %d", st)
	}
}
