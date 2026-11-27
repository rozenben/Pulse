package auth_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"pulse/services/internal/auth"
	"pulse/services/internal/bavtest"
	"pulse/services/internal/clock"
	"pulse/services/internal/config"
	"pulse/services/internal/outbox"
	"pulse/services/internal/server"
	"pulse/services/internal/session"
	"pulse/services/internal/testenv"
	"pulse/simdriver"
)

type env struct {
	t    *testing.T
	srv  *httptest.Server
	pool *pgxpool.Pool
	clk  *clock.Offset
	ob   *outbox.PG
	svc  *auth.Service
}

func simBinary(t *testing.T) string {
	b := simdriver.BinPath()
	if _, err := os.Stat(b); err != nil {
		if os.Getenv("PULSE_REQUIRE_BAV") == "1" {
			t.Fatalf("pulse-sim not built at %s", b)
		}
		t.Skip("pulse-sim not built; run make test-auth")
	}
	return b
}

// newEnv starts pulsed's HTTP surface (sessions + auth + dev endpoints) on a
// scratch database, with the real BAV unless withBAV is false.
func newEnv(t *testing.T, withBAV bool) *env {
	t.Helper()
	simBinary(t)
	pool := testenv.FreshDB(t, true)
	rdb := testenv.Redis(t)
	clk := clock.NewOffset()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sessions := session.NewManager(pool, clk, key, session.NewMemoryJTICache(clk.Now), nil)
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	otp, err := auth.NewOTPStore(rdb, secret)
	if err != nil {
		t.Fatal(err)
	}
	ob := outbox.NewPG(pool)
	d := auth.Deps{Pool: pool, Clock: clk, Sessions: sessions, OTP: otp, Outbox: ob}
	if withBAV {
		d.BAV = bavtest.Start(t, pool, 6)
	}
	svc, err := auth.New(d)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(server.New(server.Deps{
		Config: config.Config{Env: config.EnvTest}, Clock: clk, Sessions: sessions, Outbox: ob, Auth: svc}))
	t.Cleanup(srv.Close)
	return &env{t: t, srv: srv, pool: pool, clk: clk, ob: ob, svc: svc}
}

func (e *env) device(platform string) *simdriver.Device {
	e.t.Helper()
	d := simdriver.New(filepath.Join(e.t.TempDir(), "device.json"))
	if _, err := d.Init(platform, "Test "+platform); err != nil {
		e.t.Fatal(err)
	}
	return d
}

type resp struct {
	status int
	body   map[string]any
	raw    []byte
	hdr    http.Header
}

func (r resp) code() string { s, _ := r.body["code"].(string); return s }

// do sends a request with a DPoP proof from d (and the access token, if any).
func (e *env) do(d *simdriver.Device, method, path string, body any, at string) resp {
	e.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.srv.URL+path, rd)
	req.Header.Set("Content-Type", "application/json")
	if d != nil {
		ath := ""
		if at != "" {
			ath = session.AccessTokenHash(at)
			req.Header.Set("Authorization", "DPoP "+at)
		}
		d.NowMs = e.clk.Now().UnixMilli()
		p, err := d.DPoPProof(method, e.srv.URL+path, ath, "")
		if err != nil {
			e.t.Fatal(err)
		}
		req.Header.Set("DPoP", p.DPoP)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp{status: res.StatusCode, body: out, raw: raw, hdr: res.Header}
}

func (e *env) want(r resp, status int, code string) {
	e.t.Helper()
	if r.status != status || (code != "" && r.code() != code) {
		e.t.Fatalf("want %d %s, got %d %s", status, code, r.status, r.raw)
	}
}

func randomPhone() string {
	n, _ := rand.Int(rand.Reader, big.NewInt(9_000_000))
	return fmt.Sprintf("+1555%07d", n.Int64()+1_000_000)
}

func randomUsername() string {
	n, _ := rand.Int(rand.Reader, big.NewInt(1<<40))
	return fmt.Sprintf("u%x", n.Int64())
}

// lastOTP reads the newest OTP sent to handle from the dev outbox.
func (e *env) lastOTP(handle string) string {
	e.t.Helper()
	entries, err := e.ob.List(context.Background(), handle, 0, 500)
	if err != nil {
		e.t.Fatal(err)
	}
	for i := len(entries) - 1; i >= 0; i-- {
		if entries[i].Kind == "otp" {
			var b struct{ Code string }
			_ = json.Unmarshal(entries[i].Body, &b)
			return b.Code
		}
	}
	e.t.Fatalf("no OTP for %s", handle)
	return ""
}

func (e *env) start(d *simdriver.Device, handle string) resp {
	return e.do(d, "POST", "/v1/onboarding/sessions", map[string]any{"handle": handle}, "")
}

// onboard runs start + OTP verify and returns (onboarding id, access token).
func (e *env) onboard(d *simdriver.Device, handle string) (string, string, resp) {
	e.t.Helper()
	s := e.start(d, handle)
	e.want(s, 201, "")
	id := s.body["onboarding_id"].(string)
	v := e.do(d, "POST", "/v1/onboarding/"+id+"/otp/verify", map[string]any{"code": e.lastOTP(handle)}, "")
	e.want(v, 200, "")
	tok := v.body["tokens"].(map[string]any)
	if tok["scope"] != "onboarding" {
		e.t.Fatalf("OTP yielded scope %v", tok["scope"])
	}
	return id, tok["access_token"].(string), v
}

var simPlatform = map[string]string{"android": "android_keystore", "ios": "ios_se"}

// enroll runs enrollment options + verify with the given attestation variant.
func (e *env) enroll(d *simdriver.Device, platform, at, variant string, account map[string]any) resp {
	e.t.Helper()
	o := e.do(d, "POST", "/v1/devices/enrollment/options", map[string]any{"platform": simPlatform[platform]}, at)
	e.want(o, 200, "")
	d.NowMs = e.clk.Now().UnixMilli()
	m, err := d.EnrollMaterial(o.body["challenge"].(string), variant, true)
	if err != nil {
		e.t.Fatal(err)
	}
	body := map[string]any{
		"challenge_id": o.body["challenge_id"], "binding": m.Binding,
		"binding_signature": m.BindingSignature, "identity_xsig": m.IdentityXsig, "attestation": m.Attestation,
	}
	if account != nil {
		body["account"] = account
	}
	return e.do(d, "POST", "/v1/devices/enrollment/verify", body, at)
}

type account struct {
	dev     *simdriver.Device
	phone   string
	userID  string
	credID  string
	at, rt  string
	created resp
}

// firstDevice creates a new account with one genuine device (FIRST flow).
func (e *env) firstDevice(platform string) *account {
	e.t.Helper()
	d := e.device(platform)
	phone := randomPhone()
	_, at, _ := e.onboard(d, phone)
	r := e.enroll(d, platform, at, "genuine", map[string]any{"handle": randomUsername(), "display_name": "Ada"})
	e.want(r, 201, "")
	tok := r.body["tokens"].(map[string]any)
	return &account{dev: d, phone: phone, userID: r.body["user_id"].(string), credID: r.body["credential_id"].(string),
		at: tok["access_token"].(string), rt: tok["refresh_token"].(string), created: r}
}

func (e *env) count(q string, args ...any) int {
	e.t.Helper()
	var n int
	if err := e.pool.QueryRow(context.Background(), q, args...).Scan(&n); err != nil {
		e.t.Fatalf("%s: %v", q, err)
	}
	return n
}
