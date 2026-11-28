// Package stacktest assembles the pulsed HTTP/WS surface for integration
// tests: a scratch Postgres database, a private (stoppable) Redis, the real
// Rust BAV as a restartable process, the Auth/Device service, the gateway
// and the gated.Executor. Accounts are created through the real FIRST
// onboarding flow with the device simulator (pulse-sim), and assertions are
// signed by the simulator exactly as a phone would.
package stacktest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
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
	"github.com/redis/go-redis/v9"

	"pulse/services/internal/auth"
	"pulse/services/internal/bavclient"
	"pulse/services/internal/bavtest"
	"pulse/services/internal/chaos"
	"pulse/services/internal/clock"
	"pulse/services/internal/config"
	"pulse/services/internal/events"
	"pulse/services/internal/feed"
	"pulse/services/internal/gated"
	"pulse/services/internal/gateway"
	"pulse/services/internal/grace"
	"pulse/services/internal/graph"
	"pulse/services/internal/jcs"
	"pulse/services/internal/keydir"
	"pulse/services/internal/media"
	"pulse/services/internal/messaging"
	"pulse/services/internal/messaging/reaper"
	"pulse/services/internal/notify"
	"pulse/services/internal/outbox"
	"pulse/services/internal/ratelimit"
	"pulse/services/internal/server"
	"pulse/services/internal/session"
	"pulse/services/internal/social"
	"pulse/services/internal/testenv"
	"pulse/simdriver"
)

// Options tune a Stack.
type Options struct {
	// LimiterClock drives the rate limiter (default: the stack clock).
	LimiterClock clock.Clock
	// ExtraRoutes are demo gated routes added to the gateway table.
	ExtraRoutes []gateway.Route
	// Mounts register domain handlers.
	Mounts []func(s *Stack, mux *http.ServeMux, gw *gateway.Gateway)
	// BAVEnv are extra KEY=VALUE environment entries for the BAV process
	// (e.g. PULSE_WEBAUTHN_DEV_PLATFORM=1, as `make run` sets).
	BAVEnv []string
}

// Stack is a running test deployment.
type Stack struct {
	T        testing.TB
	Srv      *httptest.Server
	Pool     *pgxpool.Pool
	Clk      *clock.Offset
	Outbox   *outbox.PG
	Sessions *session.Manager
	Gateway  *gateway.Gateway
	Exec     *gated.Executor
	Limiter  *ratelimit.Limiter
	BAV      *bavtest.Handle
	Redis    *chaos.Redis
	// Messaging is the Messaging Service (always mounted).
	Messaging *messaging.Service
	// Reaper runs the queue-lifecycle jobs (M12) on the stack clock.
	Reaper *reaper.Jobs
	// ArchiveKey signs archived Merkle roots (test-generated).
	ArchiveKey *ecdsa.PrivateKey
	RDB        *redis.Client
	// Feed, Media and Notify (M17); their consumers run on demand via
	// Pump so tests are deterministic.
	Feed      *feed.Service
	Media     *media.Service
	Notify    *notify.Service
	NotifyMem *notify.Memory
}

// Pump drains the feed and notification consumers.
func (s *Stack) Pump() {
	s.T.Helper()
	ctx := context.Background()
	if _, err := s.Feed.ProcessOnce(ctx); err != nil {
		s.T.Fatal(err)
	}
	if _, err := s.Notify.ProcessOnce(ctx); err != nil {
		s.T.Fatal(err)
	}
}

// SimBinary skips (or fails, under PULSE_REQUIRE_BAV=1) without pulse-sim.
func SimBinary(t testing.TB) string {
	t.Helper()
	b := simdriver.BinPath()
	if _, err := os.Stat(b); err != nil {
		if os.Getenv("PULSE_REQUIRE_BAV") == "1" {
			t.Fatalf("pulse-sim not built at %s", b)
		}
		t.Skip("pulse-sim not built; run make test-gateway")
	}
	return b
}

// New starts a stack.
func New(t testing.TB, o Options) *Stack {
	t.Helper()
	SimBinary(t)
	pool := testenv.FreshDB(t, true)
	rds := chaos.StartRedis(t)
	rdb := rds.Client(0)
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
	bav := bavtest.StartProc(t, pool, rds.URL(0), o.BAVEnv...)
	authSvc, err := auth.New(auth.Deps{Pool: pool, Clock: clk, Sessions: sessions, OTP: otp, Outbox: ob, BAV: bav.Client})
	if err != nil {
		t.Fatal(err)
	}
	lclk := o.LimiterClock
	if lclk == nil {
		lclk = clk
	}
	limiter := ratelimit.New(rdb, lclk, "")
	gw := gateway.New(gateway.Deps{
		Sessions: sessions, HTTP: &session.HTTP{M: sessions}, Issuer: bav.Client,
		Limiter: limiter, Redis: rdb, Clock: clk, ExtraRoutes: o.ExtraRoutes,
	})
	vt, err := bavclient.LoadVTokenKey(testenv.Config(t).KeyDir)
	if err != nil {
		t.Fatal(err)
	}
	s := &Stack{T: t, Pool: pool, Clk: clk, Outbox: ob, Sessions: sessions, Gateway: gw,
		Limiter: limiter, BAV: bav, Redis: rds, RDB: rdb,
		Exec: &gated.Executor{Pool: pool, BAV: bav.Client, VToken: vt, Caller: "pulsed",
			Clock: clk, Limiter: limiter, Bus: events.NewBus(rdb, clk, "")}}
	keySvc, err := keydir.New(keydir.Deps{Pool: pool, Clock: clk, Sessions: sessions})
	if err != nil {
		t.Fatal(err)
	}
	authSvc.SetWritePath(s.Exec, bav.Client)
	msgSvc, err := messaging.New(messaging.Deps{Pool: pool, Clock: clk, Exec: s.Exec, Gateway: gw, Push: ob})
	if err != nil {
		t.Fatal(err)
	}
	s.Messaging = msgSvc
	rcptPEM, err := os.ReadFile(filepath.Join(testenv.Config(t).KeyDir, "bav-receipt.pub"))
	if err != nil {
		t.Fatal(err)
	}
	rcpt, err := bavclient.ParsePublicKeyPEM(rcptPEM)
	if err != nil {
		t.Fatal(err)
	}
	s.ArchiveKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	s.Reaper, err = reaper.New(reaper.Deps{Pool: pool, Clock: clk, ArchiveKey: s.ArchiveKey,
		ReceiptKeys: []*ecdsa.PublicKey{rcpt}, Notify: msgSvc.PushNotice, Bus: s.Exec.Bus})
	if err != nil {
		t.Fatal(err)
	}
	graceSvc, err := grace.New(grace.Deps{Pool: pool, Clock: clk, Exec: s.Exec, Gateway: gw,
		Limits: bav.Client, DevEndpoints: true})
	if err != nil {
		t.Fatal(err)
	}
	graphSvc, err := graph.New(graph.Deps{Pool: pool, Clock: clk, Gateway: gw, Limiter: limiter,
		OnBlock: graceSvc.OnBlock})
	if err != nil {
		t.Fatal(err)
	}
	socialSvc, err := social.New(social.Deps{Pool: pool, Clock: clk, Exec: s.Exec, Gateway: gw, Limiter: limiter})
	if err != nil {
		t.Fatal(err)
	}
	bus := s.Exec.Bus.(*events.Bus)
	if s.Feed, err = feed.New(context.Background(), feed.Deps{Pool: pool, Redis: rdb, Bus: bus, Clock: clk, Gateway: gw}); err != nil {
		t.Fatal(err)
	}
	s.NotifyMem = &notify.Memory{}
	if s.Notify, err = notify.New(context.Background(), notify.Deps{Pool: pool, Bus: bus,
		Sink: notify.Fanout{s.NotifyMem, ob}}); err != nil {
		t.Fatal(err)
	}
	if s.Media, err = media.New(media.Deps{Pool: pool, Clock: clk, Dir: t.TempDir(), Limiter: limiter}); err != nil {
		t.Fatal(err)
	}
	mounts := []func(*http.ServeMux, *gateway.Gateway){msgSvc.Mount, graceSvc.Mount, graphSvc.Mount, socialSvc.Mount,
		s.Feed.Mount, s.Media.Mount, authSvc.MountGated}
	for _, m := range o.Mounts {
		m := m
		mounts = append(mounts, func(mux *http.ServeMux, g *gateway.Gateway) { m(s, mux, g) })
	}
	s.Srv = httptest.NewServer(server.New(server.Deps{
		Config: config.Config{Env: config.EnvTest}, Clock: clk, Sessions: sessions, Outbox: ob,
		Auth: authSvc, Gateway: gw, Keys: keySvc, Mounts: mounts}))
	t.Cleanup(s.Srv.Close)
	return s
}

// Resp is a decoded HTTP response.
type Resp struct {
	Status int
	Body   map[string]any
	Raw    []byte
	Header http.Header
}

// Code is the problem code, if any.
func (r Resp) Code() string { c, _ := r.Body["code"].(string); return c }

// Account is an onboarded user with one simulated signing device.
type Account struct {
	Dev          *simdriver.Device
	Phone        string
	UserID       string
	DeviceID     string
	CredentialID string
	AT, RT       string
}

// Device creates a simulated device.
func (s *Stack) Device(platform string) *simdriver.Device {
	s.T.Helper()
	d := simdriver.New(filepath.Join(s.T.TempDir(), "device.json"))
	if _, err := d.Init(platform, "Test "+platform); err != nil {
		s.T.Fatal(err)
	}
	return d
}

// Do sends a request with a DPoP proof from d and the access token at.
func (s *Stack) Do(d *simdriver.Device, method, path string, body any, at string) Resp {
	s.T.Helper()
	var raw []byte
	switch b := body.(type) {
	case nil:
	case []byte:
		raw = b
	default:
		raw, _ = json.Marshal(b)
	}
	req, _ := http.NewRequest(method, s.Srv.URL+path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if d != nil {
		for k, v := range s.AuthHeaders(d, method, s.Srv.URL+path, at) {
			req.Header[k] = v
		}
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		s.T.Fatal(err)
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(res.Body)
	var m map[string]any
	_ = json.Unmarshal(out, &m)
	return Resp{Status: res.StatusCode, Body: m, Raw: out, Header: res.Header}
}

// AuthHeaders returns Authorization and DPoP headers for (method, htu).
func (s *Stack) AuthHeaders(d *simdriver.Device, method, htu, at string) http.Header {
	s.T.Helper()
	h := http.Header{}
	ath := ""
	if at != "" {
		ath = session.AccessTokenHash(at)
		h.Set("Authorization", "DPoP "+at)
	}
	d.NowMs = s.Clk.Now().UnixMilli()
	p, err := d.DPoPProof(method, htu, ath, "")
	if err != nil {
		s.T.Fatal(err)
	}
	h.Set("DPoP", p.DPoP)
	return h
}

// Want fails unless r has status (and code, if non-empty).
func (s *Stack) Want(r Resp, status int, code string) {
	s.T.Helper()
	if r.Status != status || (code != "" && r.Code() != code) {
		s.T.Fatalf("want %d %s, got %d %s", status, code, r.Status, r.Raw)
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

func (s *Stack) lastOTP(handle string) string {
	s.T.Helper()
	entries, err := s.Outbox.List(context.Background(), handle, 0, 500)
	if err != nil {
		s.T.Fatal(err)
	}
	for i := len(entries) - 1; i >= 0; i-- {
		if entries[i].Kind == "otp" {
			var b struct{ Code string }
			_ = json.Unmarshal(entries[i].Body, &b)
			return b.Code
		}
	}
	s.T.Fatalf("no OTP for %s", handle)
	return ""
}

var simPlatform = map[string]string{"android": "android_keystore", "ios": "ios_se"}

// FirstDevice creates an account through the FIRST flow (credential in
// PROBATION, PRIMARY) and binds the simulator to the server ids.
func (s *Stack) FirstDevice(platform string) *Account {
	s.T.Helper()
	d := s.Device(platform)
	phone := randomPhone()
	st := s.Do(d, "POST", "/v1/onboarding/sessions", map[string]any{"handle": phone}, "")
	s.Want(st, 201, "")
	id := st.Body["onboarding_id"].(string)
	v := s.Do(d, "POST", "/v1/onboarding/"+id+"/otp/verify", map[string]any{"code": s.lastOTP(phone)}, "")
	s.Want(v, 200, "")
	at := v.Body["tokens"].(map[string]any)["access_token"].(string)
	o := s.Do(d, "POST", "/v1/devices/enrollment/options", map[string]any{"platform": simPlatform[platform]}, at)
	s.Want(o, 200, "")
	d.NowMs = s.Clk.Now().UnixMilli()
	m, err := d.EnrollMaterial(o.Body["challenge"].(string), "genuine", true)
	if err != nil {
		s.T.Fatal(err)
	}
	r := s.Do(d, "POST", "/v1/devices/enrollment/verify", map[string]any{
		"challenge_id": o.Body["challenge_id"], "binding": m.Binding,
		"binding_signature": m.BindingSignature, "identity_xsig": m.IdentityXsig, "attestation": m.Attestation,
		"account": map[string]any{"handle": randomUsername(), "display_name": "Ada"},
	}, at)
	s.Want(r, 201, "")
	tok := r.Body["tokens"].(map[string]any)
	a := &Account{Dev: d, Phone: phone, UserID: r.Body["user_id"].(string),
		DeviceID: r.Body["device_id"].(string), CredentialID: r.Body["credential_id"].(string),
		AT: tok["access_token"].(string), RT: tok["refresh_token"].(string)}
	if _, err := d.Bind(a.UserID, a.CredentialID, a.DeviceID); err != nil {
		s.T.Fatal(err)
	}
	return a
}

// Challenge requests count challenges of actionType for a's credential.
func (s *Stack) Challenge(a *Account, actionType string, count int) (Resp, []bavclient.Challenge) {
	s.T.Helper()
	r := s.Do(a.Dev, "POST", "/v1/actions/challenge", map[string]any{"action_type": actionType, "count": count}, a.AT)
	if r.Status != http.StatusCreated {
		return r, nil
	}
	var cr gateway.ChallengeResponse
	if err := json.Unmarshal(r.Raw, &cr); err != nil {
		s.T.Fatal(err)
	}
	return r, cr.Challenges
}

// MustChallenge returns one challenge or fails.
func (s *Stack) MustChallenge(a *Account, actionType string) bavclient.Challenge {
	s.T.Helper()
	r, chs := s.Challenge(a, actionType, 1)
	if len(chs) != 1 {
		s.T.Fatalf("challenge: %d %s", r.Status, r.Raw)
	}
	return chs[0]
}

// Sign has the simulator sign a single action (biometric OK) and returns
// the wire envelope.
func (s *Stack) Sign(a *Account, ch bavclient.Challenge, actionType string, target simdriver.Target,
	contentHash string) json.RawMessage {
	s.T.Helper()
	a.Dev.NowMs = s.Clk.Now().UnixMilli()
	sa, err := a.Dev.SignAction(simdriver.SingleRequest{ActionType: actionType, Target: target,
		ContentHash: contentHash, ChallengeID: ch.ChallengeID, Challenge: ch.Challenge}, true)
	if err != nil {
		s.T.Fatal(err)
	}
	raw, err := json.Marshal(sa.Envelope)
	if err != nil {
		s.T.Fatal(err)
	}
	return raw
}

// ContentHash returns "sha256:<hex>" of JCS(v).
func ContentHash(t testing.TB, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	c, err := jcs.Transform(raw)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(c)
	return "sha256:" + hex.EncodeToString(h[:])
}

// Count runs a count(*) query.
func (s *Stack) Count(q string, args ...any) int {
	s.T.Helper()
	var n int
	if err := s.Pool.QueryRow(context.Background(), q, args...).Scan(&n); err != nil {
		s.T.Fatalf("%s: %v", q, err)
	}
	return n
}
