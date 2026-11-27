package bavclient

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"pulse/services/internal/jcs"
)

type manualClock struct {
	mu sync.Mutex
	t  time.Time
}

func (m *manualClock) Now() time.Time      { m.mu.Lock(); defer m.mu.Unlock(); return m.t }
func (m *manualClock) add(d time.Duration) { m.mu.Lock(); m.t = m.t.Add(d); m.mu.Unlock() }

func mint(t *testing.T, sk *ecdsa.PrivateKey, c Claims) string {
	t.Helper()
	raw, _ := json.Marshal(c)
	body, err := jcs.Transform(raw)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	h.Write([]byte(DomainVToken + "\x00"))
	h.Write(body)
	r, s, err := ecdsa.Sign(rand.Reader, sk, h.Sum(nil))
	if err != nil {
		t.Fatal(err)
	}
	if s.Cmp(curveHalfN) > 0 {
		s.Sub(curveN, s)
	}
	der, _ := asn1.Marshal(derSig{r, s})
	return base64.RawURLEncoding.EncodeToString(body) + "." + base64.RawURLEncoding.EncodeToString(der)
}

const envelope = `{"version":1,"format":"pulse-native-v1","credential_id":"cred_x","challenge_id":"chl_x",` +
	`"signed_payload":{"v":1,"action_type":"POST_CREATE","actor_id":"usr_a","seq":3},"signature":"AA"}`

type fake struct {
	t      *testing.T
	sk     *ecdsa.PrivateKey
	key    []byte
	clk    *manualClock
	claims func(c *Claims) // mutate minted claims
	token  func(tok string) string
	calls  int
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.calls++
	body, _ := io.ReadAll(r.Body)
	want := CallerSig(f.key, r.Header.Get("X-Pulse-Ts"), r.Method, r.URL.Path, body)
	if r.Header.Get("X-Pulse-Caller") != "pulsed" || !hmac.Equal([]byte(want), []byte(r.Header.Get("X-Pulse-Sig"))) {
		w.WriteHeader(401)
		_, _ = w.Write([]byte(`{"code":"CALLER_UNAUTHORIZED","status":401,"detail":"bad caller signature"}`))
		return
	}
	switch r.URL.Path {
	case "/internal/v1/verify":
		var req struct {
			Assertion string
			Expected  Expected
		}
		if err := json.Unmarshal(body, &req); err != nil {
			f.t.Errorf("bad request: %v", err)
		}
		if req.Expected.ActionType == "COMMENT_CREATE" {
			w.WriteHeader(409)
			_, _ = w.Write([]byte(`{"code":"CHALLENGE_ALREADY_USED","status":409,"detail":"replay"}`))
			return
		}
		d, _ := AssertionDigest([]byte(req.Assertion))
		now := f.clk.Now().UnixMilli()
		c := Claims{V: 1, Aud: "pulsed", AssertionID: "aa_1", Digest: d, UserID: req.Expected.UserID,
			DeviceID: "dev_1", CredentialID: "cred_x", ActionType: req.Expected.ActionType,
			BatchSize: 1, IatMs: now, ExpMs: now + 5000}
		if f.claims != nil {
			f.claims(&c)
		}
		tok := mint(f.t, f.sk, c)
		if f.token != nil {
			tok = f.token(tok)
		}
		res := map[string]any{"result": map[string]any{"assertion_id": "aa_1", "digest": d,
			"credential_id": "cred_x", "action_type": c.ActionType, "batch_size": 1},
			"token": tok, "next_challenge": nil, "replayed": false, "grace": nil}
		_ = json.NewEncoder(w).Encode(res)
	default:
		w.WriteHeader(404)
		_, _ = w.Write([]byte(`{"code":"NOT_FOUND","status":404,"detail":"x"}`))
	}
}

func setup(t *testing.T) (*fake, *Client, *manualClock) {
	t.Helper()
	sk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	clk := &manualClock{t: time.Now()}
	f := &fake{t: t, sk: sk, key: key, clk: clk}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	c, err := New(Options{BaseURL: srv.URL, Caller: "pulsed", Key: key, VTokenKey: &sk.PublicKey, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	return f, c, clk
}

var exp = Expected{UserID: "usr_a", ActionType: "POST_CREATE"}

func wantUnavailable(t *testing.T, err error) {
	t.Helper()
	e := AsError(err)
	if e == nil || e.Code != "BAV_UNAVAILABLE" || e.Status != 503 {
		t.Fatalf("want 503 BAV_UNAVAILABLE, got %v", err)
	}
}

func TestVerifyOK(t *testing.T) {
	_, c, _ := setup(t)
	out, err := c.VerifyAndConsume(context.Background(), []byte(envelope), exp)
	if err != nil {
		t.Fatal(err)
	}
	if out.Claims.AssertionID != "aa_1" || !strings.HasPrefix(out.Result.Digest, "sha256:") {
		t.Fatalf("bad outcome %+v", out)
	}
}

func TestTokenExpiredAfterFiveSecondsRefused(t *testing.T) {
	_, c, clk := setup(t)
	out, err := c.VerifyAndConsume(context.Background(), []byte(envelope), exp)
	if err != nil {
		t.Fatal(err)
	}
	d, _ := AssertionDigest([]byte(envelope))
	b := Binding{Digest: d, Aud: "pulsed", UserID: "usr_a", ActionType: "POST_CREATE"}
	clk.add(4999 * time.Millisecond)
	if _, err := VerifyToken(c.o.VTokenKey, out.Token, b, clk.Now()); err != nil {
		t.Fatalf("token should still be valid: %v", err)
	}
	clk.add(time.Millisecond)
	if _, err := VerifyToken(c.o.VTokenKey, out.Token, b, clk.Now()); !errors.Is(err, ErrToken) {
		t.Fatalf("token at 5 s must be refused, got %v", err)
	}
}

func TestServerSideExpiredTokenRefused(t *testing.T) {
	f, c, _ := setup(t)
	f.claims = func(cl *Claims) { cl.IatMs -= 6000; cl.ExpMs -= 6000 }
	_, err := c.VerifyAndConsume(context.Background(), []byte(envelope), exp)
	wantUnavailable(t, err)
}

func TestBindingMismatchesRefused(t *testing.T) {
	cases := map[string]func(*Claims){
		"digest":   func(c *Claims) { c.Digest = "sha256:" + strings.Repeat("0", 64) },
		"audience": func(c *Claims) { c.Aud = "other" },
		"user":     func(c *Claims) { c.UserID = "usr_b" },
		"action":   func(c *Claims) { c.ActionType = "COMMENT_CREATE" },
		"lifetime": func(c *Claims) { c.ExpMs = c.IatMs + 60000 },
		"version":  func(c *Claims) { c.V = 2 },
		"future":   func(c *Claims) { c.IatMs += 10000; c.ExpMs += 10000 },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			f, c, _ := setup(t)
			f.claims = mut
			_, err := c.VerifyAndConsume(context.Background(), []byte(envelope), exp)
			wantUnavailable(t, err)
		})
	}
}

func TestTamperedOrForeignTokenRefused(t *testing.T) {
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cases := map[string]func(*fake) func(string) string{
		"body": func(*fake) func(string) string {
			return func(tok string) string {
				b, s, _ := strings.Cut(tok, ".")
				raw, _ := base64.RawURLEncoding.DecodeString(b)
				raw = []byte(strings.Replace(string(raw), `"aa_1"`, `"aa_2"`, 1))
				return base64.RawURLEncoding.EncodeToString(raw) + "." + s
			}
		},
		"foreign-key": func(f *fake) func(string) string {
			return func(string) string {
				d, _ := AssertionDigest([]byte(envelope))
				now := f.clk.Now().UnixMilli()
				return mint(f.t, other, Claims{V: 1, Aud: "pulsed", AssertionID: "aa_1", Digest: d, UserID: "usr_a",
					DeviceID: "dev_1", CredentialID: "cred_x", ActionType: "POST_CREATE", BatchSize: 1, IatMs: now, ExpMs: now + 5000})
			}
		},
		"high-s": func(*fake) func(string) string {
			return func(tok string) string {
				b, s, _ := strings.Cut(tok, ".")
				der, _ := base64.RawURLEncoding.DecodeString(s)
				var ds derSig
				_, _ = asn1.Unmarshal(der, &ds)
				ds.S = new(big.Int).Sub(curveN, ds.S)
				der, _ = asn1.Marshal(ds)
				return b + "." + base64.RawURLEncoding.EncodeToString(der)
			}
		},
		"garbage": func(*fake) func(string) string { return func(string) string { return "not-a-token" } },
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			f, c, _ := setup(t)
			f.token = mk(f)
			_, err := c.VerifyAndConsume(context.Background(), []byte(envelope), exp)
			wantUnavailable(t, err)
		})
	}
}

func TestTypedErrorPassesThrough(t *testing.T) {
	_, c, _ := setup(t)
	_, err := c.VerifyAndConsume(context.Background(), []byte(envelope), Expected{UserID: "usr_a", ActionType: "COMMENT_CREATE"})
	if e := AsError(err); e == nil || e.Code != "CHALLENGE_ALREADY_USED" || e.Status != 409 {
		t.Fatalf("got %v", err)
	}
}

func TestMalformedEnvelopeNeverSent(t *testing.T) {
	f, c, _ := setup(t)
	_, err := c.VerifyAndConsume(context.Background(), []byte(`{"signed_payload":{"a":1,"a":2}}`), exp)
	if e := AsError(err); e == nil || e.Code != "ASSERTION_MALFORMED" {
		t.Fatalf("got %v", err)
	}
	if f.calls != 0 {
		t.Fatal("malformed envelope must not reach the BAV")
	}
}

func TestWrongCallerKeyUnauthorized(t *testing.T) {
	f, _, _ := setup(t)
	srv := httptest.NewServer(f)
	defer srv.Close()
	bad := make([]byte, 32)
	c, _ := New(Options{BaseURL: srv.URL, Caller: "pulsed", Key: bad, VTokenKey: &f.sk.PublicKey})
	_, err := c.VerifyAndConsume(context.Background(), []byte(envelope), exp)
	if e := AsError(err); e == nil || e.Code != "CALLER_UNAUTHORIZED" {
		t.Fatalf("got %v", err)
	}
}

func TestUnreachableFailsClosed(t *testing.T) {
	sk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	c, _ := New(Options{BaseURL: url, Caller: "pulsed", Key: make([]byte, 32), VTokenKey: &sk.PublicKey})
	_, err := c.VerifyAndConsume(context.Background(), []byte(envelope), exp)
	wantUnavailable(t, err)
	_, err = c.IssueChallenges(context.Background(), ChallengeRequest{UserID: "u", CredentialID: "c", ActionType: "POST_CREATE"})
	wantUnavailable(t, err)
}

func TestNewRequiresKeys(t *testing.T) {
	if _, err := New(Options{BaseURL: "http://x", Caller: "pulsed", Key: make([]byte, 8)}); err == nil {
		t.Fatal("short key / missing vtoken key must be refused")
	}
}
