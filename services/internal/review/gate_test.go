package review

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const pw = "correct-horse-battery"

type fakeProv struct {
	mu       sync.Mutex
	phones   []string
	owner    map[string]string
	approved []string
	names    []string
	err      error
}

func (f *fakeProv) EnsureNamed(sid, p, name string) error {
	f.mu.Lock()
	f.names = append(f.names, name)
	f.mu.Unlock()
	return f.Ensure(sid, p)
}

func (f *fakeProv) Ensure(sid, p string) error {
	f.mu.Lock()
	if f.err != nil {
		defer f.mu.Unlock()
		return f.err
	}
	f.phones = append(f.phones, p)
	if f.owner == nil {
		f.owner = map[string]string{}
	}
	if _, ok := f.owner[p]; !ok {
		f.owner[p] = sid
	}
	f.mu.Unlock()
	return nil
}

func (f *fakeProv) Owns(sid, p string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.owner[p] == sid
}

func (f *fakeProv) Approve(sid, p, qr string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.approved = append(f.approved, sid+"|"+p+"|"+qr)
	return nil
}

// upstream is a stand-in for pulsed. POST /v1/devices/link-sessions answers
// like the real endpoint (201 + {"qr","kind"}), each call with a fresh QR;
// the status and kind are adjustable per test.
type upstream struct {
	mu       sync.Mutex
	seen     []string
	linkCode int
	linkKind string
	qrs      []string
}

func (u *upstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.seen = append(u.seen, r.URL.RequestURI()+" auth="+r.Header.Get("Authorization")+" cookie="+r.Header.Get("Cookie"))
	if r.Method == http.MethodPost && r.URL.Path == "/v1/devices/link-sessions" {
		qr := fmt.Sprintf("pulse-link:v1:lnk_%04d:sha256:%064x", len(u.qrs)+1, len(u.qrs)+1)
		u.qrs = append(u.qrs, qr)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(u.linkCode)
		if u.linkCode/100 == 2 {
			json.NewEncoder(w).Encode(map[string]any{"link_session_id": "lnk_x", "qr": qr, "kind": u.linkKind, "expires_in": 300})
		} else {
			// A problem body that still carries a qr: must never be approved.
			json.NewEncoder(w).Encode(map[string]any{"code": "ONBOARDING_SCOPE", "qr": qr, "kind": "SIGNING"})
		}
		return
	}
	io.WriteString(w, "api:"+r.URL.RequestURI())
}

func (u *upstream) lastQR() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.qrs[len(u.qrs)-1]
}

func staticDir(t *testing.T) string {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "index.html"), []byte("<html>app</html>"), 0o644)
	os.WriteFile(filepath.Join(dir, "manifest.webmanifest"), []byte("{}"), 0o644)
	return dir
}

func setupUp(t *testing.T) (*httptest.Server, *fakeProv, *upstream) {
	return setupTunnel(t, "")
}

func setupTunnel(t *testing.T, tunnel string) (*httptest.Server, *fakeProv, *upstream) {
	t.Helper()
	us := &upstream{linkCode: 201, linkKind: "SIGNING"}
	up := httptest.NewServer(us)
	t.Cleanup(up.Close)
	u, _ := url.Parse(up.URL)
	fp := &fakeProv{}
	g, err := New(Config{Env: "dev", Password: pw, PublicURL: "https://x.trycloudflare.com", API: u, StaticDir: staticDir(t), Provision: fp, Tunnel: tunnel})
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewServer(g)
	t.Cleanup(s.Close)
	return s, fp, us
}

func setup(t *testing.T) (*httptest.Server, *fakeProv, *[]string) {
	s, fp, us := setupUp(t)
	return s, fp, &us.seen
}

// approvals waits for the gate's background approval goroutines to settle
// (two consecutive identical snapshots) and returns what was approved.
func (f *fakeProv) approvals() []string {
	var prev []string
	for i := 0; i < 40; i++ {
		time.Sleep(25 * time.Millisecond)
		f.mu.Lock()
		cur := append([]string(nil), f.approved...)
		f.mu.Unlock()
		if i > 3 && len(cur) == len(prev) {
			return cur
		}
		prev = cur
	}
	return prev
}

const emptyOutbox = `{"entries":[]}`

func noCode(body string) bool { return strings.TrimSpace(body) == emptyOutbox }

func TestRefusesOutsideDev(t *testing.T) {
	u, _ := url.Parse("http://127.0.0.1:1")
	for _, e := range []string{"", "prod", "production", "staging"} {
		if _, err := New(Config{Env: e, Password: pw, PublicURL: "https://a.b", API: u}); err != ErrNotDev {
			t.Fatalf("env %q: want ErrNotDev, got %v", e, err)
		}
	}
	if _, err := New(Config{Env: "dev", Password: "short", PublicURL: "https://a.b", API: u}); err == nil {
		t.Fatal("short password accepted")
	}
}

func TestEveryRouteNeedsPassword(t *testing.T) {
	s, _, seen := setup(t)
	for _, p := range []string{"/", "/index.html", "/manifest.webmanifest", "/sw.js", "/v1/conversations", "/v1/ws", "/v1/dev/outbox", "/healthz", "/v1/dev/clock"} {
		for _, auth := range []string{"", "wrong-password-123"} {
			req, _ := http.NewRequest("GET", s.URL+p, nil)
			if auth != "" {
				req.SetBasicAuth("review", auth)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != 401 || resp.Header.Get("WWW-Authenticate") != "" {
				t.Fatalf("%s auth=%q: got %d", p, auth, resp.StatusCode)
			}
		}
	}
	// A forged cookie is not a session.
	req, _ := http.NewRequest("GET", s.URL+"/v1/conversations", nil)
	req.AddCookie(&http.Cookie{Name: CookieName, Value: "abc.def"})
	resp, _ := http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("forged cookie: %d", resp.StatusCode)
	}
	if len(*seen) != 0 {
		t.Fatalf("upstream reached without password: %v", *seen)
	}
}

func TestPasswordThenCookie(t *testing.T) {
	s, _, seen := setup(t)
	req, _ := http.NewRequest("GET", s.URL+"/", nil)
	req.SetBasicAuth("anyone", pw)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(b), "app") {
		t.Fatalf("got %d %s", resp.StatusCode, b)
	}
	var ck *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == CookieName {
			ck = c
		}
	}
	if ck == nil || !ck.HttpOnly || !ck.Secure {
		t.Fatalf("cookie: %+v", ck)
	}
	req, _ = http.NewRequest("GET", s.URL+"/v1/conversations", nil)
	req.AddCookie(ck)
	req.AddCookie(&http.Cookie{Name: "other", Value: "1"})
	resp, _ = http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("cookie session: %d", resp.StatusCode)
	}
	last := (*seen)[len(*seen)-1]
	if strings.Contains(last, CookieName) || !strings.Contains(last, "other=1") {
		t.Fatalf("review cookie forwarded or other cookies dropped: %s", last)
	}
	// The password itself is never forwarded upstream.
	req, _ = http.NewRequest("GET", s.URL+"/v1/conversations", nil)
	req.SetBasicAuth("x", pw)
	resp, _ = http.DefaultClient.Do(req)
	resp.Body.Close()
	if l := (*seen)[len(*seen)-1]; !strings.Contains(l, "auth= ") {
		t.Fatalf("basic auth forwarded: %s", l)
	}
	// SPA fallback.
	req, _ = http.NewRequest("GET", s.URL+"/some/route", nil)
	req.AddCookie(ck)
	resp, _ = http.DefaultClient.Do(req)
	b, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(b), "app") {
		t.Fatalf("fallback: %s", b)
	}
}

func authed(t *testing.T, s *httptest.Server, method, p, body string, ck *http.Cookie) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest(method, s.URL+p, strings.NewReader(body))
	if ck != nil {
		req.AddCookie(ck)
	} else {
		req.SetBasicAuth("r", pw)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

func TestOutboxScopedToBrowserHandleAndClockDisabled(t *testing.T) {
	s, fp, seen := setup(t)
	resp, _ := authed(t, s, "GET", "/", "", nil)
	ck := resp.Cookies()[0]
	// Before signing up: no entries at all, and upstream is not asked.
	_, b := authed(t, s, "GET", "/v1/dev/outbox?limit=100", "", ck)
	if !noCode(b) {
		t.Fatalf("outbox before sign-up: %s", b)
	}
	n := len(*seen)
	authed(t, s, "POST", "/v1/onboarding/sessions", `{"handle":"+44 7700 900123"}`, ck)
	if len(fp.phones) != 1 || fp.phones[0] != "+447700900123" {
		t.Fatalf("provision: %v", fp.phones)
	}
	// Any recipient the visitor asks for is replaced by their own handle.
	_, b = authed(t, s, "GET", "/v1/dev/outbox?limit=5&recipient=%2B15550000001", "", ck)
	if !strings.Contains(b, "recipient=%2B447700900123") || strings.Contains(b, "15550000001") {
		t.Fatalf("outbox not scoped: %s", b)
	}
	if len(*seen) != n+2 {
		t.Fatalf("unexpected upstream calls: %v", (*seen)[n:])
	}
	// Another browser sees nothing.
	resp2, _ := authed(t, s, "GET", "/", "", nil)
	_, b = authed(t, s, "GET", "/v1/dev/outbox", "", resp2.Cookies()[0])
	if !noCode(b) {
		t.Fatalf("other browser sees outbox: %s", b)
	}
	// Emails are scoped but never provisioned.
	authed(t, s, "POST", "/v1/onboarding/sessions", `{"handle":"A@Example.com"}`, ck)
	if len(fp.phones) != 1 {
		t.Fatalf("email provisioned: %v", fp.phones)
	}
	r, _ := authed(t, s, "POST", "/v1/dev/clock/advance", `{"seconds":3600}`, ck)
	if r.StatusCode != 403 {
		t.Fatalf("clock advance: %d", r.StatusCode)
	}
}

func sidOf(c *http.Cookie) string { return strings.SplitN(c.Value, ".", 2)[0] }

func TestLinkSessionApprovedOnlyForOwningBrowser(t *testing.T) {
	s, fp, us := setupUp(t)
	ra, _ := authed(t, s, "GET", "/", "", nil)
	rb, _ := authed(t, s, "GET", "/", "", nil)
	a, b := ra.Cookies()[0], rb.Cookies()[0]
	const ph = "+447700900555"
	authed(t, s, "POST", "/v1/onboarding/sessions", `{"handle":"`+ph+`"}`, a)
	authed(t, s, "POST", "/v1/onboarding/sessions", `{"handle":"`+ph+`"}`, b)
	// Browser B typed A's number: it must not see A's OTP, and is told why.
	_, body := authed(t, s, "GET", "/v1/dev/outbox", "", b)
	var ob struct {
		Entries []any   `json:"entries"`
		Notice  *Notice `json:"review_notice"`
	}
	if err := json.Unmarshal([]byte(body), &ob); err != nil || len(ob.Entries) != 0 || ob.Notice == nil || ob.Notice.Code != "NUMBER_IN_USE" {
		t.Fatalf("foreign browser outbox: %s", body)
	}

	// The foreign browser gets a real link session from upstream (so the
	// gate reaches its ownership check) and it is NOT approved.
	r, body := authed(t, s, "POST", "/v1/devices/link-sessions", `{}`, b)
	if r.StatusCode != 201 || !strings.Contains(body, us.lastQR()) {
		t.Fatalf("link-session response not passed through: %d %s", r.StatusCode, body)
	}
	if got := fp.approvals(); len(got) != 0 {
		t.Fatalf("approved for foreign browser: %v", got)
	}

	// The owning browser: exactly one approval, of exactly the returned QR.
	r, body = authed(t, s, "POST", "/v1/devices/link-sessions", `{}`, a)
	qr1 := us.lastQR()
	if r.StatusCode != 201 || !strings.Contains(body, qr1) {
		t.Fatalf("owner link-session: %d %s", r.StatusCode, body)
	}
	want := []string{sidOf(a) + "|" + ph + "|" + qr1}
	if got := fp.approvals(); len(got) != 1 || got[0] != want[0] {
		t.Fatalf("owner approvals: got %v want %v", got, want)
	}

	// A non-2xx upstream answer is never approved, even if it carries a qr.
	us.mu.Lock()
	us.linkCode = 403
	us.mu.Unlock()
	if r, _ := authed(t, s, "POST", "/v1/devices/link-sessions", `{}`, a); r.StatusCode != 403 {
		t.Fatalf("upstream status not passed through: %d", r.StatusCode)
	}
	if got := fp.approvals(); len(got) != 1 {
		t.Fatalf("approved a failed link session: %v", got)
	}
	// Only SIGNING link sessions are approved (never a companion).
	us.mu.Lock()
	us.linkCode, us.linkKind = 201, "COMPANION"
	us.mu.Unlock()
	authed(t, s, "POST", "/v1/devices/link-sessions", `{}`, a)
	if got := fp.approvals(); len(got) != 1 {
		t.Fatalf("approved a non-SIGNING link session: %v", got)
	}
	// And a second good one from the owner is approved with its own QR.
	us.mu.Lock()
	us.linkKind = "SIGNING"
	us.mu.Unlock()
	authed(t, s, "POST", "/v1/devices/link-sessions", `{}`, a)
	qr2 := us.lastQR()
	if got := fp.approvals(); len(got) != 2 || got[1] != sidOf(a)+"|"+ph+"|"+qr2 || qr2 == qr1 {
		t.Fatalf("second approval: %v", got)
	}
	// A browser that never signed up at all is not approved either.
	rc, _ := authed(t, s, "GET", "/", "", nil)
	authed(t, s, "POST", "/v1/devices/link-sessions", `{}`, rc.Cookies()[0])
	if got := fp.approvals(); len(got) != 2 {
		t.Fatalf("approved without a sign-up: %v", got)
	}
}

func notice(t *testing.T, body string) string {
	t.Helper()
	var ob struct {
		Entries []any   `json:"entries"`
		Notice  *Notice `json:"review_notice"`
	}
	if err := json.Unmarshal([]byte(body), &ob); err != nil || len(ob.Entries) != 0 {
		t.Fatalf("expected an empty outbox, got %s", body)
	}
	if ob.Notice == nil {
		return ""
	}
	if len(ob.Notice.Message) < 20 {
		t.Fatalf("notice without a message: %s", body)
	}
	return ob.Notice.Code
}

func TestNoSilentHangWhenNoCodeWillAppear(t *testing.T) {
	s, fp, _ := setupUp(t)
	r, _ := authed(t, s, "GET", "/", "", nil)
	ck := r.Cookies()[0]
	// An email cannot be auto-provisioned.
	authed(t, s, "POST", "/v1/onboarding/sessions", `{"handle":"a@example.com"}`, ck)
	_, b := authed(t, s, "GET", "/v1/dev/outbox", "", ck)
	if c := notice(t, b); c != "PHONE_REQUIRED" {
		t.Fatalf("email: %s", b)
	}
	// Provisioning failed.
	fp.mu.Lock()
	fp.err = errors.New("boom")
	fp.mu.Unlock()
	authed(t, s, "POST", "/v1/onboarding/sessions", `{"handle":"+447700900777"}`, ck)
	_, b = authed(t, s, "GET", "/v1/dev/outbox", "", ck)
	if c := notice(t, b); c != "PROVISION_FAILED" {
		t.Fatalf("failed provisioning: %s", b)
	}
	// A retry that succeeds clears the notice and shows the (scoped) outbox.
	fp.mu.Lock()
	fp.err = nil
	fp.mu.Unlock()
	authed(t, s, "POST", "/v1/onboarding/sessions", `{"handle":"+447700900777"}`, ck)
	_, b = authed(t, s, "GET", "/v1/dev/outbox", "", ck)
	if !strings.Contains(b, "recipient=%2B447700900777") {
		t.Fatalf("owner outbox after retry: %s", b)
	}
}

func newGate(t *testing.T, password, keyFile string) *httptest.Server {
	t.Helper()
	up := httptest.NewServer(&upstream{linkCode: 201, linkKind: "SIGNING"})
	t.Cleanup(up.Close)
	u, _ := url.Parse(up.URL)
	g, err := New(Config{Env: "dev", Password: password, PublicURL: "https://stable.example", API: u, StaticDir: staticDir(t), KeyFile: keyFile})
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewServer(g)
	t.Cleanup(s.Close)
	return s
}

func get(t *testing.T, s *httptest.Server, ck *http.Cookie, password string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest("GET", s.URL+"/v1/conversations", nil)
	if ck != nil {
		req.AddCookie(ck)
	}
	if password != "" {
		req.SetBasicAuth("r", password)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}

func TestCookieKeyPersistsAcrossRestartAndPasswordChange(t *testing.T) {
	kf := filepath.Join(t.TempDir(), "state", "gate.key")
	s1 := newGate(t, pw, kf)
	ck := get(t, s1, nil, pw).Cookies()[0]
	st, err := os.Stat(kf)
	if err != nil || st.Mode().Perm() != 0o600 || st.Size() != 32 {
		t.Fatalf("key file: %v %v", st, err)
	}
	s1.Close()

	// Restart, same key file and password: the browser is still known.
	s2 := newGate(t, pw, kf)
	r := get(t, s2, ck, "")
	if r.StatusCode != 200 || len(r.Cookies()) != 0 {
		t.Fatalf("cookie after restart: %d %v", r.StatusCode, r.Cookies())
	}
	s2.Close()

	// Restart with a NEW password: the old cookie alone is not enough...
	const pw2 = "another-long-password"
	s3 := newGate(t, pw2, kf)
	if r := get(t, s3, ck, ""); r.StatusCode != 401 {
		t.Fatalf("old cookie accepted after a password change: %d", r.StatusCode)
	}
	if r := get(t, s3, ck, pw); r.StatusCode != 401 {
		t.Fatalf("old password accepted: %d", r.StatusCode)
	}
	// ...but with the new password the browser keeps its review-session id.
	r = get(t, s3, ck, pw2)
	if r.StatusCode != 200 || len(r.Cookies()) != 1 || sidOf(r.Cookies()[0]) != sidOf(ck) {
		t.Fatalf("re-auth: %d %v", r.StatusCode, r.Cookies())
	}
	ck3 := r.Cookies()[0]
	if r := get(t, s3, ck3, ""); r.StatusCode != 200 {
		t.Fatalf("renewed cookie: %d", r.StatusCode)
	}
	// A tampered id is a stranger: new id, and only with the password.
	forged := &http.Cookie{Name: CookieName, Value: "x" + ck3.Value}
	if r := get(t, s3, forged, ""); r.StatusCode != 401 {
		t.Fatalf("forged cookie: %d", r.StatusCode)
	}
	if r := get(t, s3, forged, pw2); r.StatusCode != 200 || sidOf(r.Cookies()[0]) == sidOf(forged) {
		t.Fatalf("forged id adopted: %v", r.Cookies())
	}
	s3.Close()

	// A different installation (other key) does not know the browser.
	s4 := newGate(t, pw2, filepath.Join(t.TempDir(), "gate.key"))
	if r := get(t, s4, ck3, ""); r.StatusCode != 401 {
		t.Fatalf("cookie from another installation accepted: %d", r.StatusCode)
	}
}

func TestOnboardingDisplayNamePassedToProvisioner(t *testing.T) {
	s, fp, _ := setup(t)
	resp, _ := authed(t, s, "GET", "/", "", nil)
	ck := resp.Cookies()[0]
	authed(t, s, "POST", "/v1/onboarding/sessions", `{"handle":"+447700900555","display_name":"דני כהן"}`, ck)
	if len(fp.names) != 1 || fp.names[0] != "דני כהן" || len(fp.phones) != 1 {
		t.Fatalf("display name not passed: %v %v", fp.names, fp.phones)
	}
	// Without a name the plain Ensure path is used.
	authed(t, s, "POST", "/v1/onboarding/sessions", `{"handle":"+447700900556"}`, ck)
	if len(fp.names) != 1 || len(fp.phones) != 2 {
		t.Fatalf("unnamed: %v %v", fp.names, fp.phones)
	}
}
