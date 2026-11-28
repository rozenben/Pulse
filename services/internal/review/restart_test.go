package review

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// run is one start of pulse-review: Reconcile, then the gate, on shared
// on-disk state (helper state + cookie key) and a shared "database".
func (w *world) run(t *testing.T, us *upstream, origin, password string, reset bool) (*httptest.Server, int) {
	t.Helper()
	up := httptest.NewServer(us)
	t.Cleanup(up.Close)
	u, _ := url.Parse(up.URL)
	d := w.start(t, origin)
	d.API = up.URL
	n, err := d.Reconcile(context.Background(), reset)
	if err != nil {
		t.Fatal(err)
	}
	g, err := New(Config{Env: "dev", Password: password, PublicURL: origin, API: u, StaticDir: staticDir(t),
		Provision: d, KeyFile: filepath.Join(w.dir, "..", "gate.key"), Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewServer(g)
	t.Cleanup(s.Close)
	return s, n
}

func (w *world) approves() int { return w.r.count("approve ") }

// waitApproves waits for the background approval goroutine.
func (w *world) waitApproves(t *testing.T, want int) {
	t.Helper()
	for i := 0; i < 80 && w.approves() < want; i++ {
		time.Sleep(25 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if got := w.approves(); got != want {
		t.Fatalf("approve calls: got %d want %d: %v", got, want, w.r.calls)
	}
}

// signUp drives the requests the web app makes; it reports whether the
// browser was shown its code, and the link QR it was given.
func signUp(t *testing.T, s *httptest.Server, ck *http.Cookie, us *upstream, phone string) (codeShown bool, noticeCode string) {
	t.Helper()
	authedPw(t, s, "POST", "/v1/onboarding/sessions", `{"handle":"`+phone+`"}`, ck, "")
	_, ob := authedPw(t, s, "GET", "/v1/dev/outbox?order=desc", "", ck, "")
	if strings.HasPrefix(ob, "api:") { // forwarded to pulsed, scoped to this number
		if !strings.Contains(ob, "recipient="+url.QueryEscape(phone)) {
			t.Fatalf("outbox not scoped: %s", ob)
		}
		codeShown = true
	} else {
		noticeCode = notice(t, ob)
	}
	authedPw(t, s, "POST", "/v1/devices/link-sessions", `{}`, ck, "")
	return codeShown, noticeCode
}

func authedPw(t *testing.T, s *httptest.Server, method, p, body string, ck *http.Cookie, password string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest(method, s.URL+p, strings.NewReader(body))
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
	defer resp.Body.Close()
	b := new(strings.Builder)
	buf := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			break
		}
	}
	if resp.StatusCode == 401 {
		t.Fatalf("%s %s: 401", method, p)
	}
	return resp, b.String()
}

func browser(t *testing.T, s *httptest.Server, password string) *http.Cookie {
	t.Helper()
	r, _ := authedPw(t, s, "GET", "/", "", nil, password)
	return r.Cookies()[0]
}

// The reviewer's scenario: run public review, sign up with a real number,
// stop, run it again, and sign up with the same number.
func TestStopRestartAndSignUpAgainWithTheSameNumber(t *testing.T) {
	w := newWorld(t)
	us := &upstream{linkCode: 201, linkKind: "SIGNING"}
	const ph = "+447700900999"
	const stable = "https://stable.ngrok.example"

	// Run 1.
	s1, n := w.run(t, us, stable, pw, false)
	if n != 0 {
		t.Fatalf("fresh start retired %d", n)
	}
	a := browser(t, s1, pw)
	if shown, _ := signUp(t, s1, a, us, ph); !shown {
		t.Fatal("run 1: no code for the first sign-up")
	}
	w.waitApproves(t, 1)
	if !strings.HasSuffix(w.r.calls[len(w.r.calls)-1], "--qr "+us.lastQR()) {
		t.Fatalf("approved another QR: %v", w.r.calls)
	}
	s1.Close()

	// Run 2: SAME origin (ngrok static domain), a new generated password.
	// The same browser (its cookie + the new password) signs in again with
	// the same number: code shown, link approved, no second account.
	const pw2 = "second-run-password"
	s2, n := w.run(t, us, stable, pw2, false)
	if n != 0 || len(w.retired) != 0 {
		t.Fatalf("same-origin restart retired accounts: %d %v", n, w.retired)
	}
	r, _ := authedPw(t, s2, "GET", "/", "", a, pw2)
	a2 := r.Cookies()[0]
	if sidOf(a2) != sidOf(a) {
		t.Fatal("browser lost its review-session id across the restart")
	}
	if shown, nc := signUp(t, s2, a2, us, ph); !shown {
		t.Fatalf("run 2: the owning browser got no code (notice %q)", nc)
	}
	w.waitApproves(t, 2)
	if w.r.count("create") != 1 {
		t.Fatalf("a second account was created: %v", w.r.calls)
	}
	// A page that was mid sign-up when the gate restarted resumes at the code
	// step without a new onboarding request: the owner still gets its code...
	s2b, _ := w.run(t, us, stable, pw2, false)
	if _, ob := authedPw(t, s2b, "GET", "/v1/dev/outbox?recipient="+url.QueryEscape(ph), "", a2, ""); !strings.Contains(ob, "recipient="+url.QueryEscape(ph)) {
		t.Fatalf("owner resuming after a restart: %s", ob)
	}
	// ...and anyone else resuming is told to start over, never shown a code.
	x := browser(t, s2b, pw2)
	if _, ob := authedPw(t, s2b, "GET", "/v1/dev/outbox?recipient="+url.QueryEscape(ph), "", x, ""); notice(t, ob) != "START_OVER" {
		t.Fatalf("stranger resuming after a restart: %s", ob)
	}
	authedPw(t, s2b, "POST", "/v1/devices/link-sessions", `{}`, x, "")
	w.waitApproves(t, 2)
	s2b.Close()
	// A different browser can never claim the live account on this origin,
	// and is told so instead of waiting forever.
	c := browser(t, s2, pw2)
	if shown, nc := signUp(t, s2, c, us, ph); shown || nc != "NUMBER_IN_USE" {
		t.Fatalf("run 2: foreign browser: shown=%v notice=%q", shown, nc)
	}
	w.waitApproves(t, 2)
	s2.Close()

	// Run 3: a NEW origin (every Cloudflare quick tunnel). No browser has a
	// cookie or a usable passkey there, so the old account is retired and
	// the number released; a fresh browser signs up with it again.
	s3, n := w.run(t, us, "https://fresh-words.trycloudflare.com", "third-run-password", false)
	if n != 1 || len(w.retired) != 1 || w.retired[0] != ph+"|usr_1" {
		t.Fatalf("new-origin restart: retired %d %v", n, w.retired)
	}
	d := browser(t, s3, "third-run-password")
	if shown, nc := signUp(t, s3, d, us, ph); !shown {
		t.Fatalf("run 3: sign-up with a previously used number dead-ends (notice %q)", nc)
	}
	w.waitApproves(t, 3)
	if w.r.count("create") != 2 || w.r.accounts[ph] != "usr_2" {
		t.Fatalf("run 3: %v %v", w.r.calls, w.r.accounts)
	}
	if !strings.HasSuffix(w.r.calls[len(w.r.calls)-1], "--qr "+us.lastQR()) {
		t.Fatalf("approved another QR: %v", w.r.calls)
	}
	s3.Close()

	// Run 4: same origin as run 3 with PULSE_REVIEW_RESET=1 (documented reset).
	s4, n := w.run(t, us, "https://fresh-words.trycloudflare.com", "fourth-run-password", true)
	if n != 1 {
		t.Fatalf("explicit reset retired %d", n)
	}
	e := browser(t, s4, "fourth-run-password")
	if shown, _ := signUp(t, s4, e, us, ph); !shown {
		t.Fatal("run 4: sign-up after an explicit reset failed")
	}
	w.waitApproves(t, 4)
}
