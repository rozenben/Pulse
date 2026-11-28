package review

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func noRedirect() *http.Client {
	return &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func TestBrowserGetsPasswordOnlyPage(t *testing.T) {
	s, _, seen := setup(t)
	req, _ := http.NewRequest("GET", s.URL+"/chats", nil)
	req.Header.Set("Accept", "text/html,application/xhtml+xml")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 401 || resp.Header.Get("WWW-Authenticate") != "" {
		t.Fatalf("status %d www-auth %q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}
	body := string(b)
	if !strings.Contains(body, `type="password"`) || strings.Contains(strings.ToLower(body), "username") ||
		!strings.Contains(body, "Remember this device") || !strings.Contains(body, `value="/chats"`) {
		t.Fatalf("page: %s", body)
	}
	if len(*seen) != 0 {
		t.Fatal("upstream reached")
	}
}

func postLogin(t *testing.T, base, pw, next string, remember bool) *http.Response {
	t.Helper()
	f := url.Values{"password": {pw}, "next": {next}}
	if remember {
		f.Set("remember", "1")
	}
	resp, err := noRedirect().PostForm(base+LoginPath, f)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp
}

func TestLoginFormSetsCookie(t *testing.T) {
	s, _, _ := setup(t)
	if r := postLogin(t, s.URL, "wrong-password-xyz", "/", true); r.StatusCode != 401 || len(r.Cookies()) != 0 {
		t.Fatalf("wrong password: %d", r.StatusCode)
	}
	r := postLogin(t, s.URL, pw, "//evil.example/x", true)
	if r.StatusCode != 303 || r.Header.Get("Location") != "/" {
		t.Fatalf("login: %d %q", r.StatusCode, r.Header.Get("Location"))
	}
	var ck *http.Cookie
	for _, c := range r.Cookies() {
		if c.Name == CookieName {
			ck = c
		}
	}
	if ck == nil || !ck.HttpOnly || !ck.Secure || ck.SameSite != http.SameSiteLaxMode || ck.MaxAge <= 0 {
		t.Fatalf("cookie %+v", ck)
	}
	if resp, _ := authed(t, s, "GET", "/v1/conversations", "", ck); resp.StatusCode != 200 {
		t.Fatalf("api with cookie: %d", resp.StatusCode)
	}
	if resp, _ := authed(t, s, "GET", "/", "", ck); resp.StatusCode != 200 {
		t.Fatalf("page with cookie: %d", resp.StatusCode)
	}
	// Without "remember": a session cookie.
	r = postLogin(t, s.URL, pw, "/contacts", false)
	if r.Header.Get("Location") != "/contacts" {
		t.Fatalf("next: %q", r.Header.Get("Location"))
	}
	for _, c := range r.Cookies() {
		if c.Name == CookieName && c.MaxAge != 0 {
			t.Fatalf("not a session cookie: %+v", c)
		}
	}
}

func TestLoginRateLimited(t *testing.T) {
	s, _, _ := setup(t)
	for i := 0; i < loginMaxFailures; i++ {
		postLogin(t, s.URL, "wrong-password-xyz", "/", false)
	}
	// Even the right password is refused while the IP is blocked.
	if r := postLogin(t, s.URL, pw, "/", false); r.StatusCode != 429 || r.Header.Get("Retry-After") == "" {
		t.Fatalf("got %d", r.StatusCode)
	}
	req, _ := http.NewRequest("GET", s.URL+"/v1/conversations", nil)
	req.SetBasicAuth("r", pw)
	resp, _ := http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("basic auth while blocked: %d", resp.StatusCode)
	}
}

func TestSafeNext(t *testing.T) {
	for in, want := range map[string]string{"": "/", "/a?b=1": "/a?b=1", "//x.com": "/", "https://x.com": "/", "/\\x.com": "/", LoginPath: "/"} {
		if got := safeNext(in); got != want {
			t.Fatalf("%q -> %q", in, got)
		}
	}
}

func TestClientIPHeaderTrustByTunnel(t *testing.T) {
	mk := func() *http.Request {
		r, _ := http.NewRequest("POST", "/", nil)
		r.RemoteAddr = "127.0.0.1:5555"
		r.Header.Set("Cf-Connecting-Ip", "6.6.6.6")
		r.Header.Set("X-Forwarded-For", "7.7.7.7, 9.9.9.9")
		return r
	}
	cases := map[string]string{"": "127.0.0.1", "none": "127.0.0.1", "ngrok": "9.9.9.9", "cloudflared": "6.6.6.6"}
	for tun, want := range cases {
		g := &Gate{cfg: Config{Tunnel: tun}}
		if got := g.clientIP(mk()); got != want {
			t.Errorf("tunnel %q: got %s want %s", tun, got, want)
		}
	}
	// A non-loopback peer never gets header trust.
	g := &Gate{cfg: Config{Tunnel: "cloudflared"}}
	r := mk()
	r.RemoteAddr = "8.8.8.8:1"
	if got := g.clientIP(r); got != "8.8.8.8" {
		t.Errorf("remote peer: %s", got)
	}
}

// Negative: behind ngrok (or no tunnel), rotating Cf-Connecting-Ip and the
// leading X-Forwarded-For entries must not reset the per-IP limit.
func TestRateLimitNotBypassedBySpoofedHeaders(t *testing.T) {
	for _, tun := range []string{"ngrok", "none"} {
		s, _, _ := setupTunnel(t, tun)
		send := func(i int, p string) int {
			form := url.Values{"password": {p}, "next": {"/"}}
			req, _ := http.NewRequest("POST", s.URL+"/__review/login", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Cf-Connecting-Ip", "203.0.113."+itoa(i+1))
			req.Header.Set("X-Forwarded-For", "198.51.100."+itoa(i+1)+", 192.0.2.10")
			resp, err := noRedirect().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			return resp.StatusCode
		}
		for i := 0; i < loginMaxFailures; i++ {
			send(i, "wrong-password-xyz")
		}
		if c := send(99, pw); c != 429 {
			t.Fatalf("tunnel %s: correct password after spoofed rotation got %d, want 429", tun, c)
		}
	}
}
