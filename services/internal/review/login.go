package review

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// LoginPath is where the password-only page posts to. Unauthenticated
// browsers navigating to any page get the login page (no WWW-Authenticate
// header is ever sent, so browsers never show a username/password dialog).
const LoginPath = "/__review/login"

// Brute-force limits for wrong passwords, per client IP.
const (
	loginMaxFailures = 8
	loginWindow      = 10 * time.Minute
)

// limiter counts failed password attempts per client IP in a fixed window.
type limiter struct {
	mu   sync.Mutex
	now  func() time.Time
	hits map[string]*bucket
}

type bucket struct {
	n     int
	start time.Time
}

func newLimiter() *limiter { return &limiter{now: time.Now, hits: map[string]*bucket{}} }

// blocked reports whether ip has used up its failures (and when it may retry).
func (l *limiter) blocked(ip string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.hits[ip]
	if b == nil {
		return false, 0
	}
	if el := l.now().Sub(b.start); el >= loginWindow {
		delete(l.hits, ip)
		return false, 0
	} else if b.n >= loginMaxFailures {
		return true, loginWindow - el
	}
	return false, 0
}

func (l *limiter) fail(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.hits) > 100_000 {
		l.hits = map[string]*bucket{}
	}
	b := l.hits[ip]
	if b == nil || l.now().Sub(b.start) >= loginWindow {
		b = &bucket{start: l.now()}
		l.hits[ip] = b
	}
	b.n++
}

// clientIP returns the address used for brute-force accounting. Proxy
// headers are honoured only when the TCP peer is loopback (the tunnel) and
// only the header the configured tunnel itself sets:
//   - cloudflared: Cf-Connecting-Ip (Cloudflare overwrites any client value);
//   - ngrok: the LAST X-Forwarded-For hop (earlier hops are client-supplied);
//   - anything else (none/unset): the TCP peer only.
func (g *Gate) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return host
	}
	switch g.cfg.Tunnel {
	case "cloudflared":
		if v := strings.TrimSpace(r.Header.Get("Cf-Connecting-Ip")); v != "" {
			return v
		}
	case "ngrok":
		xs := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
		if v := strings.TrimSpace(xs[len(xs)-1]); v != "" {
			return v
		}
	}
	return host
}

func wantsHTML(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	p := r.URL.Path
	if p == "/v1" || strings.HasPrefix(p, "/v1/") || p == "/healthz" {
		return false
	}
	return strings.Contains(r.Header.Get("Accept"), "text/html") || r.Header.Get("Accept") == ""
}

// safeNext keeps only same-origin absolute paths (no open redirect).
func safeNext(s string) string {
	if s == "" || !strings.HasPrefix(s, "/") || strings.HasPrefix(s, "//") || strings.HasPrefix(s, "/\\") || strings.HasPrefix(s, LoginPath) {
		return "/"
	}
	if u, err := url.Parse(s); err != nil || u.Host != "" || u.Scheme != "" {
		return "/"
	}
	return s
}

// unauthorized answers a request that has neither a valid cookie nor the
// password: the login page for browser navigations, JSON otherwise.
func (g *Gate) unauthorized(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if wantsHTML(r) {
		g.loginPage(w, http.StatusUnauthorized, r.URL.RequestURI(), "")
		return
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(map[string]string{"code": "REVIEW_PASSWORD_REQUIRED",
		"title": "Pulse review: password required (open the site in a browser to sign in)"})
}

// login handles GET (page) and POST (password) on LoginPath.
func (g *Gate) login(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		g.loginPage(w, http.StatusOK, r.URL.Query().Get("next"), "")
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ip := g.clientIP(r)
	if bl, retry := g.limit.blocked(ip); bl {
		w.Header().Set("Retry-After", itoa(int(retry.Seconds())+1))
		g.loginPage(w, http.StatusTooManyRequests, r.FormValue("next"),
			"Too many wrong passwords. Try again in a few minutes.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		g.loginPage(w, http.StatusBadRequest, "", "Bad request.")
		return
	}
	next := r.PostFormValue("next")
	if !g.checkPassword(r.PostFormValue("password")) {
		g.limit.fail(ip)
		g.loginPage(w, http.StatusUnauthorized, next, "That password is not right.")
		return
	}
	sid, known, _ := g.session(r)
	if !known {
		var err error
		if sid, err = newSID(); err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
	}
	g.setCookie(w, sid, r.PostFormValue("remember") != "")
	http.Redirect(w, r, safeNext(next), http.StatusSeeOther)
}

func newSID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// setCookie issues the signed review cookie; remember=false makes it a
// browser-session cookie.
func (g *Gate) setCookie(w http.ResponseWriter, sid string, remember bool) {
	c := &http.Cookie{Name: CookieName, Value: g.cookieValue(sid), Path: "/",
		HttpOnly: true, Secure: g.secure, SameSite: http.SameSiteLaxMode}
	if remember {
		c.MaxAge = 30 * 24 * 3600
	}
	http.SetCookie(w, c)
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

var loginTmpl = template.Must(template.New("login").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="robots" content="noindex"><meta name="theme-color" content="#5b4bff">
<title>Pulse review · Sign in</title>
<style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;
font:16px/1.4 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:linear-gradient(160deg,#5b4bff,#9b5cff);color:#1b1b2f;padding:16px}
.card{background:#fff;border-radius:20px;box-shadow:0 10px 40px rgba(0,0,0,.2);padding:28px 22px;width:100%;max-width:380px}
.logo{display:flex;align-items:center;gap:10px;font-weight:700;font-size:22px;margin-bottom:6px}
.dot{width:34px;height:34px;border-radius:50%;background:#5b4bff;display:inline-block}
p{color:#555;margin:4px 0 18px}label{display:block;font-weight:600;margin-bottom:6px}
input[type=password]{width:100%;font-size:17px;padding:12px 14px;border:1px solid #ccc;border-radius:12px}
.rem{display:flex;align-items:center;gap:8px;margin:14px 0;font-weight:400}
button{width:100%;font-size:17px;padding:13px;border:0;border-radius:12px;background:#5b4bff;color:#fff;font-weight:600}
.err{background:#ffe9e9;color:#a40000;padding:10px 12px;border-radius:10px;margin-bottom:12px}
</style></head><body><main class="card">
<div class="logo"><span class="dot"></span>Pulse</div>
<p>This is a private review. Enter the review password to continue.</p>
{{if .Err}}<div class="err" role="alert" id="err">{{.Err}}</div>{{end}}
<form method="post" action="{{.Action}}">
<input type="hidden" name="next" value="{{.Next}}">
<label for="password">Password</label>
<input id="password" name="password" type="password" autocomplete="current-password" required autofocus>
<label class="rem"><input type="checkbox" name="remember" value="1" checked> Remember this device</label>
<button type="submit">Continue</button>
</form></main></body></html>`))

func (g *Gate) loginPage(w http.ResponseWriter, status int, next, errMsg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = loginTmpl.Execute(w, map[string]string{"Action": LoginPath, "Next": safeNext(next), "Err": errMsg})
}
