// Package review implements the DEV-ONLY "public review" front door
// (milestone PUB1): one HTTP listener that sits behind a public tunnel
// (cloudflared / ngrok) and
//
//   - requires the review password (HTTP basic auth) on every request —
//     pages, API and the WebSocket — and then remembers the browser with
//     an HttpOnly signed cookie (browsers do not reliably replay basic
//     credentials on WebSocket handshakes or manifest fetches). The cookie
//     carries a stable review-session id (signed with a key persisted in
//     the gitignored state dir, so a restart on the same origin keeps the
//     browser's identity) and a separate proof that the browser presented
//     the CURRENT password: after the password changes, the old cookie no
//     longer authenticates, but the same browser keeps its id once it has
//     entered the new password;
//   - serves the built web app (static, with SPA fallback) and reverse
//     proxies /v1 (REST + WebSocket) to pulsed;
//   - narrows the dev outbox to the handle this browser is signing up with;
//   - disables the test-clock advance endpoint;
//   - optionally auto-provisions a simulated primary for a phone number
//     with no account and approves that browser's link session.
//
// It refuses to start unless PULSE_ENV=dev. It never touches assertions:
// every gated write still carries the browser's own WebAuthn assertion and
// is verified by the BAV behind pulsed.
package review

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// CookieName is the review-session cookie.
const CookieName = "pulse_review"

// NamedProvisioner optionally creates the primary with the display name
// the browser signs up with, so the account's @username is name-based.
type NamedProvisioner interface {
	EnsureNamed(sid, phone, displayName string) error
}

// Provisioner creates simulated primaries for new phone numbers.
type Provisioner interface {
	// Ensure is called before an onboarding session for phone is forwarded
	// by review session sid; it binds a newly created primary to sid.
	Ensure(sid, phone string) error
	// Owns reports whether sid created phone's simulated primary.
	Owns(sid, phone string) bool
	// Approve approves exactly the link session qr if sid owns phone.
	Approve(sid, phone, qr string) error
}

// Config configures the gate. Env must be "dev".
type Config struct {
	Env       string
	Password  string
	PublicURL string   // scheme://host the visitors use
	API       *url.URL // pulsed
	StaticDir string   // built web app (web/build)
	Provision Provisioner
	// KeyFile persists the cookie-signing key (0600) so review sessions, and
	// with them the ownership of auto-provisioned numbers, survive a restart
	// on the same public origin. Empty: an ephemeral key (tests).
	KeyFile string
	// Tunnel names the reverse tunnel in front of the gate (cloudflared,
	// ngrok, none); it decides which forwarding header is trusted.
	Tunnel string
	Logf   func(string, ...any)
}

// Notice is the on-page explanation the gate adds to the (scoped) dev outbox
// response when it will not show this browser a code.
type Notice struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Notices (review mode only; the page shows Message under the code field).
var (
	NoticeInUse = Notice{"NUMBER_IN_USE", "This number already has a Pulse account that was set up from a different browser, " +
		"so this browser cannot be signed in automatically and no code is shown here. " +
		"Use the browser you signed up with, or tap \"Start over\" and use a different number. " +
		"(The person running the review can release all review numbers by restarting with PULSE_REVIEW_RESET=1.)"}
	NoticeFailed = Notice{"PROVISION_FAILED", "The review helper could not set up a simulated phone for this number. " +
		"Tap \"Start over\" and try again in a moment."}
	NoticeStartOver = Notice{"START_OVER", "Pulse review was restarted while you were signing up, so this code step is out of date. " +
		"Tap \"Start over\" and enter your number again."}
	NoticePhoneOnly = Notice{"PHONE_REQUIRED", "In public review mode, sign up with a phone number (in international format, " +
		"for example +44 7700 900123). Tap \"Start over\" and enter your number."}
)

// Gate is the review front door.
type Gate struct {
	cfg    Config
	key    []byte
	secure bool
	proxy  *httputil.ReverseProxy
	mu     sync.Mutex
	limit  *limiter
	handle map[string]string // review session id -> handle being signed up
	failed map[string]bool   // review session id -> provisioning its handle failed
}

// ErrNotDev is returned when the gate is configured outside PULSE_ENV=dev.
var ErrNotDev = errors.New("review mode refuses to start: PULSE_ENV must be dev (the password gate and auto-provisioned primaries are dev/review-only)")

// New validates cfg and builds the gate.
func New(cfg Config) (*Gate, error) {
	if cfg.Env != "dev" {
		return nil, ErrNotDev
	}
	if len(cfg.Password) < 12 {
		return nil, errors.New("review password must be at least 12 characters")
	}
	if cfg.API == nil {
		return nil, errors.New("API upstream required")
	}
	pu, err := url.Parse(cfg.PublicURL)
	if err != nil || pu.Host == "" || (pu.Scheme != "https" && pu.Scheme != "http") {
		return nil, errors.New("public URL must be scheme://host")
	}
	if cfg.Logf == nil {
		cfg.Logf = log.Printf
	}
	key, err := loadOrCreateKey(cfg.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("review cookie key: %w", err)
	}
	g := &Gate{cfg: cfg, key: key, secure: pu.Scheme == "https", limit: newLimiter(), handle: map[string]string{}, failed: map[string]bool{}}
	rp := httputil.NewSingleHostReverseProxy(cfg.API)
	base := rp.Director
	rp.Director = func(r *http.Request) {
		host := r.Host
		base(r)
		// pulsed derives nothing security-relevant from Host (it uses the
		// configured PULSE_PUBLIC_URL for DPoP htu); keep the visitor's.
		r.Host = host
		r.Header.Del("Authorization-Review")
		stripReviewCookie(r)
	}
	rp.FlushInterval = -1
	g.proxy = rp
	return g, nil
}

// stripReviewCookie removes our cookie (and only it) before forwarding.
func stripReviewCookie(r *http.Request) {
	cs := r.Cookies()
	r.Header.Del("Cookie")
	for _, c := range cs {
		if c.Name != CookieName {
			r.AddCookie(c)
		}
	}
}

// loadOrCreateKey reads the 32-byte cookie key from path, creating it
// (0600, parent 0700) when absent or unusable. An empty path yields an
// ephemeral key.
func loadOrCreateKey(path string) ([]byte, error) {
	key := make([]byte, 32)
	if path != "" {
		b, err := os.ReadFile(path)
		if err == nil && len(b) == len(key) {
			_ = os.Chmod(path, 0o600)
			return b, nil
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if path == "" {
		return key, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, key, 0o600); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, path); err != nil {
		return nil, err
	}
	return key, nil
}

func (g *Gate) mac(domain, msg string) string {
	m := hmac.New(sha256.New, g.key)
	m.Write([]byte(domain + "\x00" + msg))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// sign binds a review-session id to this installation (identity only).
func (g *Gate) sign(sid string) string { return g.mac("PULSE-REVIEW-v1", sid) }

// authTag proves the browser holding sid presented the current password.
func (g *Gate) authTag(sid string) string {
	p := sha256.Sum256([]byte(g.cfg.Password))
	return g.mac("PULSE-REVIEW-AUTH-v1", sid+"\x00"+base64.RawURLEncoding.EncodeToString(p[:]))
}

func (g *Gate) cookieValue(sid string) string { return sid + "." + g.sign(sid) + "." + g.authTag(sid) }

// session parses the review cookie. known: sid is a review-session id this
// installation issued. authed: it was also issued for the current password.
func (g *Gate) session(r *http.Request) (sid string, known, authed bool) {
	c, err := r.Cookie(CookieName)
	if err != nil {
		return "", false, false
	}
	parts := strings.Split(c.Value, ".")
	if len(parts) != 3 || parts[0] == "" || !hmac.Equal([]byte(parts[1]), []byte(g.sign(parts[0]))) {
		return "", false, false
	}
	return parts[0], true, hmac.Equal([]byte(parts[2]), []byte(g.authTag(parts[0])))
}

// passwordOK accepts HTTP basic auth (non-browser clients: scripts, tests).
// Wrong passwords count against the per-IP brute-force limit.
func (g *Gate) passwordOK(r *http.Request) bool {
	_, pw, ok := r.BasicAuth()
	if !ok {
		return false
	}
	ip := g.clientIP(r)
	if bl, _ := g.limit.blocked(ip); bl {
		return false
	}
	if !g.checkPassword(pw) {
		g.limit.fail(ip)
		return false
	}
	return true
}

// checkPassword compares in constant time (over fixed-length digests).
func (g *Gate) checkPassword(pw string) bool {
	a := sha256.Sum256([]byte(pw))
	b := sha256.Sum256([]byte(g.cfg.Password))
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

// ServeHTTP enforces the password, then routes.
func (g *Gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == LoginPath {
		g.login(w, r)
		return
	}
	sid, known, authed := g.session(r)
	if !authed {
		// Never send WWW-Authenticate: browsers get the password-only page
		// instead of a username/password dialog.
		if !g.passwordOK(r) {
			g.unauthorized(w, r)
			return
		}
		if !known {
			// A browser we have not seen: a fresh review-session id. A known
			// browser whose cookie predates a password change keeps its id.
			var err error
			if sid, err = newSID(); err != nil {
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
		}
		g.setCookie(w, sid, true)
	}
	r.Header.Del("Authorization-Review")
	if r.Header.Get("Authorization") != "" && strings.HasPrefix(strings.ToLower(r.Header.Get("Authorization")), "basic ") {
		r.Header.Del("Authorization") // never forward the review password
	}
	p := r.URL.Path
	switch {
	case strings.HasPrefix(p, "/v1/dev/clock/"):
		http.Error(w, "the test clock is disabled in public review mode", http.StatusForbidden)
	case p == "/v1/dev/outbox":
		g.outbox(w, r, sid)
	case p == "/v1/onboarding/sessions" && r.Method == http.MethodPost:
		g.onboarding(w, r, sid)
	case p == "/v1/devices/link-sessions" && r.Method == http.MethodPost && g.cfg.Provision != nil:
		g.linkSession(w, r, sid)
	case p == "/v1" || strings.HasPrefix(p, "/v1/") || p == "/healthz":
		g.proxy.ServeHTTP(w, r)
	default:
		g.static(w, r)
	}
}

// outbox shows only the codes for the handle this browser signs up with.
func (g *Gate) outbox(w http.ResponseWriter, r *http.Request, sid string) {
	g.mu.Lock()
	h := g.handle[sid]
	failed := g.failed[sid]
	g.mu.Unlock()
	// With auto-provisioning on, OTP codes are shown only to the browser
	// that created the number's simulated primary: typing someone else's
	// number never reveals their code. Instead of a silent empty list the
	// page gets a notice saying why no code will appear.
	var notice *Notice
	if h == "" {
		// The gate was restarted while this browser was mid sign-up (the page
		// resumes at the code step and asks for its number's code). Honour
		// that only for a number this browser owns; otherwise say what to do.
		if want, _ := NormalizeHandle(r.URL.Query().Get("recipient")); want != "" {
			if g.cfg.Provision != nil && g.cfg.Provision.Owns(sid, want) {
				h = want
				g.mu.Lock()
				g.handle[sid] = want
				g.mu.Unlock()
			} else {
				notice = &NoticeStartOver
			}
		}
	}
	if h != "" && g.cfg.Provision != nil && !g.cfg.Provision.Owns(sid, h) {
		switch _, phone := NormalizeHandle(h); {
		case !phone:
			notice = &NoticePhoneOnly
		case failed:
			notice = &NoticeFailed
		default:
			notice = &NoticeInUse
		}
		h = ""
	}
	if h == "" {
		out := map[string]any{"entries": []any{}}
		if notice != nil {
			out["review_notice"] = notice
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(out)
		return
	}
	q := r.URL.Query()
	q.Set("recipient", h)
	r.URL.RawQuery = q.Encode()
	g.proxy.ServeHTTP(w, r)
}

func (g *Gate) onboarding(w http.ResponseWriter, r *http.Request, sid string) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var req struct {
		Handle      string `json:"handle"`
		DisplayName string `json:"display_name"`
	}
	if json.Unmarshal(body, &req) == nil && req.DisplayName != "" {
		// display_name is for the simulated primary only; pulsed's
		// onboarding body is strict, so it is not forwarded.
		var m map[string]json.RawMessage
		if json.Unmarshal(body, &m) == nil {
			delete(m, "display_name")
			body, _ = json.Marshal(m)
		}
	}
	if req.Handle != "" {
		h, phone := NormalizeHandle(req.Handle)
		g.mu.Lock()
		if len(g.handle) > 100_000 {
			g.handle, g.failed = map[string]string{}, map[string]bool{}
		}
		g.handle[sid] = h
		delete(g.failed, sid)
		g.mu.Unlock()
		if phone && g.cfg.Provision != nil {
			ensure := g.cfg.Provision.Ensure
			if np, ok := g.cfg.Provision.(NamedProvisioner); ok && req.DisplayName != "" {
				ensure = func(sid, h string) error { return np.EnsureNamed(sid, h, req.DisplayName) }
			}
			if err := ensure(sid, h); err != nil {
				g.cfg.Logf("review: provisioning a simulated primary failed: %v", err)
				g.mu.Lock()
				g.failed[sid] = true
				g.mu.Unlock()
			}
		}
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	g.proxy.ServeHTTP(w, r)
}

// linkSession forwards the browser's link-session request and, when this
// browser owns the simulated primary of the number it signed up with,
// approves exactly the returned link session (its QR) in the background.
func (g *Gate) linkSession(w http.ResponseWriter, r *http.Request, sid string) {
	g.mu.Lock()
	h := g.handle[sid]
	g.mu.Unlock()
	rec := httptest.NewRecorder()
	g.proxy.ServeHTTP(rec, r)
	for k, v := range rec.Header() {
		w.Header()[k] = v
	}
	w.WriteHeader(rec.Code)
	body := rec.Body.Bytes()
	_, _ = w.Write(body)
	if rec.Code/100 != 2 || h == "" || !g.cfg.Provision.Owns(sid, h) {
		return
	}
	var resp struct {
		QR   string `json:"qr"`
		Kind string `json:"kind"`
	}
	if json.Unmarshal(body, &resp) != nil || resp.QR == "" || resp.Kind != "SIGNING" {
		return
	}
	go func() {
		if err := g.cfg.Provision.Approve(sid, h, resp.QR); err != nil {
			g.cfg.Logf("review: auto-approval failed: %v", err)
		}
	}()
}

// NormalizeHandle mirrors pulsed's handle normalisation (auth.normalizeHandle).
func NormalizeHandle(h string) (string, bool) {
	h = strings.TrimSpace(h)
	if strings.HasPrefix(h, "+") {
		h = strings.NewReplacer(" ", "", "-", "", ".", "", "(", "", ")", "", "\u00a0", "").Replace(h)
		for _, c := range h[1:] {
			if c < '0' || c > '9' {
				return h, false
			}
		}
		return h, len(h) >= 8 && len(h) <= 16
	}
	return strings.ToLower(h), false
}

// static serves the built app; unknown paths fall back to index.html.
func (g *Gate) static(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	clean := path.Clean("/" + r.URL.Path)
	f := filepath.Join(g.cfg.StaticDir, filepath.FromSlash(clean))
	if st, err := os.Stat(f); err != nil || st.IsDir() {
		f = filepath.Join(g.cfg.StaticDir, "index.html")
		clean = "/index.html"
	}
	switch {
	case strings.HasPrefix(clean, "/assets/"):
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	default:
		w.Header().Set("Cache-Control", "no-cache")
	}
	if strings.HasSuffix(clean, ".webmanifest") {
		w.Header().Set("Content-Type", "application/manifest+json")
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeFile(w, r, f)
}

// Since is a small helper for logs.
func Since(t time.Time) string { return time.Since(t).Round(time.Millisecond).String() }
