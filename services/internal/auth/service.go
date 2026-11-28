// Package auth is the Auth/Device service (DESIGN §6, §8): OTP onboarding
// with onboarding-scope tokens (§6.3), device enrollment through the BAV
// (§6.8), the FIRST flow (§6.9), the hash-chained device ledger (§6.7) and
// its read endpoint, and the credential state scheduler (§6.6).
//
// Security invariants enforced here:
//   - INV-3/INV-14: an OTP only ever yields an onboarding-scope token, which
//     can run enrollment, read its own status and cancel itself; every other
//     endpoint answers 403 ONBOARDING_SCOPE (see ScopeGuard).
//   - INV-13: a credential row is written only from a BAV enrollment verdict
//     whose receipt verifies; a rejected attestation writes nothing.
//   - INV-20: ledger entries are hash-chained and signed (genesis ADD is
//     self-signed by the enrollment binding).
package auth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"pulse/services/internal/bavclient"
	"pulse/services/internal/clock"
	"pulse/services/internal/gated"
	"pulse/services/internal/gateway"
	"pulse/services/internal/outbox"
	"pulse/services/internal/problem"
	"pulse/services/internal/session"
)

// Flow and timing parameters (DESIGN §6.9, digest §12).
const (
	OnboardingTTL      = 24 * time.Hour
	PendingMaxAge      = 24 * time.Hour
	FirstProbation     = 7 * 24 * time.Hour
	maxBody            = 64 << 10
	ReasonPendingStale = "PENDING_EXPIRED"
	ReasonCancelled    = "ONBOARDING_CANCELLED"
)

// Enroller is the BAV surface the service needs (bavclient.Client).
type Enroller interface {
	IssueEnrollmentChallenge(ctx context.Context, r bavclient.EnrollmentChallengeRequest) (*bavclient.EnrollmentChallenge, error)
	VerifyNativeEnrollment(ctx context.Context, r bavclient.NativeEnrollmentRequest) (*bavclient.EnrollmentVerified, error)
	VerifyWebAuthnEnrollment(ctx context.Context, r bavclient.WebAuthnEnrollmentRequest) (*bavclient.EnrollmentVerified, error)
}

// Deps wires a Service.
type Deps struct {
	Pool     *pgxpool.Pool
	Clock    clock.Clock
	Sessions *session.Manager
	OTP      *OTPStore
	Outbox   outbox.Sink
	// BAV may be nil: enrollment then fails closed with 503 BAV_UNAVAILABLE.
	BAV Enroller
	// PublicURL overrides the request-derived DPoP htu origin.
	PublicURL string
	// Exec runs the §8.4 write path for management assertions (link
	// approval, device revoke). Without it those routes fail closed.
	Exec *gated.Executor
	// Invalidator pushes credential status changes to the BAV cache
	// (INV-19); optional, the cache TTL (≤ 5 s) is the backstop.
	Invalidator CredentialInvalidator
}

// CredentialInvalidator is bavclient.Client.InvalidateCredential.
type CredentialInvalidator interface {
	InvalidateCredential(ctx context.Context, credentialID string) error
}

// Service implements the Auth/Device HTTP API.
type Service struct {
	d    Deps
	http *session.HTTP
}

// New returns a Service.
func New(d Deps) (*Service, error) {
	if d.Pool == nil || d.Clock == nil || d.Sessions == nil || d.OTP == nil || d.Outbox == nil {
		return nil, errors.New("auth: Pool, Clock, Sessions, OTP and Outbox are required")
	}
	return &Service{d: d, http: &session.HTTP{M: d.Sessions, PublicURL: d.PublicURL}}, nil
}

func (s *Service) now() time.Time { return s.d.Clock.Now().Truncate(time.Microsecond) }

// Mount registers the service routes.
func (s *Service) Mount(mux *http.ServeMux) {
	onb := func(h http.HandlerFunc) http.Handler { return s.http.Require(session.ScopeOnboarding, h) }
	sess := func(h http.HandlerFunc) http.Handler { return s.http.Require(session.ScopeSession, h) }

	mux.HandleFunc("POST /v1/onboarding/sessions", s.startOnboarding)
	mux.HandleFunc("POST /v1/onboarding/{id}/otp/verify", s.verifyOTP)
	mux.Handle("GET /v1/onboarding/{id}", onb(s.getOnboarding))
	mux.Handle("DELETE /v1/onboarding/{id}", onb(s.cancelOnboarding))
	mux.Handle("POST /v1/devices/enrollment/options", onb(s.enrollmentOptions))
	mux.Handle("POST /v1/devices/enrollment/verify", onb(s.enrollmentVerify))
	mux.Handle("POST /v1/devices/enrollment/webauthn/verify", onb(s.enrollmentVerifyWebAuthn))
	mux.Handle("GET /v1/users/{id}/credentials", sess(s.userCredentials))
	mux.Handle("POST /v1/devices/link-sessions", onb(s.createLinkSession))
	mux.Handle("POST /v1/onboarding/{id}/complete", onb(s.completeOnboarding))
	mux.Handle("GET /v1/devices", sess(s.listDevices))
}

// MountGated registers the management-assertion routes on the gateway
// (DESIGN §6.14). They are listed in gateway.GatedRoutes, so the edge
// answers 428 ASSERTION_REQUIRED before any handler runs.
func (s *Service) MountGated(mux *http.ServeMux, gw *gateway.Gateway) {
	gw.HandleGated(mux, "POST /v1/devices/link-sessions/{id}/approve", s.approveLink)
	gw.HandleGated(mux, "DELETE /v1/devices/{id}", s.revokeDevice)
}

// onboardingRoutes are the only routes an onboarding-scope token may call.
func onboardingRoute(method, path string) bool {
	switch {
	case path == "/v1/onboarding/sessions" && method == http.MethodPost:
		return true
	case strings.HasPrefix(path, "/v1/onboarding/"):
		rest := strings.TrimPrefix(path, "/v1/onboarding/")
		parts := strings.Split(rest, "/")
		if len(parts) == 1 {
			return method == http.MethodGet || method == http.MethodDelete
		}
		if len(parts) == 2 && parts[1] == "complete" {
			return method == http.MethodPost // session hand-off after approval
		}
		return len(parts) == 3 && parts[1] == "otp" && parts[2] == "verify" && method == http.MethodPost
	case path == "/v1/devices/enrollment/options" || path == "/v1/devices/enrollment/verify" ||
		path == "/v1/devices/enrollment/webauthn/verify":
		return method == http.MethodPost
	case path == "/v1/devices/link-sessions" && method == http.MethodPost:
		return true // QR payload (flow A, M18)
	case path == "/v1/sessions/refresh" && method == http.MethodPost:
		return true // rotation of the onboarding token itself
	}
	return false
}

// ScopeGuard answers 403 ONBOARDING_SCOPE for any request outside the
// onboarding routes that carries a valid onboarding-scope access token,
// including routes that do not exist yet or are served by other services
// (INV-3: an onboarding token can neither read nor write).
func ScopeGuard(m *session.Manager, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if authz := r.Header.Get("Authorization"); authz != "" && !onboardingRoute(r.Method, r.URL.Path) {
			if _, tok, ok := strings.Cut(authz, " "); ok {
				if sc, valid := m.TokenScope(strings.TrimSpace(tok)); valid && sc == session.ScopeOnboarding {
					problem.Write(w, r, problem.New(problem.OnboardingScope,
						"an onboarding token can neither read nor write"))
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

// ---------- helpers ----------

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		problem.Write(w, r, problem.New(problem.BadRequest, "malformed JSON body: %v", err))
		return false
	}
	if _, err := dec.Token(); err != io.EOF {
		problem.Write(w, r, problem.New(problem.BadRequest, "trailing data after JSON body"))
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Service) fail(w http.ResponseWriter, r *http.Request, err error) {
	if p, ok := problem.As(err); ok {
		problem.Write(w, r, p)
		return
	}
	if e := bavclient.AsError(err); e != nil {
		code := problem.Code(e.Code)
		if code.Status() == 500 {
			code = problem.BAVUnavailable // unknown BAV verdicts fail closed
		}
		problem.Write(w, r, problem.New(code, "%s", e.Detail))
		return
	}
	log.Printf("auth: %s %s: %v", r.Method, r.URL.Path, err)
	problem.Write(w, r, problem.New(problem.Internal, "internal error"))
}

// notify writes a notification to the outbox; failures never fail the
// request (the state change is already committed).
func (s *Service) notify(ctx context.Context, m outbox.Message) {
	if err := s.d.Outbox.Send(ctx, m); err != nil {
		log.Printf("auth: notify %s/%s: %v", m.Channel, m.Kind, err)
	}
}

var (
	phoneRe    = regexp.MustCompile(`^\+[1-9][0-9]{6,14}$`)
	emailRe    = regexp.MustCompile(`^[a-z0-9._%+\-]{1,64}@[a-z0-9\-]+(\.[a-z0-9\-]+)+$`)
	usernameRe = regexp.MustCompile(`^[a-z0-9_.]{3,30}$`)
)

// normalizeHandle returns the canonical handle and its OTP channel.
// phoneFormatting is what people type inside a phone number ("+1 555-010 (0)…").
var phoneFormatting = strings.NewReplacer(" ", "", "-", "", ".", "", "(", "", ")", "", "\u00a0", "")

func normalizeHandle(h string) (string, string, bool) {
	h = strings.TrimSpace(h)
	if strings.HasPrefix(h, "+") {
		h = phoneFormatting.Replace(h)
		return h, outbox.SMS, phoneRe.MatchString(h)
	}
	h = strings.ToLower(h)
	return h, outbox.Email, len(h) <= 254 && emailRe.MatchString(h)
}

// maskHandle is derived only from the request input, so it is identical
// whether or not the handle belongs to an account.
func maskHandle(h, channel string) string {
	if channel == outbox.SMS {
		return h[:3] + strings.Repeat("•", len(h)-5) + h[len(h)-2:]
	}
	local, domain, _ := strings.Cut(h, "@")
	return local[:1] + "•••@" + domain
}

// SetWritePath wires the management-assertion write path after the
// executor has been built (it depends on services built after auth).
func (s *Service) SetWritePath(exec *gated.Executor, inv CredentialInvalidator) {
	s.d.Exec, s.d.Invalidator = exec, inv
}
