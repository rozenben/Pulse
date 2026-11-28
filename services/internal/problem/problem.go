// Package problem writes RFC 9457 application/problem+json errors with the
// stable Pulse error codes of DESIGN §11.10 (digest §11).
package problem

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// TypeBase is the URI prefix of problem types.
const TypeBase = "https://api.pulse.example/problems/"

// ContentType is the RFC 9457 media type.
const ContentType = "application/problem+json"

// Code is a stable machine-readable error code.
type Code string

// Error codes (digest §11). The HTTP status of each is fixed in statusOf.
const (
	SessionInvalid             Code = "SESSION_INVALID"
	AssertionRequired          Code = "ASSERTION_REQUIRED"
	AssertionMalformed         Code = "ASSERTION_MALFORMED"
	ChallengeUnknown           Code = "CHALLENGE_UNKNOWN"
	ChallengeExpired           Code = "CHALLENGE_EXPIRED"
	ChallengeAlreadyUsed       Code = "CHALLENGE_ALREADY_USED"
	AssertionActionMismatch    Code = "ASSERTION_ACTION_MISMATCH"
	AssertionPayloadMismatch   Code = "ASSERTION_PAYLOAD_MISMATCH"
	AssertionSignatureInvalid  Code = "ASSERTION_SIGNATURE_INVALID"
	AssertionUVMissing         Code = "ASSERTION_UV_MISSING"
	AssertionCounterRegression Code = "ASSERTION_COUNTER_REGRESSION"
	AssertionClockSkew         Code = "ASSERTION_CLOCK_SKEW"
	CredentialRevoked          Code = "CREDENTIAL_REVOKED"
	CredentialOnHold           Code = "CREDENTIAL_ON_HOLD"
	ProbationRestricted        Code = "PROBATION_RESTRICTED"
	RoleNotPermitted           Code = "ROLE_NOT_PERMITTED"
	OnboardingScope            Code = "ONBOARDING_SCOPE"
	AttestationRejected        Code = "ATTESTATION_REJECTED"
	OnboardingVetoed           Code = "ONBOARDING_VETOED"
	DeviceLimit                Code = "DEVICE_LIMIT"
	AccountFrozen              Code = "ACCOUNT_FROZEN"
	OTPRateLimited             Code = "OTP_RATE_LIMITED"
	RateLimited                Code = "RATE_LIMITED"
	VersionConflict            Code = "VERSION_CONFLICT"
	ForbiddenTarget            Code = "FORBIDDEN_TARGET"
	BAVUnavailable             Code = "BAV_UNAVAILABLE"
	GraceNotActive             Code = "GRACE_NOT_ACTIVE"
	GraceLimitReached          Code = "GRACE_LIMIT_REACHED"
	GraceChainBroken           Code = "GRACE_CHAIN_BROKEN"
	GracePolicyChanged         Code = "GRACE_POLICY_CHANGED"
	GraceExpired               Code = "GRACE_EXPIRED"
	CallAlreadyAnswered        Code = "CALL_ALREADY_ANSWERED"
	CallEpochStale             Code = "CALL_EPOCH_STALE"
	CallFull                   Code = "CALL_FULL"
	CallNotRinging             Code = "CALL_NOT_RINGING"
	CallPlaceHashMismatch      Code = "CALL_PLACE_HASH_MISMATCH"
	CallNotPermitted           Code = "CALL_NOT_PERMITTED"
	// Generic codes not in the design table.
	BadRequest       Code = "BAD_REQUEST"
	NotFound         Code = "NOT_FOUND"
	MethodNotAllowed Code = "METHOD_NOT_ALLOWED"
	PayloadTooLarge  Code = "PAYLOAD_TOO_LARGE"
	Internal         Code = "INTERNAL"
	// Conflict is a generic state conflict (e.g. onboarding step order).
	Conflict Code = "CONFLICT"
	// HandleTaken: the requested account handle is already in use.
	HandleTaken Code = "HANDLE_TAKEN"
	// OTPInvalid: wrong, expired or already-used onboarding code (§6.3).
	OTPInvalid Code = "OTP_INVALID"
	// ReplyDepthExceeded: a reply to a reply (comments are one level deep).
	ReplyDepthExceeded Code = "REPLY_DEPTH_EXCEEDED"
	// RestoreExpired: the 30-day soft-delete restore window has passed.
	RestoreExpired Code = "RESTORE_EXPIRED"
	// LinkSessionExpired: the 5-minute QR link session has lapsed or was
	// already used (§6.9 flow A).
	LinkSessionExpired Code = "LINK_SESSION_EXPIRED"
	// ContactConflict: a contact edit carried a stale version (§11.6a).
	ContactConflict Code = "CONTACT_CONFLICT"
	// ContactExists: a contact with that phone or username already exists.
	ContactExists Code = "CONTACT_EXISTS"
	// ContactLimit: the 5,000-contacts-per-account cap (§10.5a).
	ContactLimit Code = "CONTACT_LIMIT"
)

var statusOf = map[Code]int{
	SessionInvalid: 401, AssertionRequired: 428, AssertionMalformed: 400,
	ChallengeUnknown: 404, ChallengeExpired: 410, ChallengeAlreadyUsed: 409,
	AssertionActionMismatch: 403, AssertionPayloadMismatch: 422,
	AssertionSignatureInvalid: 403, AssertionUVMissing: 403,
	AssertionCounterRegression: 403, AssertionClockSkew: 400,
	CredentialRevoked: 403, CredentialOnHold: 403, ProbationRestricted: 403,
	RoleNotPermitted: 403, OnboardingScope: 403, AttestationRejected: 403,
	OnboardingVetoed: 409, DeviceLimit: 409, AccountFrozen: 423,
	OTPRateLimited: 429, RateLimited: 429, VersionConflict: 409,
	ForbiddenTarget: 403, BAVUnavailable: 503,
	GraceNotActive: 409, GraceLimitReached: 409, GraceChainBroken: 409,
	GracePolicyChanged: 409, GraceExpired: 410,
	CallAlreadyAnswered: 409, CallEpochStale: 409, CallFull: 409,
	CallNotRinging: 410, CallPlaceHashMismatch: 422, CallNotPermitted: 403,
	BadRequest: 400, NotFound: 404, MethodNotAllowed: 405,
	PayloadTooLarge: 413, Internal: 500, Conflict: 409, HandleTaken: 409,
	OTPInvalid: 400, ReplyDepthExceeded: 422, RestoreExpired: 410, LinkSessionExpired: 410,
	ContactConflict: 409, ContactExists: 409, ContactLimit: 409,
}

// Status returns the fixed HTTP status for a code (500 for unknown codes).
func (c Code) Status() int {
	if s, ok := statusOf[c]; ok {
		return s
	}
	return 500
}

// Codes returns every known code (for catalog tests).
func Codes() []Code {
	out := make([]Code, 0, len(statusOf))
	for c := range statusOf {
		out = append(out, c)
	}
	return out
}

// Problem is an RFC 9457 problem document. It also implements error so
// services can return it up the stack unchanged.
type Problem struct {
	Type      string `json:"type"`
	Title     string `json:"title"`
	Status    int    `json:"status"`
	Code      Code   `json:"code"`
	Detail    string `json:"detail,omitempty"`
	RequestID string `json:"request_id,omitempty"`
	// RetryAfter, when positive, is emitted as the Retry-After header.
	RetryAfter time.Duration `json:"-"`
	// Extra members (e.g. next_challenge) are merged into the document.
	Extra map[string]any `json:"-"`
}

// New builds a Problem for code with an optional formatted detail.
func New(code Code, format string, args ...any) *Problem {
	detail := format
	if len(args) > 0 {
		detail = fmt.Sprintf(format, args...)
	}
	return &Problem{
		Type:   TypeBase + strings.ReplaceAll(strings.ToLower(string(code)), "_", "-"),
		Title:  titleOf(code),
		Status: code.Status(),
		Code:   code,
		Detail: detail,
	}
}

func titleOf(c Code) string {
	if t := http.StatusText(c.Status()); t != "" {
		return t
	}
	return string(c)
}

// Error implements error.
func (p *Problem) Error() string {
	if p.Detail == "" {
		return string(p.Code)
	}
	return string(p.Code) + ": " + p.Detail
}

// MarshalJSON merges Extra members.
func (p *Problem) MarshalJSON() ([]byte, error) {
	m := map[string]any{}
	for k, v := range p.Extra {
		m[k] = v
	}
	m["type"], m["title"], m["status"], m["code"] = p.Type, p.Title, p.Status, p.Code
	if p.Detail != "" {
		m["detail"] = p.Detail
	}
	if p.RequestID != "" {
		m["request_id"] = p.RequestID
	}
	return json.Marshal(m)
}

// As extracts a *Problem from err, if any.
func As(err error) (*Problem, bool) {
	var p *Problem
	if errors.As(err, &p) {
		return p, true
	}
	return nil, false
}

// RequestID returns the request id carried in X-Request-Id or a fresh one.
func RequestID(r *http.Request) string {
	if r != nil {
		if id := r.Header.Get("X-Request-Id"); id != "" && len(id) <= 64 {
			return id
		}
	}
	var b [8]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("req_%x", b)
}

// Write sends p as problem+json.
func Write(w http.ResponseWriter, r *http.Request, p *Problem) {
	cp := *p
	if cp.RequestID == "" {
		cp.RequestID = RequestID(r)
	}
	h := w.Header()
	h.Set("Content-Type", ContentType)
	h.Set("Cache-Control", "no-store")
	if cp.RetryAfter > 0 {
		h.Set("Retry-After", strconv.Itoa(int((cp.RetryAfter+time.Second-1)/time.Second)))
	}
	if cp.Status == http.StatusUnauthorized {
		h.Set("WWW-Authenticate", `DPoP algs="ES256"`)
	}
	w.WriteHeader(cp.Status)
	_ = json.NewEncoder(w).Encode(&cp)
}

// WriteError writes err as a problem; non-problem errors become 500 INTERNAL
// without leaking their text.
func WriteError(w http.ResponseWriter, r *http.Request, err error) {
	if p, ok := As(err); ok {
		Write(w, r, p)
		return
	}
	Write(w, r, New(Internal, "internal error"))
}

// NotFoundHandler answers every unrouted path with 404 NOT_FOUND.
func NotFoundHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		Write(w, r, New(NotFound, "no such route"))
	})
}
