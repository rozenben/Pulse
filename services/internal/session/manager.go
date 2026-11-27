// Package session issues and verifies DPoP-bound session tokens (DESIGN
// §6.11, T2). Access tokens are ES256 JWTs valid for 15 minutes that point
// at a token family; refresh tokens are opaque, single-use and rotate inside
// the family. Presenting a used refresh token revokes the whole family.
//
// Every access-token use requires a fresh DPoP proof from the key the
// family was bound to (RFC 9449, with `ath`), and re-checks the family in
// Postgres so revocation takes effect immediately.
package session

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"pulse/services/internal/clock"
	"pulse/services/internal/events"
	"pulse/services/internal/ids"
	"pulse/services/internal/problem"
)

// Revocation reasons recorded on session_families.revoke_reason.
const (
	ReasonRefreshReuse = "REFRESH_REUSE"
	ReasonIdleExpired  = "IDLE_EXPIRED"
	ReasonSignOut      = "SIGN_OUT"
	ReasonDeviceRevoke = "DEVICE_REVOKED"
)

// Device kinds of a session.
const (
	KindSigning   = "SIGNING"
	KindCompanion = "COMPANION"
)

// Principal is the authenticated caller of a request.
type Principal struct {
	FamilyID     ids.UUID
	Scope        Scope
	UserID       ids.UUID // zero for an onboarding token of an unknown handle
	DeviceID     ids.UUID // zero for onboarding scope
	CredentialID ids.UUID // zero if the session has no credential (companion, onboarding)
	OnboardingID ids.UUID // set only for onboarding scope
	DeviceKind   string
	JKT          string
}

// HasUser reports whether the principal is bound to a user.
func (p Principal) HasUser() bool { return p.UserID != ids.UUID{} }

// Tokens is the token response body.
type Tokens struct {
	TokenType    string `json:"token_type"`
	AccessToken  string `json:"access_token"`
	ExpiresIn    int    `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	SessionID    string `json:"session_id"`
	Scope        Scope  `json:"scope"`
}

// Manager issues, refreshes, authenticates and revokes sessions.
type Manager struct {
	pool *pgxpool.Pool
	clk  clock.Clock
	key  *ecdsa.PrivateKey
	jti  JTICache
	pub  events.Publisher
}

// NewManager wires a Manager. key is the session-signing key from the
// keystore; pub receives security events (refresh reuse) for alerting.
func NewManager(pool *pgxpool.Pool, clk clock.Clock, key *ecdsa.PrivateKey, jti JTICache, pub events.Publisher) *Manager {
	return &Manager{pool: pool, clk: clk, key: key, jti: jti, pub: pub}
}

func invalid(format string, args ...any) *problem.Problem {
	return problem.New(problem.SessionInvalid, format, args...)
}

func now(c clock.Clock) time.Time { return c.Now().Truncate(time.Microsecond) }

func newRefreshToken() (string, []byte) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("session: crypto/rand failed: " + err.Error())
	}
	tok := "prt_" + b64.EncodeToString(b[:])
	sum := sha256.Sum256([]byte(tok))
	return tok, sum[:]
}

func hashRefresh(tok string) []byte {
	sum := sha256.Sum256([]byte(tok))
	return sum[:]
}

func nullable(u ids.UUID) pgtype.UUID {
	return pgtype.UUID{Bytes: u, Valid: u != ids.UUID{}}
}

func validJKT(jkt string) bool {
	b, err := b64.DecodeString(jkt)
	return err == nil && len(b) == 32
}

// SessionParams describes a full device session.
type SessionParams struct {
	UserID       ids.UUID
	DeviceID     ids.UUID
	CredentialID ids.UUID // optional (companions have none)
	DeviceKind   string   // KindSigning or KindCompanion
	JKT          string   // DPoP key thumbprint the session is bound to
}

// IssueSession creates a token family for a device and returns its first
// tokens. Callers (the Auth service) must have authenticated the device.
func (m *Manager) IssueSession(ctx context.Context, p SessionParams) (Tokens, error) {
	if (p.UserID == ids.UUID{}) || (p.DeviceID == ids.UUID{}) || !validJKT(p.JKT) {
		return Tokens{}, errors.New("session: incomplete session parameters")
	}
	idle := SigningIdleTimeout
	switch p.DeviceKind {
	case KindSigning:
	case KindCompanion:
		idle = CompanionIdleTimeout
	default:
		return Tokens{}, fmt.Errorf("session: bad device kind %q", p.DeviceKind)
	}
	t := now(m.clk)
	fid := ids.NewV7(t)
	_, err := m.pool.Exec(ctx, `INSERT INTO session_families
		(id, scope, user_id, device_id, credential_id, device_kind, dpop_jkt, created_at, last_used_at, idle_timeout_s)
		VALUES ($1, 'session', $2, $3, $4, $5, $6, $7, $7, $8)`,
		fid, p.UserID, p.DeviceID, nullable(p.CredentialID), p.DeviceKind, p.JKT, t, int(idle/time.Second))
	if err != nil {
		return Tokens{}, fmt.Errorf("session: create family: %w", err)
	}
	return m.issue(ctx, m.pool, fid, ScopeSession, 1, p.JKT, t, t.Add(idle))
}

// IssueOnboarding creates an onboarding-scope token (§6.3) bound to the
// onboarding session's DPoP key. It expires at expiresAt (the end of the
// hold) but never later than 24 h from now.
func (m *Manager) IssueOnboarding(ctx context.Context, onboardingID, userID ids.UUID, jkt string, expiresAt time.Time) (Tokens, error) {
	if (onboardingID == ids.UUID{}) || !validJKT(jkt) {
		return Tokens{}, errors.New("session: incomplete onboarding parameters")
	}
	t := now(m.clk)
	if max := t.Add(OnboardingTokenMaxTTL); expiresAt.IsZero() || expiresAt.After(max) {
		expiresAt = max
	}
	if !expiresAt.After(t) {
		return Tokens{}, errors.New("session: onboarding expiry in the past")
	}
	fid := ids.NewV7(t)
	_, err := m.pool.Exec(ctx, `INSERT INTO session_families
		(id, scope, user_id, onboarding_id, dpop_jkt, created_at, last_used_at, idle_timeout_s, absolute_expires_at)
		VALUES ($1, 'onboarding', $2, $3, $4, $5, $5, $6, $7)`,
		fid, nullable(userID), onboardingID, jkt, t, int(OnboardingTokenMaxTTL/time.Second), expiresAt)
	if err != nil {
		return Tokens{}, fmt.Errorf("session: create onboarding family: %w", err)
	}
	return m.issue(ctx, m.pool, fid, ScopeOnboarding, 1, jkt, t, expiresAt)
}

// dbExec is satisfied by both *pgxpool.Pool and pgx.Tx.
type dbExec interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// issue stores refresh generation gen and mints both tokens.
func (m *Manager) issue(ctx context.Context, q dbExec, fid ids.UUID, scope Scope, gen int, jkt string, t, refreshExp time.Time) (Tokens, error) {
	rt, h := newRefreshToken()
	if _, err := q.Exec(ctx, `INSERT INTO refresh_tokens (token_hash, family_id, generation, issued_at, expires_at)
		VALUES ($1, $2, $3, $4, $5)`, h, fid, gen, t, refreshExp); err != nil {
		return Tokens{}, fmt.Errorf("session: store refresh token: %w", err)
	}
	accessExp := t.Add(AccessTokenTTL)
	if accessExp.After(refreshExp) {
		accessExp = refreshExp
	}
	at, err := mintAccessToken(m.key, fid, scope, gen, jkt, t, accessExp)
	if err != nil {
		return Tokens{}, err
	}
	return Tokens{
		TokenType: "DPoP", AccessToken: at, RefreshToken: rt,
		ExpiresIn: int(accessExp.Sub(t) / time.Second),
		SessionID: ids.Wire(ids.Session, fid), Scope: scope,
	}, nil
}
