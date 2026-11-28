package session

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"pulse/services/internal/events"
	"pulse/services/internal/ids"
)

// family is a session_families row.
type family struct {
	ID           ids.UUID
	Scope        Scope
	UserID       pgtype.UUID
	DeviceID     pgtype.UUID
	CredentialID pgtype.UUID
	OnboardingID pgtype.UUID
	DeviceKind   *string
	JKT          string
	CreatedAt    time.Time
	LastUsedAt   time.Time
	IdleTimeoutS int
	AbsExpiresAt *time.Time
	RevokedAt    *time.Time
	RevokeReason *string
}

const familyCols = `f.id, f.scope, f.user_id, f.device_id, f.credential_id, f.onboarding_id, f.device_kind,
	f.dpop_jkt, f.created_at, f.last_used_at, f.idle_timeout_s, f.absolute_expires_at, f.revoked_at, f.revoke_reason`

func (f *family) scanArgs() []any {
	return []any{&f.ID, &f.Scope, &f.UserID, &f.DeviceID, &f.CredentialID, &f.OnboardingID, &f.DeviceKind,
		&f.JKT, &f.CreatedAt, &f.LastUsedAt, &f.IdleTimeoutS, &f.AbsExpiresAt, &f.RevokedAt, &f.RevokeReason}
}

// expired reports idle or absolute expiry at t.
func (f *family) expired(t time.Time) bool {
	if f.AbsExpiresAt != nil && !t.Before(*f.AbsExpiresAt) {
		return true
	}
	return !t.Before(f.LastUsedAt.Add(time.Duration(f.IdleTimeoutS) * time.Second))
}

func (f *family) principal() Principal {
	p := Principal{FamilyID: f.ID, Scope: f.Scope, JKT: f.JKT}
	if f.UserID.Valid {
		p.UserID = f.UserID.Bytes
	}
	if f.DeviceID.Valid {
		p.DeviceID = f.DeviceID.Bytes
	}
	if f.CredentialID.Valid {
		p.CredentialID = f.CredentialID.Bytes
	}
	if f.OnboardingID.Valid {
		p.OnboardingID = f.OnboardingID.Bytes
	}
	if f.DeviceKind != nil {
		p.DeviceKind = *f.DeviceKind
	}
	return p
}

// Authenticate verifies an access token plus its DPoP proof for the request
// (method, htu) and returns the caller. Every failure is SESSION_INVALID.
func (m *Manager) Authenticate(ctx context.Context, accessToken, proof, method, htu string) (Principal, error) {
	t := now(m.clk)
	claims, fid, ok := parseAccessToken(&m.key.PublicKey, accessToken, t)
	if !ok {
		return Principal{}, invalid("access token invalid or expired")
	}
	pr, err := verifyProof(ctx, m.jti, proof, method, htu, accessToken, t)
	if err != nil || pr.JKT != claims.Cnf.JKT {
		return Principal{}, invalid("DPoP proof invalid")
	}
	var f family
	err = m.pool.QueryRow(ctx, `SELECT `+familyCols+` FROM session_families f WHERE f.id = $1`, fid).Scan(f.scanArgs()...)
	if errors.Is(err, pgx.ErrNoRows) {
		return Principal{}, invalid("unknown session")
	}
	if err != nil {
		return Principal{}, fmt.Errorf("session: load family: %w", err)
	}
	if f.RevokedAt != nil || f.JKT != pr.JKT || f.Scope != claims.Scope {
		return Principal{}, invalid("session revoked")
	}
	if f.expired(t) {
		_ = m.revoke(ctx, f.ID, ReasonIdleExpired)
		return Principal{}, invalid("session expired")
	}
	if dead, err := deviceDead(ctx, m.pool, f); err != nil {
		return Principal{}, err
	} else if dead {
		_ = m.revoke(ctx, f.ID, "DEVICE_REVOKED")
		return Principal{}, invalid("device revoked")
	}
	if t.Sub(f.LastUsedAt) >= touchInterval {
		_, _ = m.pool.Exec(ctx, `UPDATE session_families SET last_used_at = $2
			WHERE id = $1 AND revoked_at IS NULL AND last_used_at < $2`, f.ID, t)
	}
	return f.principal(), nil
}

// Refresh rotates a refresh token. The DPoP proof must come from the
// family's key (no `ath`). Presenting an already-used refresh token revokes
// the entire family and raises a security event for alerting the user.
func (m *Manager) Refresh(ctx context.Context, refreshToken, proof, htu string) (Tokens, error) {
	t := now(m.clk)
	if len(refreshToken) < 8 || len(refreshToken) > 128 {
		return Tokens{}, invalid("refresh token invalid")
	}
	pr, err := verifyProof(ctx, m.jti, proof, "POST", htu, "", t)
	if err != nil {
		return Tokens{}, invalid("DPoP proof invalid")
	}
	tx, err := m.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return Tokens{}, fmt.Errorf("session: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var (
		f          family
		gen        int
		rtExpires  time.Time
		rtUsedAt   *time.Time
		scanTarget = append(f.scanArgs(), &gen, &rtExpires, &rtUsedAt)
	)
	err = tx.QueryRow(ctx, `SELECT `+familyCols+`, r.generation, r.expires_at, r.used_at
		FROM refresh_tokens r JOIN session_families f ON f.id = r.family_id
		WHERE r.token_hash = $1 FOR UPDATE OF r, f`, hashRefresh(refreshToken)).Scan(scanTarget...)
	if errors.Is(err, pgx.ErrNoRows) {
		return Tokens{}, invalid("refresh token invalid")
	}
	if err != nil {
		return Tokens{}, fmt.Errorf("session: load refresh token: %w", err)
	}
	if f.RevokedAt != nil {
		return Tokens{}, invalid("session revoked")
	}
	if dead, err := deviceDead(ctx, tx, f); err != nil {
		return Tokens{}, err
	} else if dead {
		return Tokens{}, invalid("device revoked")
	}
	// A proof from another key does not consume or burn the token: the
	// presenter has not shown possession of the bound key.
	if pr.JKT != f.JKT {
		return Tokens{}, invalid("DPoP key mismatch")
	}
	if rtUsedAt != nil {
		if _, err := tx.Exec(ctx, `UPDATE session_families SET revoked_at = $2, revoke_reason = $3
			WHERE id = $1 AND revoked_at IS NULL`, f.ID, t, ReasonRefreshReuse); err != nil {
			return Tokens{}, fmt.Errorf("session: revoke family: %w", err)
		}
		if err := tx.Commit(ctx); err != nil {
			return Tokens{}, fmt.Errorf("session: commit revoke: %w", err)
		}
		m.securityEvent(ctx, "session.refresh_reuse", f)
		return Tokens{}, invalid("refresh token reuse; session family revoked")
	}
	if !t.Before(rtExpires) || f.expired(t) {
		if _, err := tx.Exec(ctx, `UPDATE session_families SET revoked_at = $2, revoke_reason = $3
			WHERE id = $1 AND revoked_at IS NULL`, f.ID, t, ReasonIdleExpired); err == nil {
			_ = tx.Commit(ctx)
		}
		return Tokens{}, invalid("session expired")
	}
	if _, err := tx.Exec(ctx, `UPDATE refresh_tokens SET used_at = $2 WHERE token_hash = $1`,
		hashRefresh(refreshToken), t); err != nil {
		return Tokens{}, fmt.Errorf("session: mark used: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE session_families SET last_used_at = $2 WHERE id = $1`, f.ID, t); err != nil {
		return Tokens{}, fmt.Errorf("session: touch: %w", err)
	}
	refreshExp := t.Add(time.Duration(f.IdleTimeoutS) * time.Second)
	if f.AbsExpiresAt != nil && f.AbsExpiresAt.Before(refreshExp) {
		refreshExp = *f.AbsExpiresAt
	}
	toks, err := m.issue(ctx, tx, f.ID, f.Scope, gen+1, f.JKT, t, refreshExp)
	if err != nil {
		return Tokens{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Tokens{}, fmt.Errorf("session: commit refresh: %w", err)
	}
	return toks, nil
}

func (m *Manager) securityEvent(ctx context.Context, typ string, f family) {
	if m.pub == nil {
		return
	}
	e := events.Event{Type: typ, Data: events.Data(map[string]string{
		"session_id": ids.Wire(ids.Session, f.ID), "scope": string(f.Scope),
	})}
	if f.UserID.Valid {
		e.UserID = ids.Wire(ids.User, f.UserID.Bytes)
	}
	// Best effort: the revocation already committed; alert delivery is
	// retried by the notification pipeline from the stream.
	_, _ = m.pub.Publish(ctx, events.StreamSecurity, e)
}

type rowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// deviceDead reports whether the family's device is revoked or its
// credential is revoked or invalidated. This makes session termination on
// device revocation fail closed even if the explicit family revoke was lost.
func deviceDead(ctx context.Context, q rowQuerier, f family) (bool, error) {
	if !f.DeviceID.Valid && !f.CredentialID.Valid {
		return false, nil
	}
	var dead bool
	err := q.QueryRow(ctx, `SELECT
		EXISTS (SELECT 1 FROM devices WHERE id = $1 AND revoked_at IS NOT NULL) OR
		EXISTS (SELECT 1 FROM credentials WHERE id = $2 AND status IN ('REVOKED','INVALIDATED'))`,
		f.DeviceID, f.CredentialID).Scan(&dead)
	if err != nil {
		return false, fmt.Errorf("session: device state: %w", err)
	}
	return dead, nil
}
