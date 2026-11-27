package session

import (
	"context"
	"fmt"
	"time"

	"pulse/services/internal/ids"
	"pulse/services/internal/problem"
)

func (m *Manager) revoke(ctx context.Context, fid ids.UUID, reason string) error {
	_, err := m.pool.Exec(ctx, `UPDATE session_families SET revoked_at = $2, revoke_reason = $3
		WHERE id = $1 AND revoked_at IS NULL`, fid, now(m.clk), reason)
	return err
}

// RevokeFamily ends one session family (all its tokens) immediately.
func (m *Manager) RevokeFamily(ctx context.Context, fid ids.UUID, reason string) error {
	if err := m.revoke(ctx, fid, reason); err != nil {
		return fmt.Errorf("session: revoke: %w", err)
	}
	return nil
}

// RevokeDevice ends every session of a device (device revoke, lost mode).
func (m *Manager) RevokeDevice(ctx context.Context, deviceID ids.UUID, reason string) (int64, error) {
	tag, err := m.pool.Exec(ctx, `UPDATE session_families SET revoked_at = $2, revoke_reason = $3
		WHERE device_id = $1 AND revoked_at IS NULL`, deviceID, now(m.clk), reason)
	if err != nil {
		return 0, fmt.Errorf("session: revoke device: %w", err)
	}
	return tag.RowsAffected(), nil
}

// SignOut implements remote sign-out (DELETE /v1/sessions/{id}). The target
// must belong to the caller's user. A companion may only end its own
// session; any signing device may end another device's session (§6.11).
func (m *Manager) SignOut(ctx context.Context, caller Principal, target ids.UUID) error {
	if caller.Scope != ScopeSession {
		return problem.New(problem.OnboardingScope, "onboarding token cannot manage sessions")
	}
	if target != caller.FamilyID && caller.DeviceKind != KindSigning {
		return problem.New(problem.RoleNotPermitted, "only a signing device can end another session")
	}
	tag, err := m.pool.Exec(ctx, `UPDATE session_families SET revoked_at = $3, revoke_reason = $4
		WHERE id = $1 AND user_id = $2 AND scope = 'session' AND revoked_at IS NULL`,
		target, caller.UserID, now(m.clk), ReasonSignOut)
	if err != nil {
		return fmt.Errorf("session: sign out: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return problem.New(problem.NotFound, "no such live session")
	}
	return nil
}

// Info is one entry of the session list.
type Info struct {
	SessionID  string    `json:"session_id"`
	DeviceID   string    `json:"device_id"`
	DeviceKind string    `json:"device_kind"`
	CreatedAt  time.Time `json:"created_at"`
	LastUsedAt time.Time `json:"last_used_at"`
	Current    bool      `json:"current"`
}

// List returns the caller's user's live sessions.
func (m *Manager) List(ctx context.Context, caller Principal) ([]Info, error) {
	if caller.Scope != ScopeSession {
		return nil, problem.New(problem.OnboardingScope, "onboarding token cannot list sessions")
	}
	rows, err := m.pool.Query(ctx, `SELECT `+familyCols+` FROM session_families f
		WHERE f.user_id = $1 AND f.scope = 'session' AND f.revoked_at IS NULL ORDER BY f.created_at`, caller.UserID)
	if err != nil {
		return nil, fmt.Errorf("session: list: %w", err)
	}
	defer rows.Close()
	t := now(m.clk)
	out := []Info{}
	for rows.Next() {
		var f family
		if err := rows.Scan(f.scanArgs()...); err != nil {
			return nil, fmt.Errorf("session: list scan: %w", err)
		}
		if f.expired(t) {
			continue
		}
		p := f.principal()
		out = append(out, Info{
			SessionID: ids.Wire(ids.Session, f.ID), DeviceID: ids.Wire(ids.Device, p.DeviceID),
			DeviceKind: p.DeviceKind, CreatedAt: f.CreatedAt, LastUsedAt: f.LastUsedAt,
			Current: f.ID == caller.FamilyID,
		})
	}
	return out, rows.Err()
}

// RevokeOnboarding ends every onboarding-scope token of an onboarding
// session (completion, cancellation, expiry, veto).
func (m *Manager) RevokeOnboarding(ctx context.Context, onboardingID ids.UUID, reason string) error {
	_, err := m.pool.Exec(ctx, `UPDATE session_families SET revoked_at = $2, revoke_reason = $3
		WHERE onboarding_id = $1 AND scope = 'onboarding' AND revoked_at IS NULL`,
		onboardingID, now(m.clk), reason)
	if err != nil {
		return fmt.Errorf("session: revoke onboarding: %w", err)
	}
	return nil
}
