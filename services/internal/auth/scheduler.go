package auth

import (
	"context"
	"fmt"
	"log"
	"time"

	"pulse/services/internal/ids"
)

// TickResult counts the transitions made by one scheduler pass.
type TickResult struct {
	Activated       int `json:"activated"`
	PendingRevoked  int `json:"pending_revoked"`
	OnboardingEnded int `json:"onboarding_expired"`
}

// Tick runs the credential state jobs of §6.6 against the service clock:
//   - PROBATION → ACTIVE once probation_until has passed;
//   - PENDING credentials with no approval within 24 h → REVOKED (their
//     onboarding session → EXPIRED);
//   - open onboarding sessions past expires_at → EXPIRED, revoking any
//     unapproved credential and the onboarding token.
//
// HOLD → PROBATION (flows B/C) arrives with M19. Tick is idempotent.
func (s *Service) Tick(ctx context.Context) (TickResult, error) {
	var res TickResult
	now := s.now()
	tag, err := s.d.Pool.Exec(ctx, `UPDATE credentials SET status = 'ACTIVE'
		WHERE status = 'PROBATION' AND probation_until IS NOT NULL AND probation_until <= $1`, now)
	if err != nil {
		return res, fmt.Errorf("auth: activate: %w", err)
	}
	res.Activated = int(tag.RowsAffected())

	// Stale PENDING credentials and overdue onboarding sessions.
	rows, err := s.d.Pool.Query(ctx, `SELECT o.id FROM onboarding_sessions o
		LEFT JOIN credentials c ON c.id = o.credential_id
		WHERE o.state IN ('OTP_PENDING','ENROLLING','AWAITING_APPROVAL')
		  AND (o.expires_at <= $1 OR (c.status = 'PENDING' AND c.created_at <= $2))`,
		now, now.Add(-PendingMaxAge))
	if err != nil {
		return res, fmt.Errorf("auth: scan onboarding: %w", err)
	}
	var expired []ids.UUID
	for rows.Next() {
		var id ids.UUID
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return res, err
		}
		expired = append(expired, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return res, err
	}
	for _, id := range expired {
		revoked, err := s.expireOnboarding(ctx, id, now)
		if err != nil {
			return res, err
		}
		res.OnboardingEnded++
		if revoked {
			res.PendingRevoked++
		}
	}
	// PENDING credentials not attached to an open onboarding (defensive).
	tag, err = s.d.Pool.Exec(ctx, `WITH r AS (UPDATE credentials SET status = 'REVOKED', revoked_at = $1,
		revoke_reason = $3 WHERE status = 'PENDING' AND created_at <= $2 RETURNING device_id)
		UPDATE devices SET revoked_at = $1 WHERE id IN (SELECT device_id FROM r) AND revoked_at IS NULL`,
		now, now.Add(-PendingMaxAge), ReasonPendingStale)
	if err != nil {
		return res, fmt.Errorf("auth: revoke stale pending: %w", err)
	}
	res.PendingRevoked += int(tag.RowsAffected())
	return res, nil
}

func (s *Service) expireOnboarding(ctx context.Context, id ids.UUID, now time.Time) (bool, error) {
	tx, err := s.d.Pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	o, err := s.loadOnboarding(ctx, tx.QueryRow(ctx, `SELECT `+onboardingCols+` FROM onboarding_sessions WHERE id = $1 FOR UPDATE`, id))
	if err != nil {
		return false, err
	}
	if terminalState(o.State) || o.State == StateHold {
		return false, nil
	}
	if _, err := tx.Exec(ctx, `UPDATE onboarding_sessions SET state = $2 WHERE id = $1`, id, StateExpired); err != nil {
		return false, err
	}
	revoked := false
	if o.Credential.Valid {
		var st string
		if err := tx.QueryRow(ctx, `SELECT status FROM credentials WHERE id = $1`, o.Credential).Scan(&st); err != nil {
			return false, err
		}
		if st == "PENDING" {
			if err := revokeUnlisted(ctx, tx, o.Credential.Bytes, now, ReasonPendingStale); err != nil {
				return false, err
			}
			revoked = true
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	return revoked, s.d.Sessions.RevokeOnboarding(ctx, id, "ONBOARDING_EXPIRED")
}

// Run calls Tick every interval until ctx ends.
func (s *Service) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := s.Tick(ctx); err != nil && ctx.Err() == nil {
				log.Printf("auth: scheduler: %v", err)
			}
		}
	}
}
