package auth

import (
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"pulse/services/internal/ids"
	"pulse/services/internal/problem"
	"pulse/services/internal/session"
)

// relogin handles re-login on a device whose credential is still live
// (DESIGN §6.9: OTP plus one ASK signature, no hold). The ASK signature is
// the BAV-verified enrollment binding over this onboarding's challenge and
// DPoP key. It reports whether it wrote a response. A known key whose
// credential is not PROBATION/ACTIVE is refused outright: re-login never
// revives a revoked, frozen, invalidated or unapproved credential.
func (s *Service) relogin(w http.ResponseWriter, r *http.Request, p session.Principal, o *onboardingRow, m *material) bool {
	ctx := r.Context()
	user := ids.UUID(o.UserID.Bytes)
	tx, err := s.d.Pool.Begin(ctx)
	if err != nil {
		s.fail(w, r, err)
		return true
	}
	defer tx.Rollback(ctx)
	var (
		cred, dev ids.UUID
		status    string
		role      string
		revoked   *time.Time
	)
	err = tx.QueryRow(ctx, `SELECT c.id, c.device_id, c.status, c.role, d.revoked_at FROM credentials c
		JOIN devices d ON d.id = c.device_id WHERE c.user_id = $1 AND c.public_key_spki = $2
		ORDER BY c.created_at DESC LIMIT 1 FOR UPDATE OF c`, user, m.spki).Scan(&cred, &dev, &status, &role, &revoked)
	if errors.Is(err, pgx.ErrNoRows) {
		return false
	}
	if err != nil {
		s.fail(w, r, err)
		return true
	}
	if (status != "PROBATION" && status != "ACTIVE") || revoked != nil {
		problem.Write(w, r, problem.New(problem.CredentialRevoked, "this device key is %s; enroll a new key", status))
		return true
	}
	now := s.now()
	if _, err := tx.Exec(ctx, `UPDATE onboarding_sessions SET state = $2, credential_id = $3, device_id = $4,
		session_issued_at = $5 WHERE id = $1`, o.ID, StateCompleted, cred, dev, now); err != nil {
		s.fail(w, r, err)
		return true
	}
	if err := tx.Commit(ctx); err != nil {
		s.fail(w, r, err)
		return true
	}
	if err := s.d.Sessions.RevokeOnboarding(ctx, o.ID, "RELOGIN"); err != nil {
		s.fail(w, r, err)
		return true
	}
	toks, err := s.d.Sessions.IssueSession(ctx, session.SessionParams{UserID: user, DeviceID: dev,
		CredentialID: cred, DeviceKind: session.KindSigning, JKT: p.JKT})
	if err != nil {
		s.fail(w, r, err)
		return true
	}
	s.notifyAccount(ctx, user, "session.relogin", map[string]any{"device_id": ids.Wire(ids.Device, dev),
		"text": "A device signed back in to your Pulse account."})
	writeJSON(w, http.StatusOK, map[string]any{
		"user_id": ids.Wire(ids.User, user), "device_id": ids.Wire(ids.Device, dev),
		"credential_id": ids.Wire(ids.Credential, cred), "status": status, "role": role,
		"onboarding_state": StateCompleted, "relogin": true, "tokens": toks,
	})
	return true
}
