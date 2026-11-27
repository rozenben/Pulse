package session

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"pulse/services/internal/ids"
)

// CheckLive re-reads a token family and reports SESSION_INVALID if it was
// revoked or has expired. Long-lived connections (the WebSocket gateway)
// call it before every gated frame and periodically, so a revocation or
// sign-out takes effect on open sockets too.
func (m *Manager) CheckLive(ctx context.Context, fid ids.UUID) error {
	var f family
	err := m.pool.QueryRow(ctx, `SELECT `+familyCols+` FROM session_families f WHERE f.id = $1`, fid).Scan(f.scanArgs()...)
	if errors.Is(err, pgx.ErrNoRows) {
		return invalid("unknown session")
	}
	if err != nil {
		return fmt.Errorf("session: load family: %w", err)
	}
	if f.RevokedAt != nil {
		return invalid("session revoked")
	}
	if f.expired(now(m.clk)) {
		return invalid("session expired")
	}
	return nil
}
