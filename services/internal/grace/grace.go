// Package grace is the grace-period policy surface (DESIGN §5.6.2, §5.6.5):
//
//   - POST /v1/grace/policy: a recipient policy (account default or per
//     chat) or the user's sender cap, each a GRACE_POLICY_SET management
//     assertion verified by the BAV. The stored row keeps the signed record
//     and the policy_version, which must be the user's head + 1. After
//     commit every live chain the change affects ends at once (INV-26) and
//     grace.policy frames sync the user's devices and their DIRECT peers.
//   - GET /v1/conversations/{id}/grace: the peer's effective policy, its
//     current policy_version and the X_eff / Y_eff a sender may request.
//   - POST /v1/blocks and DELETE /v1/blocks/{user_id} (session-only): a
//     block ends grace chains between the two users in both directions.
//   - POST /v1/dev/grace/limits (dev/test only): the runtime system
//     maximums; (0, 0) is the kill switch.
//
// Chain state and per-message enforcement live in the BAV (pulse-bav::grace).
package grace

import (
	"context"
	"errors"
	"log"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"pulse/services/internal/bavclient"
	"pulse/services/internal/clock"
	"pulse/services/internal/gated"
	"pulse/services/internal/gateway"
	"pulse/services/internal/ids"
)

// Policy ranges (§5.6.2) and hard maximums (INV-22).
const (
	XMin, XMax     = 15, 120
	YMin, YMax     = 1, 10
	DefaultX       = 60
	DefaultY       = 5
	DefaultVersion = 1 // implicit head before the first GRACE_POLICY_SET
)

// Limits is the BAV's system-limit surface.
type Limits interface {
	GetGraceLimits(ctx context.Context) (*bavclient.GraceLimits, error)
	SetGraceLimits(ctx context.Context, l bavclient.GraceLimits) (*bavclient.GraceLimits, error)
}

// Deps wires a Service.
type Deps struct {
	Pool    *pgxpool.Pool
	Clock   clock.Clock
	Exec    *gated.Executor
	Gateway *gateway.Gateway
	Limits  Limits
	// DevEndpoints mounts POST /v1/dev/grace/limits (never in production).
	DevEndpoints bool
}

// Service is the grace policy service.
type Service struct{ d Deps }

// New returns a Service.
func New(d Deps) (*Service, error) {
	if d.Pool == nil || d.Clock == nil || d.Exec == nil || d.Gateway == nil {
		return nil, errors.New("grace: Pool, Clock, Exec and Gateway are required")
	}
	return &Service{d: d}, nil
}

func (s *Service) now() time.Time { return s.d.Clock.Now().UTC().Truncate(time.Microsecond) }

// endChains ends matching chains and tells each sender device (grace.ended).
func (s *Service) endChains(ctx context.Context, r bavclient.GraceEndRequest) {
	ended, err := s.d.Exec.EndGrace(ctx, r)
	if err != nil {
		// The BAV re-checks policy head, blocks and credential state on
		// every grace message, so a missed end still fails closed.
		log.Printf("grace: end chains (%s): %v", r.Reason, err)
		return
	}
	for _, c := range ended {
		_, cred, err := ids.Parse(c.CredentialID)
		if err != nil {
			continue
		}
		var dev ids.UUID
		if err := s.d.Pool.QueryRow(ctx, `SELECT device_id FROM credentials WHERE id = $1`, cred).Scan(&dev); err != nil {
			continue
		}
		if conn, ok := s.d.Gateway.Registry().ForDevice(dev); ok {
			_ = conn.Send(ctx, "grace.ended", "", map[string]any{
				"reason": r.Reason, "conversation_id": c.ConversationID,
				"anchor_assertion_id": c.AnchorAssertionID,
			})
		}
	}
}

// pushUsers sends a frame to every live device of the given users.
func (s *Service) pushUsers(ctx context.Context, users []ids.UUID, op string, body any) {
	if len(users) == 0 {
		return
	}
	us := make([]string, len(users))
	for i, u := range users {
		us[i] = u.String()
	}
	rows, err := s.d.Pool.Query(ctx, `SELECT id FROM devices WHERE user_id = ANY($1::uuid[]) AND revoked_at IS NULL`, us)
	if err != nil {
		log.Printf("grace: push %s: %v", op, err)
		return
	}
	var devs []ids.UUID
	for rows.Next() {
		var d ids.UUID
		if rows.Scan(&d) == nil {
			devs = append(devs, d)
		}
	}
	rows.Close()
	for _, d := range devs {
		if conn, ok := s.d.Gateway.Registry().ForDevice(d); ok {
			_ = conn.Send(ctx, op, "", body)
		}
	}
}
