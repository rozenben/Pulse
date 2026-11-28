// Package graph is the user-relationship service: user lookup and blocks
// (session-only writes). DESIGN Revision 3 removed friend requests, follows
// and the social containers along with the feed.
package graph

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"pulse/services/internal/clock"
	"pulse/services/internal/gateway"
	"pulse/services/internal/ids"
	"pulse/services/internal/ratelimit"
)

// Querier is the read surface shared by pgxpool.Pool and pgx.Tx.
type Querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// GraphWrite bounds session-only graph writes per user.
var GraphWrite = ratelimit.Limit{Name: "GRAPH_WRITE", Capacity: 120, Window: time.Hour}

// Deps wires a Service.
type Deps struct {
	Pool    *pgxpool.Pool
	Clock   clock.Clock
	Gateway *gateway.Gateway
	Limiter *ratelimit.Limiter
	// OnBlock runs after a block commits (e.g. grace chains end, INV-26).
	OnBlock func(ctx context.Context, blocker, blocked ids.UUID)
}

// Service is the graph service.
type Service struct{ d Deps }

// New returns a Service.
func New(d Deps) (*Service, error) {
	if d.Pool == nil || d.Clock == nil || d.Gateway == nil {
		return nil, errors.New("graph: Pool, Clock and Gateway are required")
	}
	return &Service{d: d}, nil
}

func (s *Service) now() time.Time { return s.d.Clock.Now().UTC().Truncate(time.Microsecond) }

// Blocked reports whether either user blocks the other.
func Blocked(ctx context.Context, q Querier, a, b ids.UUID) (bool, error) {
	var n int
	err := q.QueryRow(ctx, `SELECT count(*) FROM blocks
		WHERE (blocker_id = $1 AND blocked_id = $2) OR (blocker_id = $2 AND blocked_id = $1)`, a, b).Scan(&n)
	if err != nil {
		return false, fmt.Errorf("graph: blocked: %w", err)
	}
	return n > 0, nil
}
