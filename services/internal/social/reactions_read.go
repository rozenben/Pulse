package social

import (
	"context"
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5"

	"pulse/services/internal/gated"
	"pulse/services/internal/gateway"
	"pulse/services/internal/ids"
	"pulse/services/internal/problem"
)

// ReactionSummary is the read model of one target's reactions.
type ReactionSummary struct {
	TargetID string           `json:"target_id"`
	Counts   map[string]int64 `json:"counts"`
	Total    int64            `json:"total"`
	Mine     any              `json:"my_reaction"`
}

// RowsFunc is the multi-row query surface (pgxpool.Pool.Query, pgx.Tx.Query).
type RowsFunc func(ctx context.Context, sql string, args ...any) (pgx.Rows, error)

// reactionSummary loads counts and the viewer's own reaction.
func reactionSummary(ctx context.Context, q gated.Querier, rows RowsFunc,
	viewer ids.UUID, it *reactionItem) (*ReactionSummary, error) {
	out := &ReactionSummary{TargetID: it.targetWire, Counts: map[string]int64{}}
	rs, err := rows(ctx, `SELECT reaction, cnt FROM reaction_counts WHERE target_type = $1 AND target_id = $2
		AND cnt > 0`, it.targetType, it.targetID)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	for rs.Next() {
		var r string
		var n int64
		if err := rs.Scan(&r, &n); err != nil {
			return nil, err
		}
		out.Counts[r] = n
		out.Total += n
	}
	if err := rs.Err(); err != nil {
		return nil, err
	}
	mine := ReactionNone
	err = q.QueryRow(ctx, `SELECT reaction FROM reactions WHERE target_type = $1 AND target_id = $2 AND user_id = $3`,
		it.targetType, it.targetID, viewer).Scan(&mine)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	out.Mine = wireReaction(mine)
	return out, nil
}

// httpReactionCounts is GET /v1/reactions?target_id=… (session read). A
// target the viewer may not see is 404.
func (s *Service) httpReactionCounts(w http.ResponseWriter, r *http.Request) {
	p, ok := principal(w, r)
	if !ok {
		return
	}
	it, err := parseReactionItem(r.URL.Query().Get("target_id"), nil)
	if err != nil {
		fail(w, r, err)
		return
	}
	if err := authorizeReaction(r.Context(), s.d.Pool, p.UserID, it); err != nil {
		if pr, ok := problem.As(err); ok && pr.Code == problem.ForbiddenTarget {
			err = problem.New(problem.NotFound, "no such target")
		}
		fail(w, r, err)
		return
	}
	sum, err := reactionSummary(r.Context(), s.d.Pool, s.d.Pool.Query, p.UserID, it)
	if err != nil {
		fail(w, r, err)
		return
	}
	gateway.WriteJSON(w, http.StatusOK, sum)
}
