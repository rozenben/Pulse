package graph

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"pulse/services/internal/db"
	"pulse/services/internal/gateway"
	"pulse/services/internal/ids"
	"pulse/services/internal/problem"
)

// httpBlock is POST /v1/blocks {user_id}. The block commits, then the
// OnBlock hook ends grace chains (INV-26). The response is the
// same whether or not the user exists.
func (s *Service) httpBlock(w http.ResponseWriter, r *http.Request) {
	p, ok := principal(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	var b userBody
	if err := DecodeStrict(w, r, 4096, &b); err != nil {
		fail(w, r, err)
		return
	}
	other, err := ids.ParseKind(b.UserID, ids.User)
	if err != nil || other == p.UserID {
		fail(w, r, problem.New(problem.BadRequest, "user_id must name another user"))
		return
	}
	var inserted int64
	err = db.WithRoleTx(ctx, s.d.Pool, db.RoleGraph, func(tx pgx.Tx) error {
		ct, err := tx.Exec(ctx, `INSERT INTO blocks (blocker_id, blocked_id, created_at)
			SELECT $1, u.id, $3 FROM users u WHERE u.id = $2 ON CONFLICT DO NOTHING`, p.UserID, other, s.now())
		if err != nil {
			return err
		}
		if inserted = ct.RowsAffected(); inserted == 0 {
			return nil
		}
		return nil
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	if inserted > 0 && s.d.OnBlock != nil {
		s.d.OnBlock(ctx, p.UserID, other)
	}
	gateway.WriteJSON(w, http.StatusOK, map[string]any{"blocked_user_id": ids.Wire(ids.User, other)})
}

// httpUnblock is DELETE /v1/blocks/{user_id}.
func (s *Service) httpUnblock(w http.ResponseWriter, r *http.Request) {
	p, ok := principal(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	other, err := ids.ParseKind(r.PathValue("user_id"), ids.User)
	if err != nil {
		fail(w, r, problem.New(problem.BadRequest, "user id is malformed"))
		return
	}
	err = db.WithRoleTx(ctx, s.d.Pool, db.RoleGraph, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM blocks WHERE blocker_id = $1 AND blocked_id = $2`, p.UserID, other); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// httpBlocks is GET /v1/blocks: the caller's own block list.
func (s *Service) httpBlocks(w http.ResponseWriter, r *http.Request) {
	p, ok := principal(w, r)
	if !ok {
		return
	}
	rows, err := s.d.Pool.Query(r.Context(), `SELECT blocked_id FROM blocks WHERE blocker_id = $1 ORDER BY created_at`, p.UserID)
	if err != nil {
		fail(w, r, err)
		return
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var u ids.UUID
		if err := rows.Scan(&u); err != nil {
			fail(w, r, err)
			return
		}
		out = append(out, ids.Wire(ids.User, u))
	}
	gateway.WriteJSON(w, http.StatusOK, map[string]any{"blocked": out})
}
