package social

import (
	"context"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"pulse/services/internal/db"
	"pulse/services/internal/gateway"
	"pulse/services/internal/ids"
	"pulse/services/internal/problem"
	"pulse/services/internal/session"
)

// Soft delete and restore are session-only (§2.3): the author's own post or
// comment, rate-limited, restorable for 30 days. Nothing is hard-deleted
// here; the service role has no DELETE grant on the content tables.

func (s *Service) httpDeletePost(w http.ResponseWriter, r *http.Request) {
	s.softDelete(w, r, ids.Post, true)
}

func (s *Service) httpRestorePost(w http.ResponseWriter, r *http.Request) {
	s.softDelete(w, r, ids.Post, false)
}

func (s *Service) httpDeleteComment(w http.ResponseWriter, r *http.Request) {
	s.softDelete(w, r, ids.Comment, true)
}

func (s *Service) httpRestoreComment(w http.ResponseWriter, r *http.Request) {
	s.softDelete(w, r, ids.Comment, false)
}

func (s *Service) softDelete(w http.ResponseWriter, r *http.Request, kind ids.Kind, del bool) {
	p, ok := principal(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	id, err := ids.ParseKind(r.PathValue("id"), kind)
	if err != nil {
		fail(w, r, problem.New(problem.BadRequest, "id is malformed"))
		return
	}
	if err := s.d.Limiter.Check(ctx, SoftDelete, ids.Wire(ids.User, p.UserID), 1); err != nil {
		fail(w, r, err)
		return
	}
	var deletedAt *time.Time
	err = db.WithRoleTx(ctx, s.d.Pool, db.RoleSocial, func(tx pgx.Tx) error {
		var err error
		deletedAt, err = s.flipDeleted(ctx, tx, p, kind, id, del)
		return err
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	out := map[string]any{"id": ids.Wire(kind, id), "deleted": del}
	if deletedAt != nil {
		out["deleted_at"] = deletedAt.Format(time.RFC3339Nano)
		out["restore_until"] = deletedAt.Add(RestoreWindow).Format(time.RFC3339Nano)
	}
	gateway.WriteJSON(w, http.StatusOK, out)
}

// flipDeleted sets or clears deleted_at on the caller's own row.
func (s *Service) flipDeleted(ctx context.Context, tx pgx.Tx, p session.Principal, kind ids.Kind, id ids.UUID,
	del bool) (*time.Time, error) {
	table := "posts"
	if kind == ids.Comment {
		table = "comments"
	}
	var author ids.UUID
	var deletedAt *time.Time
	err := tx.QueryRow(ctx, `SELECT author_id, deleted_at FROM `+table+` WHERE id = $1 FOR UPDATE`, id).
		Scan(&author, &deletedAt)
	if err == pgx.ErrNoRows || (err == nil && author != p.UserID) {
		// Someone else's content is indistinguishable from missing content.
		return nil, problem.New(problem.NotFound, "not found")
	}
	if err != nil {
		return nil, err
	}
	now := s.now()
	if del {
		if deletedAt != nil {
			return deletedAt, nil // idempotent
		}
		if _, err := tx.Exec(ctx, `UPDATE `+table+` SET deleted_at = $2 WHERE id = $1`, id, now); err != nil {
			return nil, err
		}
		return &now, nil
	}
	if deletedAt == nil {
		return nil, nil // already live
	}
	if now.Sub(*deletedAt) > RestoreWindow {
		return nil, problem.New(problem.RestoreExpired, "the 30-day restore window has passed")
	}
	if _, err := tx.Exec(ctx, `UPDATE `+table+` SET deleted_at = NULL WHERE id = $1`, id); err != nil {
		return nil, err
	}
	return nil, nil
}
