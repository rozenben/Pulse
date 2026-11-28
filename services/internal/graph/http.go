package graph

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"

	"github.com/jackc/pgx/v5"

	"pulse/services/internal/db"
	"pulse/services/internal/gateway"
	"pulse/services/internal/ids"
	"pulse/services/internal/problem"
	"pulse/services/internal/session"
)

// Mount registers the graph routes (all session-only, §2.3).
func (s *Service) Mount(mux *http.ServeMux, gw *gateway.Gateway) {
	gw.HandleRead(mux, "POST /v1/friends/requests", s.httpFriendRequest)
	gw.HandleRead(mux, "POST /v1/friends/requests/{user_id}/accept", s.httpFriendRespond(true))
	gw.HandleRead(mux, "POST /v1/friends/requests/{user_id}/decline", s.httpFriendRespond(false))
	gw.HandleRead(mux, "DELETE /v1/friends/{user_id}", s.httpUnfriend)
	gw.HandleRead(mux, "GET /v1/friends", s.httpFriends)
	gw.HandleRead(mux, "POST /v1/follows", s.httpFollow)
	gw.HandleRead(mux, "DELETE /v1/follows/{id}", s.httpUnfollow)
	gw.HandleRead(mux, "GET /v1/follows", s.httpFollows)
	gw.HandleRead(mux, "POST /v1/blocks", s.httpBlock)
	gw.HandleRead(mux, "DELETE /v1/blocks/{user_id}", s.httpUnblock)
	gw.HandleRead(mux, "GET /v1/blocks", s.httpBlocks)
	gw.HandleRead(mux, "POST /v1/groups", s.httpCreateGroup)
	gw.HandleRead(mux, "POST /v1/pages", s.httpCreatePage)
	s.MountUsers(mux, gw)
}

func fail(w http.ResponseWriter, r *http.Request, err error) {
	if _, ok := problem.As(err); !ok {
		log.Printf("graph: %s %s: %v", r.Method, r.URL.Path, err)
		err = problem.New(problem.Internal, "internal error")
	}
	problem.WriteError(w, r, err)
}

func principal(w http.ResponseWriter, r *http.Request) (session.Principal, bool) {
	p, ok := session.FromContext(r.Context())
	if !ok || p.Scope != session.ScopeSession || !p.HasUser() {
		problem.Write(w, r, problem.New(problem.SessionInvalid, "a session is required"))
		return p, false
	}
	return p, true
}

// DecodeStrict decodes one JSON object, refusing unknown members.
func DecodeStrict(w http.ResponseWriter, r *http.Request, max int64, v any) error {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, max))
	if err != nil {
		return problem.New(problem.BadRequest, "unreadable body")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return problem.New(problem.BadRequest, "malformed JSON body: %v", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return problem.New(problem.BadRequest, "trailing data after JSON body")
	}
	return nil
}

// limit applies the per-user graph write limit (fail closed on errors).
func (s *Service) limit(ctx context.Context, p session.Principal) error {
	if s.d.Limiter == nil {
		return nil
	}
	return s.d.Limiter.Check(ctx, GraphWrite, ids.Wire(ids.User, p.UserID), 1)
}

// otherUser parses a usr_ id naming an existing user other than me.
func (s *Service) otherUser(ctx context.Context, raw string, me ids.UUID) (ids.UUID, error) {
	u, err := ids.ParseKind(raw, ids.User)
	if err != nil || u == me {
		return u, problem.New(problem.BadRequest, "user_id must name another user")
	}
	var n int
	if err := s.d.Pool.QueryRow(ctx, `SELECT count(*) FROM users WHERE id = $1`, u).Scan(&n); err != nil {
		return u, err
	}
	if n == 0 {
		return u, problem.New(problem.NotFound, "no such user")
	}
	return u, nil
}

type userBody struct {
	UserID string `json:"user_id"`
}

// httpFriendRequest is POST /v1/friends/requests {user_id}. A request to a
// user who already asked us accepts theirs.
func (s *Service) httpFriendRequest(w http.ResponseWriter, r *http.Request) {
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
	other, err := s.otherUser(ctx, b.UserID, p.UserID)
	if err == nil {
		err = s.limit(ctx, p)
	}
	if err != nil {
		fail(w, r, err)
		return
	}
	var status string
	err = db.WithRoleTx(ctx, s.d.Pool, db.RoleGraph, func(tx pgx.Tx) error {
		if blocked, err := Blocked(ctx, tx, p.UserID, other); err != nil {
			return err
		} else if blocked {
			return problem.New(problem.ForbiddenTarget, "not permitted")
		}
		lo, hi := Pair(p.UserID, other)
		var cur string
		var by ids.UUID
		err := tx.QueryRow(ctx, `SELECT status, requested_by FROM friendships
			WHERE user_low = $1 AND user_high = $2 FOR UPDATE`, lo, hi).Scan(&cur, &by)
		now := s.now()
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			status = "PENDING"
			_, err = tx.Exec(ctx, `INSERT INTO friendships (user_low, user_high, status, requested_by, created_at)
				VALUES ($1, $2, 'PENDING', $3, $4)`, lo, hi, p.UserID, now)
			return err
		case err != nil:
			return err
		case cur == "ACCEPTED":
			status = cur
			return nil
		case cur == "PENDING" && by == other:
			status = "ACCEPTED"
			_, err = tx.Exec(ctx, `UPDATE friendships SET status = 'ACCEPTED', responded_at = $3
				WHERE user_low = $1 AND user_high = $2`, lo, hi, now)
			return err
		default: // our own pending request, or a declined one: (re-)request
			status = "PENDING"
			_, err = tx.Exec(ctx, `UPDATE friendships SET status = 'PENDING', requested_by = $3,
				created_at = $4, responded_at = NULL WHERE user_low = $1 AND user_high = $2`, lo, hi, p.UserID, now)
			return err
		}
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	gateway.WriteJSON(w, http.StatusOK, map[string]any{"user_id": ids.Wire(ids.User, other), "status": status})
}

// httpFriendRespond accepts or declines the pending request from {user_id}.
func (s *Service) httpFriendRespond(accept bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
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
		status := "DECLINED"
		if accept {
			status = "ACCEPTED"
		}
		lo, hi := Pair(p.UserID, other)
		var n int64
		err = db.WithRoleTx(ctx, s.d.Pool, db.RoleGraph, func(tx pgx.Tx) error {
			ct, err := tx.Exec(ctx, `UPDATE friendships SET status = $4, responded_at = $5
				WHERE user_low = $1 AND user_high = $2 AND status = 'PENDING' AND requested_by = $3`,
				lo, hi, other, status, s.now())
			n = ct.RowsAffected()
			return err
		})
		if err == nil && n == 0 {
			err = problem.New(problem.NotFound, "no pending request from this user")
		}
		if err != nil {
			fail(w, r, err)
			return
		}
		gateway.WriteJSON(w, http.StatusOK, map[string]any{"user_id": ids.Wire(ids.User, other), "status": status})
	}
}

// httpUnfriend is DELETE /v1/friends/{user_id}: unfriend or cancel.
func (s *Service) httpUnfriend(w http.ResponseWriter, r *http.Request) {
	p, ok := principal(w, r)
	if !ok {
		return
	}
	other, err := ids.ParseKind(r.PathValue("user_id"), ids.User)
	if err != nil {
		fail(w, r, problem.New(problem.BadRequest, "user id is malformed"))
		return
	}
	lo, hi := Pair(p.UserID, other)
	err = db.WithRoleTx(r.Context(), s.d.Pool, db.RoleGraph, func(tx pgx.Tx) error {
		_, err := tx.Exec(r.Context(), `DELETE FROM friendships WHERE user_low = $1 AND user_high = $2
			AND status <> 'BLOCKED'`, lo, hi)
		return err
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
