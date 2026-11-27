package graph

import (
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"

	"pulse/services/internal/db"
	"pulse/services/internal/gateway"
	"pulse/services/internal/ids"
	"pulse/services/internal/problem"
)

// httpFriends is GET /v1/friends: accepted friends and pending requests.
func (s *Service) httpFriends(w http.ResponseWriter, r *http.Request) {
	p, ok := principal(w, r)
	if !ok {
		return
	}
	rows, err := s.d.Pool.Query(r.Context(), `SELECT CASE WHEN user_low = $1 THEN user_high ELSE user_low END,
		status, requested_by FROM friendships WHERE (user_low = $1 OR user_high = $1)
		AND status IN ('ACCEPTED','PENDING') ORDER BY created_at`, p.UserID)
	if err != nil {
		fail(w, r, err)
		return
	}
	defer rows.Close()
	friends, incoming, outgoing := []string{}, []string{}, []string{}
	for rows.Next() {
		var other, by ids.UUID
		var st string
		if err := rows.Scan(&other, &st, &by); err != nil {
			fail(w, r, err)
			return
		}
		wire := ids.Wire(ids.User, other)
		switch {
		case st == "ACCEPTED":
			friends = append(friends, wire)
		case by == p.UserID:
			outgoing = append(outgoing, wire)
		default:
			incoming = append(incoming, wire)
		}
	}
	if err := rows.Err(); err != nil {
		fail(w, r, err)
		return
	}
	gateway.WriteJSON(w, http.StatusOK, map[string]any{"friends": friends, "incoming": incoming, "outgoing": outgoing})
}

// followee parses a usr_ or page_ id that exists.
func (s *Service) followee(r *http.Request, raw string) (ids.UUID, string, error) {
	kind, u, err := ids.Parse(raw)
	if err != nil {
		return u, "", problem.New(problem.BadRequest, "followee_id is malformed")
	}
	var table, fk string
	switch kind {
	case ids.User:
		table, fk = "users", "USER"
	case ids.Page:
		table, fk = "pages", "PAGE"
	default:
		return u, "", problem.New(problem.BadRequest, "followee_id must be a user or a page")
	}
	var n int
	if err := s.d.Pool.QueryRow(r.Context(), `SELECT count(*) FROM `+table+` WHERE id = $1`, u).Scan(&n); err != nil {
		return u, "", err
	}
	if n == 0 {
		return u, "", problem.New(problem.NotFound, "no such followee")
	}
	return u, fk, nil
}

// httpFollow is POST /v1/follows {followee_id}.
func (s *Service) httpFollow(w http.ResponseWriter, r *http.Request) {
	p, ok := principal(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	var b struct {
		FolloweeID string `json:"followee_id"`
	}
	if err := DecodeStrict(w, r, 4096, &b); err != nil {
		fail(w, r, err)
		return
	}
	f, kind, err := s.followee(r, b.FolloweeID)
	if err == nil && f == p.UserID {
		err = problem.New(problem.BadRequest, "cannot follow yourself")
	}
	if err == nil {
		err = s.limit(ctx, p)
	}
	if err != nil {
		fail(w, r, err)
		return
	}
	err = db.WithRoleTx(ctx, s.d.Pool, db.RoleGraph, func(tx pgx.Tx) error {
		if kind == "USER" {
			if blocked, err := Blocked(ctx, tx, p.UserID, f); err != nil {
				return err
			} else if blocked {
				return problem.New(problem.ForbiddenTarget, "not permitted")
			}
		}
		_, err := tx.Exec(ctx, `INSERT INTO follows (follower_id, followee_id, followee_kind, created_at)
			VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING`, p.UserID, f, kind, s.now())
		return err
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	gateway.WriteJSON(w, http.StatusOK, map[string]any{"followee_id": b.FolloweeID, "following": true})
}

// httpUnfollow is DELETE /v1/follows/{id}.
func (s *Service) httpUnfollow(w http.ResponseWriter, r *http.Request) {
	p, ok := principal(w, r)
	if !ok {
		return
	}
	_, f, err := ids.Parse(r.PathValue("id"))
	if err != nil {
		fail(w, r, problem.New(problem.BadRequest, "id is malformed"))
		return
	}
	err = db.WithRoleTx(r.Context(), s.d.Pool, db.RoleGraph, func(tx pgx.Tx) error {
		_, err := tx.Exec(r.Context(), `DELETE FROM follows WHERE follower_id = $1 AND followee_id = $2`, p.UserID, f)
		return err
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// httpFollows is GET /v1/follows.
func (s *Service) httpFollows(w http.ResponseWriter, r *http.Request) {
	p, ok := principal(w, r)
	if !ok {
		return
	}
	rows, err := s.d.Pool.Query(r.Context(), `SELECT followee_id, followee_kind FROM follows
		WHERE follower_id = $1 ORDER BY created_at`, p.UserID)
	if err != nil {
		fail(w, r, err)
		return
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var f ids.UUID
		var k string
		if err := rows.Scan(&f, &k); err != nil {
			fail(w, r, err)
			return
		}
		if k == "PAGE" {
			out = append(out, ids.Wire(ids.Page, f))
		} else {
			out = append(out, ids.Wire(ids.User, f))
		}
	}
	gateway.WriteJSON(w, http.StatusOK, map[string]any{"following": out})
}

// httpBlock is POST /v1/blocks {user_id}. The block, the BLOCKED friendship
// state and the removal of follows in both directions commit together;
// then the OnBlock hook ends grace chains (INV-26). The response is the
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
	lo, hi := Pair(p.UserID, other)
	err = db.WithRoleTx(ctx, s.d.Pool, db.RoleGraph, func(tx pgx.Tx) error {
		ct, err := tx.Exec(ctx, `INSERT INTO blocks (blocker_id, blocked_id, created_at)
			SELECT $1, u.id, $3 FROM users u WHERE u.id = $2 ON CONFLICT DO NOTHING`, p.UserID, other, s.now())
		if err != nil {
			return err
		}
		if inserted = ct.RowsAffected(); inserted == 0 {
			return nil
		}
		if _, err := tx.Exec(ctx, `INSERT INTO friendships (user_low, user_high, status, requested_by, blocked_by, created_at)
			VALUES ($1, $2, 'BLOCKED', $3, $3, $4)
			ON CONFLICT (user_low, user_high) DO UPDATE SET status = 'BLOCKED',
			  blocked_by = COALESCE(friendships.blocked_by, EXCLUDED.blocked_by), responded_at = EXCLUDED.created_at`,
			lo, hi, p.UserID, s.now()); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM follows WHERE (follower_id = $1 AND followee_id = $2)
			OR (follower_id = $2 AND followee_id = $1)`, p.UserID, other)
		return err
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

// httpUnblock is DELETE /v1/blocks/{user_id}. A former friendship is not
// restored; the BLOCKED row is removed once neither side blocks.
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
	lo, hi := Pair(p.UserID, other)
	err = db.WithRoleTx(ctx, s.d.Pool, db.RoleGraph, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM blocks WHERE blocker_id = $1 AND blocked_id = $2`, p.UserID, other); err != nil {
			return err
		}
		still, err := Blocked(ctx, tx, p.UserID, other)
		if err != nil {
			return err
		}
		if still {
			_, err = tx.Exec(ctx, `UPDATE friendships SET blocked_by = $3 WHERE user_low = $1 AND user_high = $2`,
				lo, hi, other)
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM friendships WHERE user_low = $1 AND user_high = $2 AND status = 'BLOCKED'`, lo, hi)
		return err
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

type nameBody struct {
	Name string `json:"name"`
}

// httpCreateGroup is POST /v1/groups {name}: the creator becomes ADMIN.
func (s *Service) httpCreateGroup(w http.ResponseWriter, r *http.Request) {
	s.createContainer(w, r, ids.Group)
}

// httpCreatePage is POST /v1/pages {name}: the creator owns the page.
func (s *Service) httpCreatePage(w http.ResponseWriter, r *http.Request) {
	s.createContainer(w, r, ids.Page)
}

func (s *Service) createContainer(w http.ResponseWriter, r *http.Request, kind ids.Kind) {
	p, ok := principal(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	var b nameBody
	if err := DecodeStrict(w, r, 4096, &b); err != nil {
		fail(w, r, err)
		return
	}
	b.Name = strings.TrimSpace(b.Name)
	if b.Name == "" || len(b.Name) > 100 {
		fail(w, r, problem.New(problem.BadRequest, "name must be 1-100 characters"))
		return
	}
	if err := s.limit(ctx, p); err != nil {
		fail(w, r, err)
		return
	}
	now := s.now()
	wire, id := ids.New(kind, now)
	err := db.WithRoleTx(ctx, s.d.Pool, db.RoleGraph, func(tx pgx.Tx) error {
		if kind == ids.Page {
			_, err := tx.Exec(ctx, `INSERT INTO pages (id, name, owner_id, created_at) VALUES ($1,$2,$3,$4)`,
				id, b.Name, p.UserID, now)
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO social_groups (id, name, created_by, created_at) VALUES ($1,$2,$3,$4)`,
			id, b.Name, p.UserID, now); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO social_group_members (group_id, user_id, role, joined_at)
			VALUES ($1, $2, 'ADMIN', $3)`, id, p.UserID, now)
		return err
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	gateway.WriteJSON(w, http.StatusCreated, map[string]any{"id": wire, "name": b.Name})
}
