package grace

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"

	"github.com/jackc/pgx/v5"

	"pulse/services/internal/bavclient"
	"pulse/services/internal/gateway"
	"pulse/services/internal/ids"
	"pulse/services/internal/problem"
	"pulse/services/internal/session"
)

// Mount registers the grace routes.
func (s *Service) Mount(mux *http.ServeMux, gw *gateway.Gateway) {
	gw.HandleGated(mux, "POST /v1/grace/policy", s.httpSetPolicy)
	gw.HandleRead(mux, "GET /v1/conversations/{id}/grace", s.httpEffective)
	gw.HandleRead(mux, "POST /v1/blocks", s.httpBlock)
	gw.HandleRead(mux, "DELETE /v1/blocks/{user_id}", s.httpUnblock)
	if s.d.DevEndpoints && s.d.Limits != nil {
		mux.HandleFunc("POST /v1/dev/grace/limits", s.httpDevLimits)
	}
}

func fail(w http.ResponseWriter, r *http.Request, err error) {
	if _, ok := problem.As(err); !ok {
		log.Printf("grace: %s %s: %v", r.Method, r.URL.Path, err)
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

// policyRow returns a user's stored (x, y) for scope.
func (s *Service) policyRow(ctx context.Context, user ids.UUID, scope string) (x, y int, found bool, err error) {
	err = s.d.Pool.QueryRow(ctx, `SELECT x, y FROM grace_policies WHERE user_id = $1 AND scope = $2`,
		user, scope).Scan(&x, &y)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, 0, false, nil
	}
	return x, y, err == nil, err
}

// httpEffective is GET /v1/conversations/{id}/grace: what the caller, as a
// sender, may request in this chat (X_eff / Y_eff) and the peer's current
// policy_version to put in the grant. The BAV recomputes all of it.
func (s *Service) httpEffective(w http.ResponseWriter, r *http.Request) {
	p, ok := principal(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	conv, err := ids.ParseKind(r.PathValue("id"), ids.Conversation)
	if err != nil {
		fail(w, r, problem.New(problem.BadRequest, "conversation id is malformed"))
		return
	}
	peer, err := directMember(ctx, s.d.Pool, conv, p.UserID)
	if err != nil {
		fail(w, r, err)
		return
	}
	x, y, found, err := s.policyRow(ctx, peer, conv.String())
	if err == nil && !found {
		if x, y, found, err = s.policyRow(ctx, peer, ScopeDefault); err == nil && !found {
			x, y = DefaultX, DefaultY
		}
	}
	if err != nil {
		fail(w, r, err)
		return
	}
	cx, cy, found, err := s.policyRow(ctx, p.UserID, ScopeSenderCap)
	if err != nil {
		fail(w, r, err)
		return
	}
	if !found {
		cx, cy = XMax, YMax
	}
	sx, sy := XMax, YMax
	if s.d.Limits != nil {
		l, err := s.d.Limits.GetGraceLimits(ctx)
		if err != nil {
			// Fail closed: without the BAV there is no grace.
			sx, sy = 0, 0
		} else {
			sx, sy = int(l.XMax), int(l.YMax)
		}
	}
	xe, ye := min(x, cx, sx), min(y, cy, sy)
	if xe == 0 || ye == 0 {
		xe, ye = 0, 0
	}
	ver, err := head(ctx, s.d.Pool, peer, false)
	if err != nil {
		fail(w, r, err)
		return
	}
	var accepted bool
	if err := s.d.Pool.QueryRow(ctx, `SELECT accepted_at IS NOT NULL FROM conversations WHERE id = $1`,
		conv).Scan(&accepted); err != nil {
		fail(w, r, err)
		return
	}
	if !accepted {
		xe, ye = 0, 0
	}
	// The caller's own policy for this chat and its head version, so a
	// client can sync its local copy (tighten-only) and sign the next
	// GRACE_POLICY_SET with head + 1.
	ox, oy, found, err := s.policyRow(ctx, p.UserID, conv.String())
	if err == nil && !found {
		if ox, oy, found, err = s.policyRow(ctx, p.UserID, ScopeDefault); err == nil && !found {
			ox, oy = DefaultX, DefaultY
		}
	}
	if err != nil {
		fail(w, r, err)
		return
	}
	ownVer, err := head(ctx, s.d.Pool, p.UserID, false)
	if err != nil {
		fail(w, r, err)
		return
	}
	gateway.WriteJSON(w, http.StatusOK, map[string]any{
		"conversation_id": ids.Wire(ids.Conversation, conv), "peer_user_id": ids.Wire(ids.User, peer),
		"recipient_policy": map[string]int{"x": x, "y": y}, "policy_version": ver,
		"x_eff": xe, "y_eff": ye,
		"own_policy": map[string]any{"x": ox, "y": oy, "policy_version": ownVer},
	})
}

// httpBlock is POST /v1/blocks {user_id} (session-only, §2.3). A block ends
// grace chains between the two users in both directions at once (INV-26).
func (s *Service) httpBlock(w http.ResponseWriter, r *http.Request) {
	p, ok := principal(w, r)
	if !ok {
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if err != nil {
		fail(w, r, problem.New(problem.BadRequest, "unreadable body"))
		return
	}
	var b struct {
		UserID string `json:"user_id"`
	}
	if err := decodeStrict(raw, &b); err != nil {
		fail(w, r, err)
		return
	}
	other, err := ids.ParseKind(b.UserID, ids.User)
	if err != nil || other == p.UserID {
		fail(w, r, problem.New(problem.BadRequest, "user_id must name another user"))
		return
	}
	if _, err := s.d.Pool.Exec(r.Context(), `INSERT INTO blocks (blocker_id, blocked_id, created_at)
		SELECT $1, u.id, $3 FROM users u WHERE u.id = $2 ON CONFLICT DO NOTHING`, p.UserID, other, s.now()); err != nil {
		fail(w, r, err)
		return
	}
	me, them := ids.Wire(ids.User, p.UserID), ids.Wire(ids.User, other)
	ctx := context.WithoutCancel(r.Context())
	s.endChains(ctx, bavclient.GraceEndRequest{UserID: me, PeerUserID: them, Reason: "blocked"})
	s.endChains(ctx, bavclient.GraceEndRequest{UserID: them, PeerUserID: me, Reason: "blocked"})
	// The response is the same whether or not the user exists.
	gateway.WriteJSON(w, http.StatusOK, map[string]any{"blocked_user_id": them})
}

// httpUnblock is DELETE /v1/blocks/{user_id}.
func (s *Service) httpUnblock(w http.ResponseWriter, r *http.Request) {
	p, ok := principal(w, r)
	if !ok {
		return
	}
	other, err := ids.ParseKind(r.PathValue("user_id"), ids.User)
	if err != nil {
		fail(w, r, problem.New(problem.BadRequest, "user id is malformed"))
		return
	}
	if _, err := s.d.Pool.Exec(r.Context(), `DELETE FROM blocks WHERE blocker_id = $1 AND blocked_id = $2`,
		p.UserID, other); err != nil {
		fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// httpDevLimits is POST /v1/dev/grace/limits {x_max, y_max} (dev/test
// only): the operator kill switch stand-in. (0, 0) disables grace and ends
// every live chain; values are clamped to the BAV's configured maximums.
func (s *Service) httpDevLimits(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if err != nil {
		fail(w, r, problem.New(problem.BadRequest, "unreadable body"))
		return
	}
	var l bavclient.GraceLimits
	if err := decodeStrict(raw, &l); err != nil {
		fail(w, r, err)
		return
	}
	out, err := s.d.Limits.SetGraceLimits(r.Context(), l)
	if err != nil {
		fail(w, r, problem.New(problem.BAVUnavailable, "BAV unavailable"))
		return
	}
	b, _ := json.Marshal(out)
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(b)
}
