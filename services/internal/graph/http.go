package graph

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"

	"pulse/services/internal/gateway"
	"pulse/services/internal/ids"
	"pulse/services/internal/problem"
	"pulse/services/internal/session"
)

// Mount registers the graph routes (all session-only, §2.3).
func (s *Service) Mount(mux *http.ServeMux, gw *gateway.Gateway) {
	gw.HandleRead(mux, "POST /v1/blocks", s.httpBlock)
	gw.HandleRead(mux, "DELETE /v1/blocks/{user_id}", s.httpUnblock)
	gw.HandleRead(mux, "GET /v1/blocks", s.httpBlocks)
	s.MountUsers(mux, gw)
	s.MountContacts(mux, gw)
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
