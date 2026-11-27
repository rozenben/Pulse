// Package social is the content service for posts, post edits and comments
// (DESIGN §10.4, §11.6, §11.7). Creating a post (POST_CREATE), editing one
// (POST_EDIT) and commenting (COMMENT_CREATE) are biometric-gated: each
// goes through gated.Executor with a target and content_hash that this
// package derives from the received request bytes, never from the client's
// signed payload (INV-4). Every post revision and every comment stores its
// own assertion_id. Soft delete and restore are session-only.
//
// Writes run under the pulse_social database role, which is the only role
// with write grants on posts, post_revisions and comments.
package social

import (
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"pulse/services/internal/clock"
	"pulse/services/internal/gated"
	"pulse/services/internal/gateway"
	"pulse/services/internal/problem"
	"pulse/services/internal/ratelimit"
	"pulse/services/internal/session"
)

// RestoreWindow is how long a soft-deleted post or comment can be restored.
const RestoreWindow = 30 * 24 * time.Hour

// Limits for the actions without a digest-specified bucket.
var (
	PostEdit   = ratelimit.Limit{Name: "POST_EDIT", Capacity: 60, Window: time.Hour}
	SoftDelete = ratelimit.Limit{Name: "SOFT_DELETE", Capacity: 30, Window: time.Hour}
)

// Deps wires a Service.
type Deps struct {
	Pool    *pgxpool.Pool
	Clock   clock.Clock
	Exec    *gated.Executor
	Gateway *gateway.Gateway
	Limiter *ratelimit.Limiter
}

// Service is the social content service.
type Service struct{ d Deps }

// New returns a Service.
func New(d Deps) (*Service, error) {
	if d.Pool == nil || d.Clock == nil || d.Exec == nil || d.Gateway == nil {
		return nil, errors.New("social: Pool, Clock, Exec and Gateway are required")
	}
	if d.Limiter == nil {
		d.Limiter = d.Exec.Limiter
	}
	if d.Limiter == nil {
		return nil, errors.New("social: a rate limiter is required")
	}
	return &Service{d: d}, nil
}

func (s *Service) now() time.Time { return s.d.Clock.Now().UTC().Truncate(time.Microsecond) }

// Mount registers the social routes.
func (s *Service) Mount(mux *http.ServeMux, gw *gateway.Gateway) {
	gw.HandleGated(mux, "POST /v1/posts", s.httpCreatePost)
	gw.HandleGated(mux, "PATCH /v1/posts/{id}", s.httpEditPost)
	gw.HandleGated(mux, "POST /v1/comments", s.httpCreateComment)
	gw.HandleGated(mux, "POST /v1/reactions", s.httpSetReaction)
	gw.HandleGated(mux, "POST /v1/reactions/batch", s.httpReactionBatch)
	gw.HandleRead(mux, "GET /v1/reactions", s.httpReactionCounts)
	gw.HandleRead(mux, "GET /v1/posts/{id}", s.httpGetPost)
	gw.HandleRead(mux, "GET /v1/posts/{id}/revisions", s.httpRevisions)
	gw.HandleRead(mux, "GET /v1/posts/{id}/comments", s.httpComments)
	gw.HandleRead(mux, "GET /v1/users/{id}/posts", s.httpTimeline)
	gw.HandleRead(mux, "GET /v1/groups/{id}/posts", s.httpGroupPosts)
	gw.HandleRead(mux, "DELETE /v1/posts/{id}", s.httpDeletePost)
	gw.HandleRead(mux, "POST /v1/posts/{id}/restore", s.httpRestorePost)
	gw.HandleRead(mux, "DELETE /v1/comments/{id}", s.httpDeleteComment)
	gw.HandleRead(mux, "POST /v1/comments/{id}/restore", s.httpRestoreComment)
}

func fail(w http.ResponseWriter, r *http.Request, err error) {
	if _, ok := problem.As(err); !ok {
		log.Printf("social: %s %s: %v", r.Method, r.URL.Path, err)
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
