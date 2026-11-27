package feed

import (
	"log"
	"net/http"
	"strconv"

	"github.com/redis/go-redis/v9"

	"pulse/services/internal/gateway"
	"pulse/services/internal/ids"
	"pulse/services/internal/problem"
	"pulse/services/internal/session"
	"pulse/services/internal/social"
)

// Mount registers GET /v1/feed.
func (s *Service) Mount(mux *http.ServeMux, gw *gateway.Gateway) {
	gw.HandleRead(mux, "GET /v1/feed", s.httpFeed)
}

// httpFeed is GET /v1/feed?limit=&before_ms= (session read). Entries the
// viewer can no longer see are skipped (and dropped from the timeline).
func (s *Service) httpFeed(w http.ResponseWriter, r *http.Request) {
	p, ok := session.FromContext(r.Context())
	if !ok || p.Scope != session.ScopeSession || !p.HasUser() {
		problem.Write(w, r, problem.New(problem.SessionInvalid, "a session is required"))
		return
	}
	limit := 20
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 100 {
			problem.Write(w, r, problem.New(problem.BadRequest, "limit must be 1..100"))
			return
		}
		limit = n
	}
	max := "+inf"
	if v := r.URL.Query().Get("before_ms"); v != "" {
		if _, err := strconv.ParseInt(v, 10, 64); err != nil {
			problem.Write(w, r, problem.New(problem.BadRequest, "before_ms must be an integer"))
			return
		}
		max = "(" + v
	}
	ctx := r.Context()
	key := s.key(p.UserID)
	entries, err := s.d.Redis.ZRevRangeByScoreWithScores(ctx, key, &redis.ZRangeBy{
		Max: max, Min: "-inf", Count: int64(limit) * 2}).Result()
	if err != nil {
		// The timeline store is down: report it rather than an empty feed.
		problem.Write(w, r, problem.New(problem.Internal, "feed store unavailable"))
		return
	}
	posts := []map[string]any{}
	var next any
	for _, z := range entries {
		if len(posts) == limit {
			break
		}
		member, _ := z.Member.(string)
		pid, err := ids.ParseUUID(member)
		if err != nil {
			continue
		}
		next = int64(z.Score)
		post, ok, err := social.VisiblePostJSON(ctx, s.d.Pool, s.d.Pool.Query, p.UserID, pid)
		if err != nil {
			log.Printf("feed: hydrate %s: %v", member, err)
			problem.Write(w, r, problem.New(problem.Internal, "internal error"))
			return
		}
		if !ok {
			_ = s.d.Redis.ZRem(ctx, key, member).Err()
			continue
		}
		posts = append(posts, post)
	}
	if len(posts) < limit {
		next = nil
	}
	gateway.WriteJSON(w, http.StatusOK, map[string]any{"posts": posts, "next_before_ms": next})
}
