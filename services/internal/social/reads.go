package social

import (
	"net/http"
	"strconv"
	"time"

	"pulse/services/internal/gateway"
	"pulse/services/internal/graph"
	"pulse/services/internal/ids"
	"pulse/services/internal/problem"
)

func postJSON(p *postRow) map[string]any {
	out := map[string]any{
		"post_id": ids.Wire(ids.Post, p.ID), "author_id": ids.Wire(ids.User, p.Author),
		"container_type": p.ContainerType, "audience": p.Visibility, "text": p.Body, "media": normMedia(p.Media),
		"content_hash": wireHash(p.ContentHash), "version": p.Revision,
		"assertion_id":       ids.Wire(ids.Assertion, p.AssertionID),
		"biometric_verified": true, "created_at": p.CreatedAt.UTC().Format(time.RFC3339Nano),
	}
	switch p.ContainerType {
	case graph.ContainerProfile:
		out["container_id"] = ids.Wire(ids.User, p.ContainerID)
	case graph.ContainerGroup:
		out["container_id"] = ids.Wire(ids.Group, p.ContainerID)
	case graph.ContainerPage:
		out["container_id"] = ids.Wire(ids.Page, p.ContainerID)
	}
	if p.LastEdit != nil {
		out["last_edit_assertion_id"] = ids.Wire(ids.Assertion, *p.LastEdit)
	}
	if p.EditedAt != nil {
		out["edited_at"] = p.EditedAt.UTC().Format(time.RFC3339Nano)
	}
	if p.DeletedAt != nil {
		out["deleted_at"] = p.DeletedAt.UTC().Format(time.RFC3339Nano)
	}
	return out
}

// httpGetPost is GET /v1/posts/{id}. The author also sees their own
// soft-deleted post (so it can be restored); others get 404.
func (s *Service) httpGetPost(w http.ResponseWriter, r *http.Request) {
	pr, ok := principal(w, r)
	if !ok {
		return
	}
	id, err := ids.ParseKind(r.PathValue("id"), ids.Post)
	if err != nil {
		fail(w, r, problem.New(problem.BadRequest, "post id is malformed"))
		return
	}
	p, err := loadPost(r.Context(), s.d.Pool, id, false)
	if err == nil && p.Author != pr.UserID {
		p, err = visiblePost(r.Context(), s.d.Pool, pr.UserID, id)
	}
	if err != nil {
		fail(w, r, err)
		return
	}
	gateway.WriteJSON(w, http.StatusOK, postJSON(p))
}

// httpRevisions is GET /v1/posts/{id}/revisions: the individually
// authorized edit history, each revision with its own assertion_id.
func (s *Service) httpRevisions(w http.ResponseWriter, r *http.Request) {
	pr, ok := principal(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	id, err := ids.ParseKind(r.PathValue("id"), ids.Post)
	if err != nil {
		fail(w, r, problem.New(problem.BadRequest, "post id is malformed"))
		return
	}
	post, err := visiblePost(ctx, s.d.Pool, pr.UserID, id)
	if err != nil {
		fail(w, r, err)
		return
	}
	rows, err := s.d.Pool.Query(ctx, `SELECT revision, body, media, visibility, content_hash, assertion_id, created_at
		FROM post_revisions WHERE post_id = $1 ORDER BY revision`, id)
	if err != nil {
		fail(w, r, err)
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	visRev := []string{}
	for rows.Next() {
		var rev int
		var body, vis string
		var media, ch []byte
		var aid ids.UUID
		var at time.Time
		if err := rows.Scan(&rev, &body, &media, &vis, &ch, &aid, &at); err != nil {
			fail(w, r, err)
			return
		}
		visRev = append(visRev, vis)
		out = append(out, map[string]any{"version": rev, "text": body, "media": rawJSON(media), "audience": vis,
			"content_hash": wireHash(ch), "assertion_id": ids.Wire(ids.Assertion, aid),
			"created_at": at.UTC().Format(time.RFC3339Nano)})
	}
	if err := rows.Err(); err != nil {
		fail(w, r, err)
		return
	}
	rows.Close()
	// Each revision was signed with its own audience: a non-author viewer
	// sees only revisions whose own visibility admits them.
	filtered := []map[string]any{}
	for i, rv := range out {
		meta := post.meta()
		meta.Visibility = visRev[i]
		ok, err := graph.CanSee(ctx, s.d.Pool, pr.UserID, meta)
		if err != nil {
			fail(w, r, err)
			return
		}
		if ok {
			filtered = append(filtered, rv)
		}
	}
	gateway.WriteJSON(w, http.StatusOK, map[string]any{"post_id": ids.Wire(ids.Post, id), "revisions": filtered})
}

// httpComments is GET /v1/posts/{id}/comments: live comments, without
// those of users the viewer blocks or is blocked by.
func (s *Service) httpComments(w http.ResponseWriter, r *http.Request) {
	pr, ok := principal(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	id, err := ids.ParseKind(r.PathValue("id"), ids.Post)
	if err != nil {
		fail(w, r, problem.New(problem.BadRequest, "post id is malformed"))
		return
	}
	if _, err := visiblePost(ctx, s.d.Pool, pr.UserID, id); err != nil {
		fail(w, r, err)
		return
	}
	rows, err := s.d.Pool.Query(ctx, `SELECT c.id, c.parent_comment_id, c.author_id, c.body, c.media,
		c.content_hash, c.assertion_id, c.created_at FROM comments c
		WHERE c.post_id = $1 AND c.deleted_at IS NULL AND NOT EXISTS (SELECT 1 FROM blocks b
		  WHERE (b.blocker_id = $2 AND b.blocked_id = c.author_id) OR (b.blocker_id = c.author_id AND b.blocked_id = $2))
		ORDER BY c.created_at, c.id LIMIT 500`, id, pr.UserID)
	if err != nil {
		fail(w, r, err)
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var cid, author, aid ids.UUID
		var parent *ids.UUID
		var body string
		var media, ch []byte
		var at time.Time
		if err := rows.Scan(&cid, &parent, &author, &body, &media, &ch, &aid, &at); err != nil {
			fail(w, r, err)
			return
		}
		c := map[string]any{"comment_id": ids.Wire(ids.Comment, cid), "author_id": ids.Wire(ids.User, author),
			"text": body, "media": rawJSON(media), "content_hash": wireHash(ch),
			"assertion_id": ids.Wire(ids.Assertion, aid), "biometric_verified": true,
			"created_at": at.UTC().Format(time.RFC3339Nano), "parent_comment_id": nil}
		if parent != nil {
			c["parent_comment_id"] = ids.Wire(ids.Comment, *parent)
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		fail(w, r, err)
		return
	}
	gateway.WriteJSON(w, http.StatusOK, map[string]any{"post_id": ids.Wire(ids.Post, id), "comments": out})
}

// httpTimeline is GET /v1/users/{id}/posts: the profile posts the viewer may see.
func (s *Service) httpTimeline(w http.ResponseWriter, r *http.Request) {
	s.listContainer(w, r, ids.User, graph.ContainerProfile)
}

// httpGroupPosts is GET /v1/groups/{id}/posts (members only).
func (s *Service) httpGroupPosts(w http.ResponseWriter, r *http.Request) {
	s.listContainer(w, r, ids.Group, graph.ContainerGroup)
}

func (s *Service) listContainer(w http.ResponseWriter, r *http.Request, kind ids.Kind, ctype string) {
	pr, ok := principal(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	cid, err := ids.ParseKind(r.PathValue("id"), kind)
	if err != nil {
		fail(w, r, problem.New(problem.BadRequest, "id is malformed"))
		return
	}
	limit := 50
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 1 && n <= 100 {
			limit = n
		}
	}
	rows, err := s.d.Pool.Query(ctx, `SELECT `+postCols+` FROM posts WHERE container_type = $1
		AND container_id = $2 AND deleted_at IS NULL ORDER BY created_at DESC, id DESC LIMIT 500`, ctype, cid)
	if err != nil {
		fail(w, r, err)
		return
	}
	var all []*postRow
	for rows.Next() {
		p, err := scanPost(rows)
		if err != nil {
			rows.Close()
			fail(w, r, err)
			return
		}
		all = append(all, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		fail(w, r, err)
		return
	}
	out := []map[string]any{}
	for _, p := range all {
		if len(out) == limit {
			break
		}
		visible, err := graph.CanSee(ctx, s.d.Pool, pr.UserID, p.meta())
		if err != nil {
			fail(w, r, err)
			return
		}
		if visible {
			out = append(out, postJSON(p))
		}
	}
	gateway.WriteJSON(w, http.StatusOK, map[string]any{"posts": out})
}

type rawJSON []byte

func (j rawJSON) MarshalJSON() ([]byte, error) {
	if len(j) == 0 {
		return []byte("[]"), nil
	}
	return j, nil
}
