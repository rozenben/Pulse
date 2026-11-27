package social

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"pulse/services/internal/bavclient"
	"pulse/services/internal/db"
	"pulse/services/internal/gated"
	"pulse/services/internal/gateway"
	"pulse/services/internal/graph"
	"pulse/services/internal/ids"
	"pulse/services/internal/problem"
	"pulse/services/internal/ratelimit"
)

// CreatePostBody is the POST /v1/posts request (§11.6).
type CreatePostBody struct {
	ContainerID     string          `json:"container_id"`
	Text            string          `json:"text"`
	Media           []Media         `json:"media"`
	Audience        string          `json:"audience"`
	ActionAssertion json.RawMessage `json:"action_assertion"`
}

// EditPostBody is the PATCH /v1/posts/{id} request.
type EditPostBody struct {
	BaseVersion     *int            `json:"base_version"`
	Text            string          `json:"text"`
	Media           []Media         `json:"media"`
	Audience        string          `json:"audience"`
	ActionAssertion json.RawMessage `json:"action_assertion"`
}

// container maps a container id to (container_type, uuid, signed target).
func container(wire string) (string, ids.UUID, bavclient.Target, error) {
	kind, u, err := ids.Parse(wire)
	if err != nil {
		return "", u, bavclient.Target{}, problem.New(problem.BadRequest, "container_id is malformed")
	}
	switch kind {
	case ids.User:
		return graph.ContainerProfile, u, bavclient.Target{Type: "timeline", ID: wire}, nil
	case ids.Group:
		return graph.ContainerGroup, u, bavclient.Target{Type: "group", ID: wire}, nil
	case ids.Page:
		return graph.ContainerPage, u, bavclient.Target{Type: "page", ID: wire}, nil
	}
	return "", u, bavclient.Target{}, problem.New(problem.BadRequest, "container_id must be a user, group or page")
}

// postRow is a stored post.
type postRow struct {
	ID            ids.UUID
	Author        ids.UUID
	ContainerType string
	ContainerID   ids.UUID
	Visibility    string
	Body          string
	Media         []Media
	ContentHash   []byte
	AssertionID   ids.UUID
	Revision      int
	LastEdit      *ids.UUID
	CreatedAt     time.Time
	EditedAt      *time.Time
	DeletedAt     *time.Time
}

func (p *postRow) meta() graph.PostMeta {
	return graph.PostMeta{Author: p.Author, ContainerType: p.ContainerType, ContainerID: p.ContainerID,
		Visibility: p.Visibility}
}

const postCols = `id, author_id, container_type, container_id, visibility, body, media, content_hash,
	assertion_id, revision, last_edit_assertion_id, created_at, edited_at, deleted_at`

func scanPost(row pgx.Row) (*postRow, error) {
	var p postRow
	var media []byte
	if err := row.Scan(&p.ID, &p.Author, &p.ContainerType, &p.ContainerID, &p.Visibility, &p.Body, &media,
		&p.ContentHash, &p.AssertionID, &p.Revision, &p.LastEdit, &p.CreatedAt, &p.EditedAt, &p.DeletedAt); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(media, &p.Media); err != nil {
		return nil, fmt.Errorf("social: media: %w", err)
	}
	return &p, nil
}

// loadPost returns the post or 404 NOT_FOUND. lock takes a row lock.
func loadPost(ctx context.Context, q gated.Querier, id ids.UUID, lock bool) (*postRow, error) {
	sql := `SELECT ` + postCols + ` FROM posts WHERE id = $1`
	if lock {
		sql += ` FOR UPDATE`
	}
	p, err := scanPost(q.QueryRow(ctx, sql, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, problem.New(problem.NotFound, "no such post")
	}
	return p, err
}

// visiblePost loads a live post the viewer may see; anything else is 404,
// so hidden posts are indistinguishable from missing ones.
func visiblePost(ctx context.Context, q gated.Querier, viewer, id ids.UUID) (*postRow, error) {
	p, err := loadPost(ctx, q, id, false)
	if err != nil {
		return nil, err
	}
	if p.DeletedAt != nil {
		return nil, problem.New(problem.NotFound, "no such post")
	}
	ok, err := graph.CanSee(ctx, q, viewer, p.meta())
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, problem.New(problem.NotFound, "no such post")
	}
	return p, nil
}

func (s *Service) httpCreatePost(w http.ResponseWriter, r *http.Request, g *gateway.GatedRequest) {
	resp, err := s.createPost(r.Context(), g)
	gateway.WriteResult(w, r, resp, err)
}

func (s *Service) createPost(ctx context.Context, g *gateway.GatedRequest) (*gated.Response, error) {
	var b CreatePostBody
	if err := decodeStrict(g.Body, &b); err != nil {
		return nil, err
	}
	ctype, cid, target, err := container(b.ContainerID)
	if err != nil {
		return nil, err
	}
	if !graph.AudienceAllowed(ctype, b.Audience) {
		return nil, problem.New(problem.BadRequest, "audience %q is not allowed for this container", b.Audience)
	}
	if err := validateContent(b.Text, b.Media); err != nil {
		return nil, err
	}
	chWire, chRaw, err := PostCreateHash(b.Text, b.Media, b.Audience)
	if err != nil {
		return nil, err
	}
	author := g.Principal.UserID
	body := func(postID ids.UUID, aid string, created time.Time) map[string]any {
		return map[string]any{"post_id": ids.Wire(ids.Post, postID), "version": 1,
			"created_at": created.Format(time.RFC3339Nano), "content_hash": chWire, "biometric_verified": true}
	}
	lim, err := s.actionLimit(ctx, ratelimit.PostCreate, author)
	if err != nil {
		return nil, err
	}
	return s.d.Exec.Run(ctx, gated.Action{
		Principal: g.Principal, ActionType: "POST_CREATE", Envelope: g.Assertion,
		Target: &target, ContentHash: chWire,
		Authorize: func(ctx context.Context) error {
			return graph.CanPostTo(ctx, s.d.Pool, author, ctype, cid)
		},
		RateLimits: []gated.RateRule{{Limit: lim, Subject: ids.Wire(ids.User, author), Cost: 1}},
		Persist: func(ctx context.Context, tx pgx.Tx, v *gated.Verified) (*gated.Result, error) {
			now := s.now()
			wire, pid := ids.New(ids.Post, now)
			err := db.InRole(ctx, tx, db.RoleSocial, func() error {
				// Re-check inside the transaction (membership may have changed).
				if err := graph.CanPostTo(ctx, tx, author, ctype, cid); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `INSERT INTO posts (id, author_id, container_type, container_id,
					visibility, body, media, content_hash, assertion_id, revision, created_at)
					VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,1,$10)`,
					pid, author, ctype, cid, b.Audience, b.Text, mediaJSON(b.Media), chRaw, v.AssertionUUID, now); err != nil {
					return fmt.Errorf("insert post: %w", err)
				}
				_, err := tx.Exec(ctx, `INSERT INTO post_revisions (post_id, revision, body, media, visibility,
					content_hash, assertion_id, created_at) VALUES ($1, 1, $2, $3, $4, $5, $6, $7)`,
					pid, b.Text, mediaJSON(b.Media), b.Audience, chRaw, v.AssertionUUID, now)
				return err
			})
			if err != nil {
				return nil, err
			}
			return &gated.Result{Status: http.StatusCreated, ResourceID: wire, Body: body(pid, v.AssertionID, now)}, nil
		},
		Lookup: func(ctx context.Context, q gated.Querier, v *gated.Verified) (*gated.Result, bool, error) {
			var pid ids.UUID
			var created time.Time
			err := q.QueryRow(ctx, `SELECT id, created_at FROM posts WHERE assertion_id = $1`, v.AssertionUUID).Scan(&pid, &created)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, false, nil
			}
			if err != nil {
				return nil, false, err
			}
			return &gated.Result{Status: http.StatusCreated, Body: body(pid, v.AssertionID, created)}, true, nil
		},
		Event: func(v *gated.Verified, res *gated.Result) *gated.Event {
			return &gated.Event{Stream: "social", Type: "post.created", Data: map[string]any{
				"post_id": res.Body["post_id"], "author_id": ids.Wire(ids.User, author),
				"container_id": b.ContainerID, "audience": b.Audience, "assertion_id": v.AssertionID,
			}}
		},
	})
}
