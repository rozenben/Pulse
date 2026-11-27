package social

import (
	"context"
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
)

func (s *Service) httpEditPost(w http.ResponseWriter, r *http.Request, g *gateway.GatedRequest) {
	resp, err := s.editPost(r.Context(), r.PathValue("id"), g)
	gateway.WriteResult(w, r, resp, err)
}

// editPost is PATCH /v1/posts/{id} (POST_EDIT, target = the post). The
// base_version check happens after the BAV, inside the row-locked
// transaction: a stale base_version is 409 VERSION_CONFLICT and the
// challenge stays consumed (§11.6), so the user must prompt again.
func (s *Service) editPost(ctx context.Context, wireID string, g *gateway.GatedRequest) (*gated.Response, error) {
	pid, err := ids.ParseKind(wireID, ids.Post)
	if err != nil {
		return nil, problem.New(problem.BadRequest, "post id is malformed")
	}
	var b EditPostBody
	if err := decodeStrict(g.Body, &b); err != nil {
		return nil, err
	}
	if b.BaseVersion == nil || *b.BaseVersion < 1 {
		return nil, problem.New(problem.BadRequest, "base_version is required")
	}
	if err := validateContent(b.Text, b.Media); err != nil {
		return nil, err
	}
	base := *b.BaseVersion
	chWire, chRaw, err := PostEditHash(b.Text, b.Media, b.Audience, base)
	if err != nil {
		return nil, err
	}
	editor := g.Principal.UserID
	target := bavclient.Target{Type: "post", ID: ids.Wire(ids.Post, pid)}
	// authorize is shared by the pre-BAV check and the in-transaction one.
	authorize := func(ctx context.Context, q gated.Querier, p *postRow) error {
		if p.DeletedAt != nil {
			return problem.New(problem.NotFound, "no such post")
		}
		if p.Author != editor {
			visible, err := graph.CanSee(ctx, q, editor, p.meta())
			if err != nil {
				return err
			}
			if !visible {
				return problem.New(problem.NotFound, "no such post")
			}
			return problem.New(problem.ForbiddenTarget, "only the author can edit a post")
		}
		if !graph.AudienceAllowed(p.ContainerType, b.Audience) {
			return problem.New(problem.BadRequest, "audience %q is not allowed for this container", b.Audience)
		}
		return graph.CanPostTo(ctx, q, editor, p.ContainerType, p.ContainerID)
	}
	body := func(rev int, edited time.Time) map[string]any {
		return map[string]any{"post_id": target.ID, "version": rev, "edited_at": edited.Format(time.RFC3339Nano),
			"content_hash": chWire, "biometric_verified": true}
	}
	return s.d.Exec.Run(ctx, gated.Action{
		Principal: g.Principal, ActionType: "POST_EDIT", Envelope: g.Assertion,
		Target: &target, ContentHash: chWire,
		Authorize: func(ctx context.Context) error {
			p, err := loadPost(ctx, s.d.Pool, pid, false)
			if err != nil {
				return err
			}
			return authorize(ctx, s.d.Pool, p)
		},
		RateLimits: []gated.RateRule{{Limit: PostEdit, Subject: ids.Wire(ids.User, editor), Cost: 1}},
		Persist: func(ctx context.Context, tx pgx.Tx, v *gated.Verified) (*gated.Result, error) {
			now := s.now()
			var rev int
			err := db.InRole(ctx, tx, db.RoleSocial, func() error {
				p, err := loadPost(ctx, tx, pid, true)
				if err != nil {
					return err
				}
				if err := authorize(ctx, tx, p); err != nil {
					return err
				}
				if p.Revision != base {
					return problem.New(problem.VersionConflict,
						"base_version %d is stale; current version is %d", base, p.Revision)
				}
				rev = p.Revision + 1
				if _, err := tx.Exec(ctx, `INSERT INTO post_revisions (post_id, revision, body, media, visibility,
					content_hash, assertion_id, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
					pid, rev, b.Text, mediaJSON(b.Media), b.Audience, chRaw, v.AssertionUUID, now); err != nil {
					return fmt.Errorf("insert revision: %w", err)
				}
				_, err = tx.Exec(ctx, `UPDATE posts SET body = $2, media = $3, visibility = $4, content_hash = $5,
					revision = $6, last_edit_assertion_id = $7, edited_at = $8 WHERE id = $1`,
					pid, b.Text, mediaJSON(b.Media), b.Audience, chRaw, rev, v.AssertionUUID, now)
				return err
			})
			if err != nil {
				return nil, err
			}
			return &gated.Result{Status: http.StatusOK, ResourceID: target.ID, Body: body(rev, now)}, nil
		},
		Lookup: func(ctx context.Context, q gated.Querier, v *gated.Verified) (*gated.Result, bool, error) {
			var rev int
			var created time.Time
			err := q.QueryRow(ctx, `SELECT revision, created_at FROM post_revisions WHERE assertion_id = $1`,
				v.AssertionUUID).Scan(&rev, &created)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, false, nil
			}
			if err != nil {
				return nil, false, err
			}
			return &gated.Result{Status: http.StatusOK, Body: body(rev, created)}, true, nil
		},
		Event: func(v *gated.Verified, res *gated.Result) *gated.Event {
			return &gated.Event{Stream: "social", Type: "post.edited", Data: map[string]any{
				"post_id": target.ID, "version": res.Body["version"], "assertion_id": v.AssertionID,
			}}
		},
	})
}
