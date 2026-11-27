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

// CreateCommentBody is the POST /v1/comments request (§11.7).
type CreateCommentBody struct {
	PostID          string          `json:"post_id"`
	ParentCommentID *string         `json:"parent_comment_id"`
	Text            string          `json:"text"`
	Media           []Media         `json:"media"`
	ActionAssertion json.RawMessage `json:"action_assertion"`
}

type commentRow struct {
	ID        ids.UUID
	PostID    ids.UUID
	Parent    *ids.UUID
	Author    ids.UUID
	DeletedAt *time.Time
}

func loadComment(ctx context.Context, q gated.Querier, id ids.UUID, lock bool) (*commentRow, error) {
	sql := `SELECT id, post_id, parent_comment_id, author_id, deleted_at FROM comments WHERE id = $1`
	if lock {
		sql += ` FOR UPDATE`
	}
	var c commentRow
	err := q.QueryRow(ctx, sql, id).Scan(&c.ID, &c.PostID, &c.Parent, &c.Author, &c.DeletedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, problem.New(problem.NotFound, "no such comment")
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *Service) httpCreateComment(w http.ResponseWriter, r *http.Request, g *gateway.GatedRequest) {
	resp, err := s.createComment(r.Context(), g)
	gateway.WriteResult(w, r, resp, err)
}

// createComment is POST /v1/comments (COMMENT_CREATE). The signed target
// is the post for a top-level comment and the parent comment for a reply;
// threading is one level deep, so a reply to a reply is refused before the
// BAV runs (and again by the schema).
func (s *Service) createComment(ctx context.Context, g *gateway.GatedRequest) (*gated.Response, error) {
	var b CreateCommentBody
	if err := decodeStrict(g.Body, &b); err != nil {
		return nil, err
	}
	postID, err := ids.ParseKind(b.PostID, ids.Post)
	if err != nil {
		return nil, problem.New(problem.BadRequest, "post_id is malformed")
	}
	var parentID *ids.UUID
	target := bavclient.Target{Type: "post", ID: ids.Wire(ids.Post, postID)}
	if b.ParentCommentID != nil {
		u, err := ids.ParseKind(*b.ParentCommentID, ids.Comment)
		if err != nil {
			return nil, problem.New(problem.BadRequest, "parent_comment_id is malformed")
		}
		parentID = &u
		target = bavclient.Target{Type: "comment", ID: ids.Wire(ids.Comment, u)}
	}
	if err := validateContent(b.Text, b.Media); err != nil {
		return nil, err
	}
	chWire, chRaw, err := CommentHash(b.Text, b.Media)
	if err != nil {
		return nil, err
	}
	author := g.Principal.UserID
	authorize := func(ctx context.Context, q gated.Querier) error {
		post, err := loadPost(ctx, q, postID, false)
		if err != nil {
			return err
		}
		if post.DeletedAt != nil {
			return problem.New(problem.NotFound, "no such post")
		}
		// A block between commenter and author is FORBIDDEN_TARGET (the
		// commenter already holds the post id); other invisibility is 404.
		if blocked, err := graph.Blocked(ctx, q, author, post.Author); err != nil {
			return err
		} else if blocked && author != post.Author {
			return problem.New(problem.ForbiddenTarget, "not permitted to interact with this post")
		}
		if ok, err := graph.CanSee(ctx, q, author, post.meta()); err != nil {
			return err
		} else if !ok {
			return problem.New(problem.NotFound, "no such post")
		}
		if parentID == nil {
			return nil
		}
		parent, err := loadComment(ctx, q, *parentID, false)
		if err != nil {
			return err
		}
		if parent.PostID != postID || parent.DeletedAt != nil {
			return problem.New(problem.NotFound, "no such comment on this post")
		}
		if parent.Parent != nil {
			return problem.New(problem.ReplyDepthExceeded, "replies are one level deep; reply to the top-level comment")
		}
		if blocked, err := graph.Blocked(ctx, q, author, parent.Author); err != nil {
			return err
		} else if blocked {
			return problem.New(problem.ForbiddenTarget, "not permitted to reply to this comment")
		}
		return nil
	}
	body := func(cid ids.UUID, created time.Time) map[string]any {
		out := map[string]any{"comment_id": ids.Wire(ids.Comment, cid), "post_id": b.PostID,
			"created_at": created.Format(time.RFC3339Nano), "content_hash": chWire, "biometric_verified": true}
		if parentID != nil {
			out["parent_comment_id"] = ids.Wire(ids.Comment, *parentID)
		}
		return out
	}
	lim, err := s.actionLimit(ctx, ratelimit.CommentCreate, author)
	if err != nil {
		return nil, err
	}
	return s.d.Exec.Run(ctx, gated.Action{
		Principal: g.Principal, ActionType: "COMMENT_CREATE", Envelope: g.Assertion,
		Target: &target, ContentHash: chWire,
		Authorize:  func(ctx context.Context) error { return authorize(ctx, s.d.Pool) },
		RateLimits: []gated.RateRule{{Limit: lim, Subject: ids.Wire(ids.User, author), Cost: 1}},
		Persist: func(ctx context.Context, tx pgx.Tx, v *gated.Verified) (*gated.Result, error) {
			now := s.now()
			wire, cid := ids.New(ids.Comment, now)
			err := db.InRole(ctx, tx, db.RoleSocial, func() error {
				if err := authorize(ctx, tx); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `INSERT INTO comments (id, post_id, parent_comment_id, author_id, body,
					media, content_hash, assertion_id, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
					cid, postID, parentID, author, b.Text, mediaJSON(b.Media), chRaw, v.AssertionUUID, now); err != nil {
					return fmt.Errorf("insert comment: %w", err)
				}
				return nil
			})
			if err != nil {
				return nil, err
			}
			return &gated.Result{Status: http.StatusCreated, ResourceID: wire, Body: body(cid, now)}, nil
		},
		Lookup: func(ctx context.Context, q gated.Querier, v *gated.Verified) (*gated.Result, bool, error) {
			var cid ids.UUID
			var created time.Time
			err := q.QueryRow(ctx, `SELECT id, created_at FROM comments WHERE assertion_id = $1`, v.AssertionUUID).Scan(&cid, &created)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, false, nil
			}
			if err != nil {
				return nil, false, err
			}
			return &gated.Result{Status: http.StatusCreated, Body: body(cid, created)}, true, nil
		},
		Event: func(v *gated.Verified, res *gated.Result) *gated.Event {
			return &gated.Event{Stream: "social", Type: "comment.created", Data: map[string]any{
				"comment_id": res.Body["comment_id"], "post_id": b.PostID, "author_id": ids.Wire(ids.User, author),
				"assertion_id": v.AssertionID,
			}}
		},
	})
}
