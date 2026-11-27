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

// MaxBatchItems is the batch cap (§5.4, INV-28).
const MaxBatchItems = 10

// Reactions are stored as these values; removal is NONE (D-8).
var reactionValues = map[string]bool{"LIKE": true, "LOVE": true, "HAHA": true, "WOW": true, "SAD": true, "ANGRY": true}

// ReactionNone is the stored form of a removed reaction.
const ReactionNone = "NONE"

// ReactionBody is the POST /v1/reactions request. Reaction is null to
// remove (D-8); "NONE" is not accepted on the wire.
type ReactionBody struct {
	TargetID        string          `json:"target_id"`
	Reaction        *string         `json:"reaction"`
	ActionAssertion json.RawMessage `json:"action_assertion"`
}

// BatchItemBody is one item of POST /v1/reactions/batch.
type BatchItemBody struct {
	TargetID string  `json:"target_id"`
	Reaction *string `json:"reaction"`
}

// ReactionBatchBody is the POST /v1/reactions/batch request. The item
// order is the signed order.
type ReactionBatchBody struct {
	Items           []BatchItemBody `json:"items"`
	ActionAssertion json.RawMessage `json:"action_assertion"`
}

// ReactionHash is content_hash for REACTION_SET (digest §3.3):
// SHA-256(JCS({"reaction": "LIKE"})) or SHA-256(JCS({"reaction": null})).
func ReactionHash(reaction *string) (string, []byte, error) {
	var v any
	if reaction != nil {
		v = *reaction
	}
	return hashJCS(map[string]any{"reaction": v})
}

// reactionItem is one server-derived reaction intent.
type reactionItem struct {
	targetType string // POST | COMMENT
	targetID   ids.UUID
	targetWire string
	signed     bavclient.Target
	stored     string // LIKE … or NONE
	wire       *string
	hashWire   string
	hashRaw    []byte
}

func parseReactionItem(targetID string, reaction *string) (*reactionItem, error) {
	kind, u, err := ids.Parse(targetID)
	if err != nil {
		return nil, problem.New(problem.BadRequest, "target_id is malformed")
	}
	it := &reactionItem{targetID: u, wire: reaction, targetWire: ids.Wire(kind, u)}
	switch kind {
	case ids.Post:
		it.targetType, it.signed = "POST", bavclient.Target{Type: "post", ID: it.targetWire}
	case ids.Comment:
		it.targetType, it.signed = "COMMENT", bavclient.Target{Type: "comment", ID: it.targetWire}
	default:
		return nil, problem.New(problem.BadRequest, "target_id must be a post or a comment")
	}
	if reaction == nil {
		it.stored = ReactionNone
	} else if reactionValues[*reaction] {
		it.stored = *reaction
	} else {
		return nil, problem.New(problem.BadRequest, "reaction must be one of LIKE, LOVE, HAHA, WOW, SAD, ANGRY or null")
	}
	if it.hashWire, it.hashRaw, err = ReactionHash(reaction); err != nil {
		return nil, err
	}
	return it, nil
}

// authorizeReaction checks that actor may react to the target: it exists,
// is live and visible, and there is no block with its author (or, for a
// comment, with the post author).
func authorizeReaction(ctx context.Context, q gated.Querier, actor ids.UUID, it *reactionItem) error {
	postID := it.targetID
	if it.targetType == "COMMENT" {
		c, err := loadComment(ctx, q, it.targetID, false)
		if err != nil {
			return err
		}
		if c.DeletedAt != nil {
			return problem.New(problem.NotFound, "no such comment")
		}
		if blocked, err := graph.Blocked(ctx, q, actor, c.Author); err != nil {
			return err
		} else if blocked && actor != c.Author {
			return problem.New(problem.ForbiddenTarget, "not permitted to react to this comment")
		}
		postID = c.PostID
	}
	post, err := loadPost(ctx, q, postID, false)
	if err != nil {
		return err
	}
	if post.DeletedAt != nil {
		return problem.New(problem.NotFound, "no such post")
	}
	if blocked, err := graph.Blocked(ctx, q, actor, post.Author); err != nil {
		return err
	} else if blocked && actor != post.Author {
		return problem.New(problem.ForbiddenTarget, "not permitted to react to this post")
	}
	if ok, err := graph.CanSee(ctx, q, actor, post.meta()); err != nil {
		return err
	} else if !ok {
		return problem.New(problem.NotFound, "no such post")
	}
	return nil
}

// actionLimit is base scaled for new accounts (25% for 7 days, §14.1).
func (s *Service) actionLimit(ctx context.Context, base ratelimit.Limit, user ids.UUID) (ratelimit.Limit, error) {
	var created time.Time
	if err := s.d.Pool.QueryRow(ctx, `SELECT created_at FROM users WHERE id = $1`, user).Scan(&created); err != nil {
		return base, fmt.Errorf("social: account age: %w", err)
	}
	return ratelimit.ForAccount(base, created, s.d.Clock.Now()), nil
}

// applyReaction upserts one reaction row and returns the previous value.
// Must run inside db.InRole(RoleSocial).
func applyReaction(ctx context.Context, tx pgx.Tx, user ids.UUID, it *reactionItem, aid ids.UUID,
	batchIndex int, now time.Time) (string, error) {
	prev := ReactionNone
	err := tx.QueryRow(ctx, `SELECT reaction FROM reactions WHERE target_type = $1 AND target_id = $2
		AND user_id = $3 FOR UPDATE`, it.targetType, it.targetID, user).Scan(&prev)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", err
	}
	_, err = tx.Exec(ctx, `INSERT INTO reactions (target_type, target_id, user_id, reaction, target_ref,
		content_hash, assertion_id, batch_index, updated_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
		ON CONFLICT (target_type, target_id, user_id) DO UPDATE SET reaction = EXCLUDED.reaction,
		target_ref = EXCLUDED.target_ref, content_hash = EXCLUDED.content_hash,
		assertion_id = EXCLUDED.assertion_id, batch_index = EXCLUDED.batch_index, updated_at = EXCLUDED.updated_at`,
		it.targetType, it.targetID, user, it.stored, it.targetWire, it.hashRaw, aid, batchIndex, now)
	if err != nil {
		return "", fmt.Errorf("upsert reaction: %w", err)
	}
	return prev, nil
}

func wireReaction(stored string) any {
	if stored == ReactionNone {
		return nil
	}
	return stored
}

func (s *Service) httpSetReaction(w http.ResponseWriter, r *http.Request, g *gateway.GatedRequest) {
	resp, err := s.setReaction(r.Context(), g)
	gateway.WriteResult(w, r, resp, err)
}

// setReaction is POST /v1/reactions: set, change or remove (null). Every
// one of these is a REACTION_SET and needs its own assertion.
func (s *Service) setReaction(ctx context.Context, g *gateway.GatedRequest) (*gated.Response, error) {
	var b ReactionBody
	if err := decodeStrict(g.Body, &b); err != nil {
		return nil, err
	}
	it, err := parseReactionItem(b.TargetID, b.Reaction)
	if err != nil {
		return nil, err
	}
	user := g.Principal.UserID
	lim, err := s.actionLimit(ctx, ratelimit.ReactionSet, user)
	if err != nil {
		return nil, err
	}
	body := func(prev string) map[string]any {
		return map[string]any{"target_id": it.targetWire, "reaction": wireReaction(it.stored),
			"previous_reaction": wireReaction(prev), "content_hash": it.hashWire, "biometric_verified": true}
	}
	return s.d.Exec.Run(ctx, gated.Action{
		Principal: g.Principal, ActionType: "REACTION_SET", Envelope: g.Assertion,
		Target: &it.signed, ContentHash: it.hashWire,
		Authorize:  func(ctx context.Context) error { return authorizeReaction(ctx, s.d.Pool, user, it) },
		RateLimits: []gated.RateRule{{Limit: lim, Subject: ids.Wire(ids.User, user), Cost: 1}},
		Persist: func(ctx context.Context, tx pgx.Tx, v *gated.Verified) (*gated.Result, error) {
			var prev string
			err := db.InRole(ctx, tx, db.RoleSocial, func() error {
				if err := authorizeReaction(ctx, tx, user, it); err != nil {
					return err
				}
				var err error
				prev, err = applyReaction(ctx, tx, user, it, v.AssertionUUID, 0, s.now())
				return err
			})
			if err != nil {
				return nil, err
			}
			return &gated.Result{Status: http.StatusOK, ResourceID: it.targetWire, Body: body(prev)}, nil
		},
		Lookup: func(ctx context.Context, q gated.Querier, v *gated.Verified) (*gated.Result, bool, error) {
			var n int
			if err := q.QueryRow(ctx, `SELECT count(*) FROM action_assertions WHERE assertion_id = $1
				AND resource_id IS NOT NULL`, v.AssertionUUID).Scan(&n); err != nil {
				return nil, false, err
			}
			if n == 0 {
				return nil, false, nil
			}
			res := body(ReactionNone)
			delete(res, "previous_reaction")
			return &gated.Result{Status: http.StatusOK, Body: res}, true, nil
		},
		Event: func(v *gated.Verified, res *gated.Result) *gated.Event {
			return &gated.Event{Stream: "social", Type: "reaction.set", Data: map[string]any{
				"target_id": it.targetWire, "reaction": wireReaction(it.stored),
				"user_id": ids.Wire(ids.User, user), "assertion_id": v.AssertionID,
			}}
		},
	})
}
