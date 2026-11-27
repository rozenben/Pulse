package social

import (
	"context"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"

	"pulse/services/internal/bavclient"
	"pulse/services/internal/db"
	"pulse/services/internal/gated"
	"pulse/services/internal/gateway"
	"pulse/services/internal/ids"
	"pulse/services/internal/problem"
	"pulse/services/internal/ratelimit"
)

// Per-item batch outcomes.
const (
	ItemApplied  = "APPLIED"
	ItemRejected = "REJECTED"
)

func (s *Service) httpReactionBatch(w http.ResponseWriter, r *http.Request, g *gateway.GatedRequest) {
	resp, err := s.reactionBatch(r.Context(), g)
	gateway.WriteResult(w, r, resp, err)
}

// reactionBatch is POST /v1/reactions/batch (§5.4, INV-28): 1–10
// REACTION_SET items, frozen and signed under one prompt. The BAV verifies
// the single signature over all items (any alteration fails the whole
// batch) and writes one assertion row per item sharing assertion_id. Each
// item is then authorized and applied on its own: a forbidden target fails
// only its item. The whole batch costs len(items) against REACTION_SET.
func (s *Service) reactionBatch(ctx context.Context, g *gateway.GatedRequest) (*gated.Response, error) {
	var b ReactionBatchBody
	if err := decodeStrict(g.Body, &b); err != nil {
		return nil, err
	}
	if len(b.Items) == 0 || len(b.Items) > MaxBatchItems {
		return nil, problem.New(problem.BadRequest, "a batch has 1 to %d items, got %d", MaxBatchItems, len(b.Items))
	}
	items := make([]*reactionItem, len(b.Items))
	expected := make([]bavclient.ExpectedItem, len(b.Items))
	seen := map[string]bool{}
	for i, bi := range b.Items {
		it, err := parseReactionItem(bi.TargetID, bi.Reaction)
		if err != nil {
			if p, ok := problem.As(err); ok {
				return nil, problem.New(p.Code, "item %d: %s", i, p.Detail)
			}
			return nil, err
		}
		if seen[it.targetWire] {
			return nil, problem.New(problem.BadRequest, "item %d: duplicate target in one batch", i)
		}
		seen[it.targetWire] = true
		items[i] = it
		expected[i] = bavclient.ExpectedItem{ActionType: "REACTION_SET", Target: it.signed, ContentHash: it.hashWire}
	}
	user := g.Principal.UserID
	lim, err := s.actionLimit(ctx, ratelimit.ReactionSet, user)
	if err != nil {
		return nil, err
	}
	return s.d.Exec.Run(ctx, gated.Action{
		Principal: g.Principal, ActionType: "REACTION_SET", Envelope: g.Assertion, Items: expected,
		RateLimits: []gated.RateRule{{Limit: lim, Subject: ids.Wire(ids.User, user), Cost: len(items)}},
		Persist: func(ctx context.Context, tx pgx.Tx, v *gated.Verified) (*gated.Result, error) {
			now := s.now()
			results := make([]map[string]any, len(items))
			applied := make([]bool, len(items))
			err := db.InRole(ctx, tx, db.RoleSocial, func() error {
				for i, it := range items {
					res := map[string]any{"batch_index": i, "target_id": it.targetWire,
						"reaction": wireReaction(it.stored)}
					results[i] = res
					if err := authorizeReaction(ctx, tx, user, it); err != nil {
						p, ok := problem.As(err)
						if !ok {
							return err
						}
						res["status"], res["code"], res["http_status"] = ItemRejected, string(p.Code), p.Status
						continue
					}
					prev, err := applyReaction(ctx, tx, user, it, v.AssertionUUID, i, now)
					if err != nil {
						return err
					}
					res["status"], res["previous_reaction"] = ItemApplied, wireReaction(prev)
					applied[i] = true
				}
				return nil
			})
			if err != nil {
				return nil, err
			}
			// Per-item outcome on the BAV rows (owner connection): the target
			// for an applied item, "rejected:<code>" otherwise. This also
			// makes an identical retry return the original per-item results.
			for i, it := range items {
				rid := it.targetWire
				if !applied[i] {
					rid = "rejected:" + results[i]["code"].(string)
				}
				if _, err := tx.Exec(ctx, `UPDATE action_assertions SET resource_id = $3
					WHERE assertion_id = $1 AND batch_index = $2 AND resource_id IS NULL`,
					v.AssertionUUID, i, rid); err != nil {
					return nil, err
				}
			}
			return &gated.Result{Status: http.StatusOK, Body: batchBody(results)}, nil
		},
		Lookup: func(ctx context.Context, q gated.Querier, v *gated.Verified) (*gated.Result, bool, error) {
			results := make([]map[string]any, len(items))
			for i, it := range items {
				res := map[string]any{"batch_index": i, "target_id": it.targetWire, "reaction": wireReaction(it.stored)}
				var rid *string
				if err := q.QueryRow(ctx, `SELECT resource_id FROM action_assertions
					WHERE assertion_id = $1 AND batch_index = $2`, v.AssertionUUID, i).Scan(&rid); err != nil {
					return nil, false, err
				}
				switch {
				case rid == nil:
					return nil, false, nil // never committed
				case strings.HasPrefix(*rid, "rejected:"):
					res["status"], res["code"] = ItemRejected, strings.TrimPrefix(*rid, "rejected:")
				default:
					res["status"] = ItemApplied
				}
				results[i] = res
			}
			return &gated.Result{Status: http.StatusOK, Body: batchBody(results)}, true, nil
		},
		Event: func(v *gated.Verified, res *gated.Result) *gated.Event {
			var targets []map[string]any
			for _, r := range res.Body["results"].([]map[string]any) {
				if r["status"] == ItemApplied {
					targets = append(targets, map[string]any{"target_id": r["target_id"], "reaction": r["reaction"],
						"batch_index": r["batch_index"]})
				}
			}
			return &gated.Event{Stream: "social", Type: "reaction.batch", Data: map[string]any{
				"user_id": ids.Wire(ids.User, user), "assertion_id": v.AssertionID, "items": targets,
			}}
		},
	})
}

func batchBody(results []map[string]any) map[string]any {
	n := 0
	for _, r := range results {
		if r["status"] == ItemApplied {
			n++
		}
	}
	return map[string]any{"results": results, "applied": n, "batch_size": len(results), "biometric_verified": true}
}
