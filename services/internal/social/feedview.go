package social

import (
	"context"

	"pulse/services/internal/gated"
	"pulse/services/internal/graph"
	"pulse/services/internal/ids"
)

// PostAudience is the fan-out view of a stored post.
type PostAudience struct {
	Author        ids.UUID
	ContainerType string
	ContainerID   ids.UUID
	Visibility    string
	CreatedAtMs   int64
	Deleted       bool
}

// LoadPostAudience returns the fan-out view of a post.
func LoadPostAudience(ctx context.Context, q gated.Querier, id ids.UUID) (*PostAudience, error) {
	p, err := loadPost(ctx, q, id, false)
	if err != nil {
		return nil, err
	}
	return &PostAudience{Author: p.Author, ContainerType: p.ContainerType, ContainerID: p.ContainerID,
		Visibility: p.Visibility, CreatedAtMs: p.CreatedAt.UnixMilli(), Deleted: p.DeletedAt != nil}, nil
}

// VisiblePostJSON renders the post if the viewer may see it right now
// (live, visible, no block in either direction); ok=false otherwise.
// Reaction counts are attached. The feed re-checks visibility at read
// time, so a block or delete after fan-out hides the entry at once.
func VisiblePostJSON(ctx context.Context, q gated.Querier, rows RowsFunc, viewer, id ids.UUID) (map[string]any, bool, error) {
	p, err := loadPost(ctx, q, id, false)
	if err != nil {
		return nil, false, nil // gone
	}
	if p.DeletedAt != nil {
		return nil, false, nil
	}
	ok, err := graph.CanSee(ctx, q, viewer, p.meta())
	if err != nil || !ok {
		return nil, false, err
	}
	out := postJSON(p)
	it := &reactionItem{targetType: "POST", targetID: p.ID, targetWire: ids.Wire(ids.Post, p.ID)}
	sum, err := reactionSummary(ctx, q, rows, viewer, it)
	if err != nil {
		return nil, false, err
	}
	out["reactions"] = sum.Counts
	out["my_reaction"] = sum.Mine
	return out, true, nil
}
