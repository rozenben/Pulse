// Package graph is the social graph service (DESIGN §10.5, §2.3): friend
// requests, follows, blocks and the social containers (groups, pages).
// All of these are session-only writes. The package also owns the can-see
// and can-write checks every content service uses before it asks the BAV
// to verify an assertion (DESIGN §8.4 step 2).
package graph

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"pulse/services/internal/clock"
	"pulse/services/internal/gateway"
	"pulse/services/internal/ids"
	"pulse/services/internal/problem"
	"pulse/services/internal/ratelimit"
)

// Querier is the read surface shared by pgxpool.Pool and pgx.Tx.
type Querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Container types (posts.container_type) and audiences (posts.visibility).
const (
	ContainerProfile = "PROFILE"
	ContainerGroup   = "GROUP"
	ContainerPage    = "PAGE"

	AudiencePublic  = "PUBLIC"
	AudienceFriends = "FRIENDS"
	AudienceGroup   = "GROUP"
	AudienceOnlyMe  = "ONLY_ME"
)

// GraphWrite bounds session-only graph writes per user.
var GraphWrite = ratelimit.Limit{Name: "GRAPH_WRITE", Capacity: 120, Window: time.Hour}

// Deps wires a Service.
type Deps struct {
	Pool    *pgxpool.Pool
	Clock   clock.Clock
	Gateway *gateway.Gateway
	Limiter *ratelimit.Limiter
	// OnBlock runs after a block commits (e.g. grace chains end, INV-26).
	OnBlock func(ctx context.Context, blocker, blocked ids.UUID)
}

// Service is the graph service.
type Service struct{ d Deps }

// New returns a Service.
func New(d Deps) (*Service, error) {
	if d.Pool == nil || d.Clock == nil || d.Gateway == nil {
		return nil, errors.New("graph: Pool, Clock and Gateway are required")
	}
	return &Service{d: d}, nil
}

func (s *Service) now() time.Time { return s.d.Clock.Now().UTC().Truncate(time.Microsecond) }

// Pair orders two user ids as (low, high) for friendships.
func Pair(a, b ids.UUID) (ids.UUID, ids.UUID) {
	if a.String() < b.String() {
		return a, b
	}
	return b, a
}

// Blocked reports whether either user blocks the other.
func Blocked(ctx context.Context, q Querier, a, b ids.UUID) (bool, error) {
	var n int
	err := q.QueryRow(ctx, `SELECT count(*) FROM blocks
		WHERE (blocker_id = $1 AND blocked_id = $2) OR (blocker_id = $2 AND blocked_id = $1)`, a, b).Scan(&n)
	if err != nil {
		return false, fmt.Errorf("graph: blocked: %w", err)
	}
	return n > 0, nil
}

// Friends reports whether a and b have an accepted friendship.
func Friends(ctx context.Context, q Querier, a, b ids.UUID) (bool, error) {
	if a == b {
		return false, nil
	}
	lo, hi := Pair(a, b)
	var n int
	err := q.QueryRow(ctx, `SELECT count(*) FROM friendships
		WHERE user_low = $1 AND user_high = $2 AND status = 'ACCEPTED'`, lo, hi).Scan(&n)
	if err != nil {
		return false, fmt.Errorf("graph: friends: %w", err)
	}
	return n > 0, nil
}

// GroupRole returns the user's role in a social group ("" if not a member).
func GroupRole(ctx context.Context, q Querier, group, user ids.UUID) (string, error) {
	var role string
	err := q.QueryRow(ctx, `SELECT role FROM social_group_members WHERE group_id = $1 AND user_id = $2`,
		group, user).Scan(&role)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("graph: group role: %w", err)
	}
	return role, nil
}

func pageOwner(ctx context.Context, q Querier, page ids.UUID) (ids.UUID, bool, error) {
	var owner ids.UUID
	err := q.QueryRow(ctx, `SELECT owner_id FROM pages WHERE id = $1`, page).Scan(&owner)
	if errors.Is(err, pgx.ErrNoRows) {
		return owner, false, nil
	}
	if err != nil {
		return owner, false, fmt.Errorf("graph: page: %w", err)
	}
	return owner, true, nil
}

// AudienceAllowed reports whether an audience fits a container type.
func AudienceAllowed(containerType, audience string) bool {
	switch containerType {
	case ContainerProfile:
		return audience == AudiencePublic || audience == AudienceFriends || audience == AudienceOnlyMe
	case ContainerGroup:
		return audience == AudienceGroup
	case ContainerPage:
		return audience == AudiencePublic
	}
	return false
}

// CanPostTo authorizes author to create a post in a container: a profile
// is only its owner's own timeline, a group needs membership, a page needs
// ownership. Anything else is 403 FORBIDDEN_TARGET (the same answer for a
// container that does not exist, so ids cannot be probed).
func CanPostTo(ctx context.Context, q Querier, author ids.UUID, containerType string, container ids.UUID) error {
	forbidden := problem.New(problem.ForbiddenTarget, "not permitted to post in this container")
	switch containerType {
	case ContainerProfile:
		if container != author {
			return forbidden
		}
		return nil
	case ContainerGroup:
		role, err := GroupRole(ctx, q, container, author)
		if err != nil {
			return err
		}
		if role == "" {
			return forbidden
		}
		return nil
	case ContainerPage:
		owner, ok, err := pageOwner(ctx, q, container)
		if err != nil {
			return err
		}
		if !ok || owner != author {
			return forbidden
		}
		return nil
	}
	return forbidden
}

// PostMeta is what visibility decisions need about a post.
type PostMeta struct {
	Author        ids.UUID
	ContainerType string
	ContainerID   ids.UUID
	Visibility    string
}

// CanSee decides whether viewer may read a post. Blocks in either direction
// hide everything; the author always sees their own posts.
func CanSee(ctx context.Context, q Querier, viewer ids.UUID, p PostMeta) (bool, error) {
	if viewer == p.Author {
		return true, nil
	}
	blocked, err := Blocked(ctx, q, viewer, p.Author)
	if err != nil || blocked {
		return false, err
	}
	switch p.Visibility {
	case AudiencePublic:
		return true, nil
	case AudienceFriends:
		return Friends(ctx, q, viewer, p.Author)
	case AudienceGroup:
		role, err := GroupRole(ctx, q, p.ContainerID, viewer)
		return role != "", err
	}
	return false, nil // ONLY_ME
}

// CanInteract decides whether viewer may comment on (or react to) a post:
// it must be visible and the two users must not block each other.
func CanInteract(ctx context.Context, q Querier, viewer ids.UUID, p PostMeta) error {
	ok, err := CanSee(ctx, q, viewer, p)
	if err != nil {
		return err
	}
	if !ok {
		return problem.New(problem.ForbiddenTarget, "not permitted to interact with this post")
	}
	return nil
}
