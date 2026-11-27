// Package feed is the fan-out-on-write home feed (DESIGN §8.3). It consumes
// post.created events from the "social" event stream (Redis Streams, the
// Kafka stand-in) through a consumer group and adds the post to a Redis
// sorted-set timeline per eligible reader. Eligibility is computed from the
// stored post (never from the event payload) and blocked users are left
// out. GET /v1/feed re-checks visibility at read time, so a later block,
// unfriend or delete hides an entry immediately.
//
// The feed holds post ids only; posts are hydrated from Postgres.
package feed

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"pulse/services/internal/clock"
	"pulse/services/internal/events"
	"pulse/services/internal/gateway"
	"pulse/services/internal/graph"
	"pulse/services/internal/ids"
	"pulse/services/internal/social"
)

// Stream and consumer group.
const (
	Stream = "social"
	Group  = "feed"
	// MaxEntries caps each timeline.
	MaxEntries = 500
)

// Deps wires a Service.
type Deps struct {
	Pool    *pgxpool.Pool
	Redis   *redis.Client
	Bus     *events.Bus
	Clock   clock.Clock
	Gateway *gateway.Gateway
	// Prefix namespaces timeline keys (tests); "" in services.
	Prefix string
	// Consumer names this process in the group.
	Consumer string
}

// Service is the feed service.
type Service struct{ d Deps }

// New returns a Service and creates the consumer group.
func New(ctx context.Context, d Deps) (*Service, error) {
	if d.Pool == nil || d.Redis == nil || d.Bus == nil || d.Gateway == nil {
		return nil, errors.New("feed: Pool, Redis, Bus and Gateway are required")
	}
	if d.Clock == nil {
		d.Clock = clock.Real{}
	}
	if d.Consumer == "" {
		d.Consumer = "feed-1"
	}
	if err := d.Bus.EnsureGroup(ctx, Stream, Group); err != nil {
		return nil, err
	}
	return &Service{d: d}, nil
}

func (s *Service) key(user ids.UUID) string { return s.d.Prefix + "feed:" + user.String() }

// ProcessOnce handles the pending and new events available now and returns
// how many were processed. An event that fails is left unacknowledged and
// is retried on the next call.
func (s *Service) ProcessOnce(ctx context.Context) (int, error) {
	total := 0
	for {
		evs, err := s.d.Bus.Read(ctx, Stream, Group, s.d.Consumer, 100, 0)
		if err != nil {
			return total, err
		}
		if len(evs) == 0 {
			return total, nil
		}
		var acks []string
		for _, e := range evs {
			if err := s.handle(ctx, e); err != nil {
				return total, fmt.Errorf("feed: %s %s: %w", e.Type, e.ID, err)
			}
			acks = append(acks, e.StreamID)
			total++
		}
		if err := s.d.Bus.Ack(ctx, Stream, Group, acks...); err != nil {
			return total, err
		}
	}
}

// Run processes events until ctx ends.
func (s *Service) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if _, err := s.ProcessOnce(ctx); err != nil && ctx.Err() == nil {
			log.Printf("feed: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

type envelope struct {
	Data struct {
		PostID string `json:"post_id"`
	} `json:"data"`
}

func (s *Service) handle(ctx context.Context, e events.Event) error {
	if e.Type != "post.created" {
		return nil
	}
	var env envelope
	if err := json.Unmarshal(e.Data, &env); err != nil {
		return nil // malformed: nothing to fan out
	}
	pid, err := ids.ParseKind(env.Data.PostID, ids.Post)
	if err != nil {
		return nil
	}
	return s.FanOut(ctx, pid)
}

// FanOut writes the post into every eligible reader's timeline.
func (s *Service) FanOut(ctx context.Context, pid ids.UUID) error {
	p, err := social.LoadPostAudience(ctx, s.d.Pool, pid)
	if err != nil || p.Deleted {
		return nil // gone before fan-out
	}
	readers, err := s.readers(ctx, p)
	if err != nil {
		return err
	}
	pipe := s.d.Redis.TxPipeline()
	for _, u := range readers {
		k := s.key(u)
		pipe.ZAdd(ctx, k, redis.Z{Score: float64(p.CreatedAtMs), Member: pid.String()})
		pipe.ZRemRangeByRank(ctx, k, 0, -MaxEntries-1)
	}
	_, err = pipe.Exec(ctx)
	return err
}

// readers lists the author plus everyone the audience admits, minus users
// with a block in either direction.
func (s *Service) readers(ctx context.Context, p *social.PostAudience) ([]ids.UUID, error) {
	var q string
	switch {
	case p.Visibility == graph.AudienceOnlyMe:
		return []ids.UUID{p.Author}, nil
	case p.ContainerType == graph.ContainerGroup:
		q = `SELECT user_id FROM social_group_members WHERE group_id = $2`
	case p.ContainerType == graph.ContainerPage:
		q = `SELECT follower_id FROM follows WHERE followee_id = $2
		     UNION SELECT owner_id FROM pages WHERE id = $2`
	case p.Visibility == graph.AudiencePublic:
		q = friendsSQL + ` UNION SELECT follower_id FROM follows WHERE followee_id = $1`
	default: // FRIENDS
		q = friendsSQL
	}
	sql := `SELECT DISTINCT r.u FROM (` + q + `) AS r(u)
		WHERE r.u <> $1 AND $2::uuid IS NOT NULL AND NOT EXISTS (SELECT 1 FROM blocks b
		  WHERE (b.blocker_id = $1 AND b.blocked_id = r.u) OR (b.blocker_id = r.u AND b.blocked_id = $1))`
	rows, err := s.d.Pool.Query(ctx, sql, p.Author, p.ContainerID)
	if err != nil {
		return nil, fmt.Errorf("feed: readers: %w", err)
	}
	defer rows.Close()
	out := []ids.UUID{p.Author}
	for rows.Next() {
		var u ids.UUID
		if err := rows.Scan(&u); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

const friendsSQL = `SELECT CASE WHEN user_low = $1 THEN user_high ELSE user_low END FROM friendships
	WHERE (user_low = $1 OR user_high = $1) AND status = 'ACCEPTED'`
