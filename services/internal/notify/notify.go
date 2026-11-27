// Package notify is the notification service (DESIGN §8.3). It consumes
// social events (comment.created, reaction.set, reaction.batch) from the
// "social" Redis stream and notifies the content owner through a Sink. In
// this repository the sink is in-process (Memory, read by tests) plus the
// dev outbox (GET /v1/dev/outbox), standing in for APNs/FCM
// (docs/DEVIATIONS.md). Notifications carry identifiers only, never
// content (INV-43).
package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"pulse/services/internal/events"
	"pulse/services/internal/ids"
	"pulse/services/internal/outbox"
)

// Stream and consumer group.
const (
	Stream = "social"
	Group  = "notify"
)

// Memory is an in-process sink that keeps every message.
type Memory struct {
	mu   sync.Mutex
	msgs []outbox.Message
}

// Send implements outbox.Sink.
func (m *Memory) Send(_ context.Context, msg outbox.Message) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.msgs = append(m.msgs, msg)
	return nil
}

// For returns the messages sent to recipient.
func (m *Memory) For(recipient string) []outbox.Message {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []outbox.Message
	for _, x := range m.msgs {
		if x.Recipient == recipient {
			out = append(out, x)
		}
	}
	return out
}

// Fanout sends to every sink; the first error is returned.
type Fanout []outbox.Sink

// Send implements outbox.Sink.
func (f Fanout) Send(ctx context.Context, m outbox.Message) error {
	var first error
	for _, s := range f {
		if err := s.Send(ctx, m); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// Deps wires a Service.
type Deps struct {
	Pool     *pgxpool.Pool
	Bus      *events.Bus
	Sink     outbox.Sink
	Consumer string
}

// Service consumes social events and notifies owners.
type Service struct{ d Deps }

// New returns a Service and creates its consumer group.
func New(ctx context.Context, d Deps) (*Service, error) {
	if d.Pool == nil || d.Bus == nil || d.Sink == nil {
		return nil, errors.New("notify: Pool, Bus and Sink are required")
	}
	if d.Consumer == "" {
		d.Consumer = "notify-1"
	}
	if err := d.Bus.EnsureGroup(ctx, Stream, Group); err != nil {
		return nil, err
	}
	return &Service{d: d}, nil
}

// ProcessOnce handles available events and returns the number processed.
func (s *Service) ProcessOnce(ctx context.Context) (int, error) {
	total := 0
	for {
		evs, err := s.d.Bus.Read(ctx, Stream, Group, s.d.Consumer, 100, 0)
		if err != nil || len(evs) == 0 {
			return total, err
		}
		var acks []string
		for _, e := range evs {
			if err := s.handle(ctx, e); err != nil {
				return total, fmt.Errorf("notify: %s: %w", e.Type, err)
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
			log.Printf("notify: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

type reactionData struct {
	TargetID   string `json:"target_id"`
	Reaction   any    `json:"reaction"`
	BatchIndex *int   `json:"batch_index,omitempty"`
}

type envelope struct {
	AssertionID string `json:"assertion_id"`
	Data        struct {
		reactionData
		UserID    string         `json:"user_id"`
		AuthorID  string         `json:"author_id"`
		PostID    string         `json:"post_id"`
		CommentID string         `json:"comment_id"`
		Items     []reactionData `json:"items"`
	} `json:"data"`
}

func (s *Service) handle(ctx context.Context, e events.Event) error {
	var env envelope
	if e.Type != "comment.created" && e.Type != "reaction.set" && e.Type != "reaction.batch" {
		return nil
	}
	if err := json.Unmarshal(e.Data, &env); err != nil {
		return nil
	}
	d := env.Data
	switch e.Type {
	case "comment.created":
		return s.notifyOwner(ctx, d.AuthorID, d.PostID, "social.comment", map[string]any{
			"post_id": d.PostID, "comment_id": d.CommentID, "actor_id": d.AuthorID, "assertion_id": env.AssertionID})
	case "reaction.set":
		if d.Reaction == nil {
			return nil // removals are silent
		}
		return s.notifyOwner(ctx, d.UserID, d.TargetID, "social.reaction", map[string]any{
			"target_id": d.TargetID, "reaction": d.Reaction, "actor_id": d.UserID, "assertion_id": env.AssertionID})
	default: // reaction.batch
		for _, it := range d.Items {
			if it.Reaction == nil {
				continue
			}
			if err := s.notifyOwner(ctx, d.UserID, it.TargetID, "social.reaction", map[string]any{
				"target_id": it.TargetID, "reaction": it.Reaction, "actor_id": d.UserID,
				"assertion_id": env.AssertionID, "batch_index": it.BatchIndex}); err != nil {
				return err
			}
		}
		return nil
	}
}

// notifyOwner sends kind to the owner of target (a post or comment) unless
// the actor is the owner.
func (s *Service) notifyOwner(ctx context.Context, actorWire, targetWire, kind string, body map[string]any) error {
	k, u, err := ids.Parse(targetWire)
	if err != nil {
		return nil
	}
	var sql string
	switch k {
	case ids.Post:
		sql = `SELECT author_id FROM posts WHERE id = $1`
	case ids.Comment:
		sql = `SELECT author_id FROM comments WHERE id = $1`
	default:
		return nil
	}
	var owner ids.UUID
	if err := s.d.Pool.QueryRow(ctx, sql, u).Scan(&owner); errors.Is(err, pgx.ErrNoRows) {
		return nil
	} else if err != nil {
		return err
	}
	ownerWire := ids.Wire(ids.User, owner)
	if ownerWire == actorWire {
		return nil
	}
	return s.d.Sink.Send(ctx, outbox.Message{Channel: outbox.InApp, Recipient: ownerWire, Kind: kind, Body: body})
}
