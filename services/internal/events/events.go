// Package events is the event bus over Redis Streams (stand-in for Kafka,
// docs/DEVIATIONS.md §1). Producers XADD envelopes to named streams;
// consumers read through consumer groups and XACK after processing, so an
// event is redelivered to the group until acknowledged.
//
// Events carry identifiers and hashes only: never secrets, message content
// or biometric data (INV-43).
package events

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"

	"pulse/services/internal/clock"
	"pulse/services/internal/ids"
)

// Well-known streams.
const (
	StreamSecurity = "pulse.security" // session reuse, counter regression, ...
	StreamAudit    = "pulse.audit"    // assertion accept/reject metadata
	StreamDomain   = "pulse.domain"   // posts, comments, reactions, ...
	StreamLedger   = "pulse.ledger"   // device ledger changes
)

// Event is the envelope written to a stream.
type Event struct {
	ID       string          `json:"id"`   // evt UUIDv7 (string form)
	Type     string          `json:"type"` // e.g. "session.refresh_reuse"
	Time     time.Time       `json:"time"`
	UserID   string          `json:"user_id,omitempty"`
	Data     json.RawMessage `json:"data,omitempty"`
	StreamID string          `json:"-"` // Redis entry id, set on read
}

// Publisher publishes events.
type Publisher interface {
	Publish(ctx context.Context, stream string, e Event) (string, error)
}

// Bus implements Publisher and consumer-group reads over Redis Streams.
type Bus struct {
	rdb    *redis.Client
	clk    clock.Clock
	prefix string
	// MaxLen caps each stream (approximate trimming); 0 means no cap.
	MaxLen int64
}

// NewBus returns a Bus. prefix namespaces stream keys (tests use a unique
// prefix; services use "").
func NewBus(rdb *redis.Client, clk clock.Clock, prefix string) *Bus {
	return &Bus{rdb: rdb, clk: clk, prefix: prefix, MaxLen: 1_000_000}
}

func (b *Bus) key(stream string) string { return b.prefix + stream }

// Publish appends e (ID and Time are filled if empty) and returns the
// stream entry id.
func (b *Bus) Publish(ctx context.Context, stream string, e Event) (string, error) {
	if e.Type == "" {
		return "", errors.New("events: empty type")
	}
	if e.ID == "" {
		e.ID = ids.NewV7(b.clk.Now()).String()
	}
	if e.Time.IsZero() {
		e.Time = b.clk.Now()
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return "", err
	}
	args := &redis.XAddArgs{Stream: b.key(stream), Values: map[string]any{"e": raw}}
	if b.MaxLen > 0 {
		args.MaxLen, args.Approx = b.MaxLen, true
	}
	return b.rdb.XAdd(ctx, args).Result()
}

// EnsureGroup creates a consumer group (and the stream) if missing. New
// groups start at "0" so they see existing events.
func (b *Bus) EnsureGroup(ctx context.Context, stream, group string) error {
	err := b.rdb.XGroupCreateMkStream(ctx, b.key(stream), group, "0").Err()
	if err != nil && !strings.Contains(err.Error(), "BUSYGROUP") {
		return fmt.Errorf("events: create group: %w", err)
	}
	return nil
}

// Read returns up to count events for consumer in group, first any pending
// (delivered but unacknowledged) entries for this consumer, then new ones.
// block <= 0 means do not block.
func (b *Bus) Read(ctx context.Context, stream, group, consumer string, count int64, block time.Duration) ([]Event, error) {
	pending, err := b.read(ctx, stream, group, consumer, "0", count, -1)
	if err != nil || len(pending) > 0 {
		return pending, err
	}
	return b.read(ctx, stream, group, consumer, ">", count, block)
}

func (b *Bus) read(ctx context.Context, stream, group, consumer, start string, count int64, block time.Duration) ([]Event, error) {
	if block <= 0 {
		block = -1 // go-redis: negative omits BLOCK
	}
	res, err := b.rdb.XReadGroup(ctx, &redis.XReadGroupArgs{
		Group: group, Consumer: consumer, Streams: []string{b.key(stream), start},
		Count: count, Block: block,
	}).Result()
	if errors.Is(err, redis.Nil) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Event
	for _, s := range res {
		for _, m := range s.Messages {
			var e Event
			raw, _ := m.Values["e"].(string)
			if err := json.Unmarshal([]byte(raw), &e); err != nil {
				// A poison entry is acknowledged so it cannot wedge the group.
				_ = b.rdb.XAck(ctx, b.key(stream), group, m.ID).Err()
				continue
			}
			e.StreamID = m.ID
			out = append(out, e)
		}
	}
	return out, nil
}

// Ack acknowledges processed events.
func (b *Bus) Ack(ctx context.Context, stream, group string, streamIDs ...string) error {
	if len(streamIDs) == 0 {
		return nil
	}
	return b.rdb.XAck(ctx, b.key(stream), group, streamIDs...).Err()
}

// Recorder is an in-memory Publisher for unit tests.
type Recorder struct {
	Events map[string][]Event
}

// NewRecorder returns an empty Recorder.
func NewRecorder() *Recorder { return &Recorder{Events: map[string][]Event{}} }

// Publish records e.
func (r *Recorder) Publish(_ context.Context, stream string, e Event) (string, error) {
	r.Events[stream] = append(r.Events[stream], e)
	return fmt.Sprintf("%d-0", len(r.Events[stream])), nil
}

// Data marshals v for Event.Data, panicking on programmer error.
func Data(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		panic("events: marshal data: " + err.Error())
	}
	return b
}
