package gated

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"pulse/services/internal/events"
)

func rawHash(s string) ([]byte, error) {
	h, ok := strings.CutPrefix(s, "sha256:")
	if !ok || len(h) != 64 {
		return nil, errors.New("not a sha256: hash")
	}
	return hex.DecodeString(h)
}

// eventData wraps the domain data with the assertion reference.
func eventData(v *Verified, ev *Event) (json.RawMessage, error) {
	inner, err := json.Marshal(ev.Data)
	if err != nil {
		return nil, fmt.Errorf("gated: encode event: %w", err)
	}
	return json.Marshal(map[string]any{
		"assertion_id": v.AssertionID, "action_type": v.ActionType,
		"digest": v.Digest, "data": json.RawMessage(inner),
	})
}

func insertOutbox(ctx context.Context, tx pgx.Tx, v *Verified, ev *Event, now time.Time) (int64, error) {
	if ev.Stream == "" || ev.Type == "" {
		return 0, errors.New("gated: event needs stream and type")
	}
	data, err := eventData(v, ev)
	if err != nil {
		return 0, err
	}
	var id int64
	err = tx.QueryRow(ctx, `INSERT INTO event_outbox (stream, event_type, user_id, assertion_id, data, created_at)
		VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
		ev.Stream, ev.Type, v.UserID, v.AssertionUUID, data, now).Scan(&id)
	if err != nil {
		return 0, fmt.Errorf("gated: outbox: %w", err)
	}
	return id, nil
}

// publish sends a committed event; on failure the outbox row stays for the
// relay. The write itself already succeeded, so errors are not returned.
func (e *Executor) publish(ctx context.Context, outboxID int64, v *Verified, ev *Event) {
	if e.Bus == nil {
		return
	}
	data, err := eventData(v, ev)
	if err != nil {
		return
	}
	if _, err := e.Bus.Publish(ctx, ev.Stream, events.Event{Type: ev.Type, UserID: v.UserID, Data: data}); err != nil {
		log.Printf("gated: publish %s deferred to relay: %v", ev.Type, err)
		return
	}
	_, _ = e.Pool.Exec(ctx, `DELETE FROM event_outbox WHERE id = $1`, outboxID)
}

// RelayOnce publishes up to limit outbox rows older than minAge and deletes
// the ones that were published. It returns the number published.
func (e *Executor) RelayOnce(ctx context.Context, minAge time.Duration, limit int) (int, error) {
	if e.Bus == nil {
		return 0, nil
	}
	rows, err := e.Pool.Query(ctx, `SELECT id, stream, event_type, coalesce(user_id, ''), data
		FROM event_outbox WHERE created_at <= $1 ORDER BY id LIMIT $2`, e.now().Add(-minAge), limit)
	if err != nil {
		return 0, fmt.Errorf("gated: relay query: %w", err)
	}
	type row struct {
		id                int64
		stream, typ, user string
		data              json.RawMessage
	}
	var pending []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.stream, &r.typ, &r.user, &r.data); err != nil {
			rows.Close()
			return 0, err
		}
		pending = append(pending, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	n := 0
	for _, r := range pending {
		if _, err := e.Bus.Publish(ctx, r.stream, events.Event{Type: r.typ, UserID: r.user, Data: r.data}); err != nil {
			_, _ = e.Pool.Exec(ctx, `UPDATE event_outbox SET attempts = attempts + 1 WHERE id = $1`, r.id)
			return n, fmt.Errorf("gated: relay publish: %w", err)
		}
		if _, err := e.Pool.Exec(ctx, `DELETE FROM event_outbox WHERE id = $1`, r.id); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// RunRelay drains the outbox every interval until ctx ends.
func (e *Executor) RunRelay(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := e.RelayOnce(ctx, interval, 500); err != nil {
				log.Printf("gated: relay: %v", err)
			}
		}
	}
}
