// Package outbox is the dev/test stand-in for SMS and email OTP providers
// and for push services (docs/DEVIATIONS.md): every outbound message is
// written to the dev_outbox table, which tests read through
// GET /v1/dev/outbox. Production would bind Sink to real providers; the
// read endpoint is never mounted outside dev/test.
package outbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Channels of dev_outbox.channel.
const (
	SMS   = "SMS"
	Email = "EMAIL"
	Push  = "PUSH"
	InApp = "IN_APP"
)

// Message is one outbound notification or OTP.
type Message struct {
	Channel   string
	Recipient string // E.164 phone, email address, or a device/user id for push
	Kind      string // e.g. "otp", "ledger.change", "session.refresh_reuse"
	Body      any    // JSON-serialisable; never secrets other than dev OTP codes
}

// Sink delivers outbound messages.
type Sink interface {
	Send(ctx context.Context, m Message) error
}

// Entry is a stored outbox row.
type Entry struct {
	ID        int64           `json:"id"`
	Channel   string          `json:"channel"`
	Recipient string          `json:"recipient"`
	Kind      string          `json:"kind"`
	Body      json.RawMessage `json:"body"`
	CreatedAt time.Time       `json:"created_at"`
}

// PG writes to and reads from dev_outbox.
type PG struct{ pool *pgxpool.Pool }

// NewPG returns a Postgres-backed outbox.
func NewPG(pool *pgxpool.Pool) *PG { return &PG{pool: pool} }

// Send implements Sink.
func (o *PG) Send(ctx context.Context, m Message) error {
	switch m.Channel {
	case SMS, Email, Push, InApp:
	default:
		return fmt.Errorf("outbox: unknown channel %q", m.Channel)
	}
	if m.Recipient == "" || m.Kind == "" {
		return errors.New("outbox: recipient and kind are required")
	}
	body, err := json.Marshal(m.Body)
	if err != nil {
		return fmt.Errorf("outbox: body: %w", err)
	}
	_, err = o.pool.Exec(ctx, `INSERT INTO dev_outbox (channel, recipient, kind, body) VALUES ($1, $2, $3, $4)`,
		m.Channel, m.Recipient, m.Kind, body)
	return err
}

// List returns entries with id > after, optionally filtered by recipient,
// oldest first, at most limit (1..500).
func (o *PG) List(ctx context.Context, recipient string, after int64, limit int) ([]Entry, error) {
	return o.list(ctx, recipient, after, limit, "ASC")
}

// ListNewest returns the latest entries, newest first (dev outbox page).
func (o *PG) ListNewest(ctx context.Context, recipient string, limit int) ([]Entry, error) {
	return o.list(ctx, recipient, 0, limit, "DESC")
}

func (o *PG) list(ctx context.Context, recipient string, after int64, limit int, dir string) ([]Entry, error) {
	if limit <= 0 || limit > 500 {
		limit = 500
	}
	if dir != "DESC" {
		dir = "ASC"
	}
	rows, err := o.pool.Query(ctx, `SELECT id, channel, recipient, kind, body, created_at FROM dev_outbox
		WHERE id > $1 AND ($2 = '' OR recipient = $2) ORDER BY id `+dir+` LIMIT $3`, after, recipient, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Entry{}
	for rows.Next() {
		var e Entry
		if err := rows.Scan(&e.ID, &e.Channel, &e.Recipient, &e.Kind, &e.Body, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
