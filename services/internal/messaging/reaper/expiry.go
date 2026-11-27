package reaper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"pulse/services/internal/ids"
)

// ExpiryResult counts one expiry pass.
type ExpiryResult struct {
	Expired     int `json:"expired"`       // content rows deleted at 30 days
	NoticesSent int `json:"notices_sent"`  // message.expired items queued
	StaleRows   int `json:"stale_entries"` // queue_expiry rows whose content was already gone
}

// UndeliveredDevice names one device that never received a message.
type UndeliveredDevice struct {
	DeviceID string `json:"device_id"`
	UserID   string `json:"user_id"`
}

// ExpiredNotice is the body of a message.expired NOTICE (§17.7 step 3).
type ExpiredNotice struct {
	MessageID       string              `json:"message_id"`
	ConversationID  string              `json:"conversation_id"`
	ConversationSeq int64               `json:"conversation_seq"`
	AssertionID     string              `json:"assertion_id"`
	ServerTs        int64               `json:"server_ts"`
	ExpiredAt       int64               `json:"expired_at"`
	Undelivered     []UndeliveredDevice `json:"undelivered"`
	Reason          string              `json:"reason"` // "ttl" | "backstop"
}

type pushed struct{ dev, item ids.UUID }

// Expire walks queue_expiry for every hour that has started and reaps the
// messages that are past expires_at. It never re-sends anything.
func (j *Jobs) Expire(ctx context.Context) (ExpiryResult, error) {
	var res ExpiryResult
	now := j.now()
	for {
		rows, err := j.d.Pool.Query(ctx, `SELECT message_id FROM queue_expiry
			WHERE expiry_hour <= $1 ORDER BY expiry_hour, shard, message_id LIMIT $2`, now, batchLimit)
		if err != nil {
			return res, fmt.Errorf("scan queue_expiry: %w", err)
		}
		var batch []ids.UUID
		for rows.Next() {
			var id ids.UUID
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return res, err
			}
			batch = append(batch, id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return res, err
		}
		progressed := 0
		for _, msg := range batch {
			var out []pushed
			outcome := ""
			err := j.tx(ctx, func(tx pgx.Tx) error {
				var err error
				outcome, out, err = j.expireOne(ctx, tx, msg, now, "ttl")
				return err
			})
			if err != nil {
				return res, fmt.Errorf("expire %s: %w", msg, err)
			}
			switch outcome {
			case "expired":
				res.Expired++
				progressed++
			case "stale":
				res.StaleRows++
				progressed++
			}
			res.NoticesSent += len(out)
			j.push(ctx, out)
		}
		// Messages in the current hour that are not yet due stay queued;
		// stop when a full pass makes no progress.
		if len(batch) < batchLimit || progressed == 0 {
			return res, nil
		}
	}
}

// expireOne reaps msg if it is due. Outcomes: "expired", "stale" (content
// already released; the work-list row is dropped) or "" (not yet due).
func (j *Jobs) expireOne(ctx context.Context, tx pgx.Tx, msg ids.UUID, now time.Time, reason string) (string, []pushed, error) {
	var (
		conv, sender ids.UUID
		seq          int64
		serverTs     time.Time
		expiresAt    time.Time
		env          []byte
	)
	err := tx.QueryRow(ctx, `SELECT conversation_id, conversation_seq, sender_user_id, server_ts, expires_at,
		assertion_envelope FROM queued_messages WHERE message_id = $1 FOR UPDATE`, msg).
		Scan(&conv, &seq, &sender, &serverTs, &expiresAt, &env)
	if errors.Is(err, pgx.ErrNoRows) {
		_, err = tx.Exec(ctx, `DELETE FROM queue_expiry WHERE message_id = $1`, msg)
		return "stale", nil, err
	}
	if err != nil {
		return "", nil, err
	}
	if reason == "ttl" && expiresAt.After(now) {
		return "", nil, nil
	}
	// Step 1: the devices that never received it.
	rows, err := tx.Query(ctx, `SELECT device_id, user_id FROM message_pending WHERE message_id = $1 ORDER BY device_id`, msg)
	if err != nil {
		return "", nil, err
	}
	var undelivered []UndeliveredDevice
	for rows.Next() {
		var d, u ids.UUID
		if err := rows.Scan(&d, &u); err != nil {
			rows.Close()
			return "", nil, err
		}
		undelivered = append(undelivered, UndeliveredDevice{DeviceID: ids.Wire(ids.Device, d), UserID: ids.Wire(ids.User, u)})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return "", nil, err
	}
	// Step 2: content, capsules (inbox rows) and pending rows go (FK
	// cascades), plus the work-list row.
	if _, err := tx.Exec(ctx, `DELETE FROM queued_messages WHERE message_id = $1`, msg); err != nil {
		return "", nil, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM queue_expiry WHERE message_id = $1`, msg); err != nil {
		return "", nil, err
	}
	if len(undelivered) == 0 {
		return "expired", nil, nil
	}
	// Step 3: message.expired to the sender's devices. Step 4: no re-send.
	var fwd struct {
		AssertionID string `json:"assertion_id"`
	}
	_ = json.Unmarshal(env, &fwd)
	body := ExpiredNotice{
		MessageID: ids.Wire(ids.Message, msg), ConversationID: ids.Wire(ids.Conversation, conv),
		ConversationSeq: seq, AssertionID: fwd.AssertionID, ServerTs: serverTs.UnixMilli(),
		ExpiredAt: now.UnixMilli(), Undelivered: undelivered, Reason: reason,
	}
	out, err := queueNotice(ctx, tx, sender, "message.expired", body, now)
	return "expired", out, err
}

// queueNotice inserts one NOTICE item per live (non-revoked) device of user.
func queueNotice(ctx context.Context, tx pgx.Tx, user ids.UUID, kind string, body any, now time.Time) ([]pushed, error) {
	payload, err := json.Marshal(map[string]any{"kind": kind, "body": body})
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT id FROM devices WHERE user_id = $1 AND revoked_at IS NULL ORDER BY id`, user)
	if err != nil {
		return nil, err
	}
	var devs []ids.UUID
	for rows.Next() {
		var d ids.UUID
		if err := rows.Scan(&d); err != nil {
			rows.Close()
			return nil, err
		}
		devs = append(devs, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	day := now.Format("2006-01-02")
	var out []pushed
	for _, d := range devs {
		item := ids.NewV7(now)
		if _, err := tx.Exec(ctx, `INSERT INTO device_inbox (device_id, day, item_id, frame_kind, inline_payload, created_at)
			VALUES ($1,$2,$3,'NOTICE',$4,$5)`, d, day, item, payload, now); err != nil {
			return nil, err
		}
		out = append(out, pushed{dev: d, item: item})
	}
	return out, nil
}

func (j *Jobs) push(ctx context.Context, out []pushed) {
	if j.d.Notify == nil {
		return
	}
	for _, p := range out {
		j.d.Notify(ctx, p.dev, p.item)
	}
}

// BackstopResult counts one backstop pass.
type BackstopResult struct {
	Content    int   `json:"content"`     // queued_messages past backstop_at
	Notices    int64 `json:"notices"`     // NOTICE/CONTROL items past 31 days
	ExpiryRows int64 `json:"expiry_rows"` // queue_expiry rows past 32 days
}

// Backstop is the table-TTL stand-in: whatever the reaper or the final-ack
// delete missed is removed at 31 days (32 for the work list). Senders still
// get message.expired for content that had pending devices.
func (j *Jobs) Backstop(ctx context.Context) (BackstopResult, error) {
	var res BackstopResult
	now := j.now()
	rows, err := j.d.Pool.Query(ctx, `SELECT message_id FROM queued_messages WHERE backstop_at <= $1
		ORDER BY backstop_at LIMIT $2`, now, batchLimit*10)
	if err != nil {
		return res, err
	}
	var due []ids.UUID
	for rows.Next() {
		var id ids.UUID
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return res, err
		}
		due = append(due, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return res, err
	}
	for _, msg := range due {
		var out []pushed
		var outcome string
		if err := j.tx(ctx, func(tx pgx.Tx) error {
			var err error
			outcome, out, err = j.expireOne(ctx, tx, msg, now, "backstop")
			return err
		}); err != nil {
			return res, fmt.Errorf("backstop %s: %w", msg, err)
		}
		if outcome == "expired" {
			res.Content++
		}
		j.push(ctx, out)
	}
	tag, err := j.d.Pool.Exec(ctx, `DELETE FROM device_inbox WHERE frame_kind IN ('NOTICE','CONTROL') AND created_at <= $1`,
		now.Add(-QueueBackstop))
	if err != nil {
		return res, err
	}
	res.Notices = tag.RowsAffected()
	tag, err = j.d.Pool.Exec(ctx, `DELETE FROM queue_expiry WHERE expiry_hour <= $1`, now.Add(-(ExpiryRowTTL - QueueTTL)))
	if err != nil {
		return res, err
	}
	res.ExpiryRows = tag.RowsAffected()
	return res, nil
}
