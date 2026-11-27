package messaging

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"pulse/services/internal/gateway"
	"pulse/services/internal/ids"
	"pulse/services/internal/problem"
)

// InboxItem is one message.new frame body (also the queue read).
type InboxItem struct {
	ItemID          string          `json:"item_id"`
	MessageID       string          `json:"message_id"`
	ConversationID  string          `json:"conversation_id"`
	ConversationSeq int64           `json:"conversation_seq"`
	SenderUserID    string          `json:"sender_user_id"`
	SenderDeviceID  string          `json:"sender_device_id"`
	ServerTs        int64           `json:"server_ts"`
	SealedContent   string          `json:"sealed_content"`
	ContentHash     string          `json:"content_hash"`
	Assertion       json.RawMessage `json:"assertion"`
	AssertionID     string          `json:"assertion_id"`
	BavReceiptSig   string          `json:"bav_receipt_sig"`
	Capsule         json.RawMessage `json:"capsule"`
	// Grace follow-ups (MESSAGE_SEND_GRACE) name their anchor; recipients
	// never render one without it (INV-27).
	ActionType        string `json:"action_type,omitempty"`
	AnchorAssertionID string `json:"anchor_assertion_id,omitempty"`
	GraceIndex        int    `json:"grace_index,omitempty"`
}

// Notice is an inline NOTICE/CONTROL inbox item.
type Notice struct {
	ItemID string          `json:"item_id"`
	Kind   string          `json:"kind"`
	Body   json.RawMessage `json:"body"`
}

const inboxSelect = `SELECT i.item_id, q.message_id, q.conversation_id, q.conversation_seq, q.sender_user_id,
	q.sender_device_id, q.server_ts, q.sealed_content, q.content_hash, q.assertion_envelope, i.capsule
	FROM device_inbox i JOIN queued_messages q ON q.message_id = i.message_id
	WHERE i.device_id = $1 AND i.frame_kind = 'MESSAGE' AND i.capsule IS NOT NULL`

// inbox returns the device's deliverable MESSAGE items (capsule present).
// extra is appended to the WHERE clause with args starting at $2.
func (s *Service) inbox(ctx context.Context, q interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, dev ids.UUID, extra string, args ...any) ([]InboxItem, error) {
	rows, err := q.Query(ctx, inboxSelect+extra+fmt.Sprintf(` ORDER BY q.conversation_id, q.conversation_seq LIMIT %d`, inboxPageLimit),
		append([]any{dev}, args...)...)
	if err != nil {
		return nil, fmt.Errorf("inbox: %w", err)
	}
	defer rows.Close()
	var out []InboxItem
	for rows.Next() {
		var (
			item, msg, conv, su, sd ids.UUID
			seq                     int64
			ts                      time.Time
			sealed, hash, env, caps []byte
		)
		if err := rows.Scan(&item, &msg, &conv, &seq, &su, &sd, &ts, &sealed, &hash, &env, &caps); err != nil {
			return nil, err
		}
		var fwd struct {
			Assertion     json.RawMessage `json:"assertion"`
			AssertionID   string          `json:"assertion_id"`
			BavReceiptSig string          `json:"bav_receipt_sig"`
			ActionType    string          `json:"action_type"`
			Anchor        string          `json:"anchor_assertion_id"`
			GraceIndex    int             `json:"grace_index"`
		}
		if err := json.Unmarshal(env, &fwd); err != nil {
			return nil, fmt.Errorf("inbox: stored envelope: %w", err)
		}
		out = append(out, InboxItem{
			ItemID: item.String(), MessageID: ids.Wire(ids.Message, msg),
			ConversationID: ids.Wire(ids.Conversation, conv), ConversationSeq: seq,
			SenderUserID: ids.Wire(ids.User, su), SenderDeviceID: ids.Wire(ids.Device, sd),
			ServerTs: ms(ts), SealedContent: b64.EncodeToString(sealed),
			ContentHash: "sha256:" + hexs(hash), Assertion: fwd.Assertion, AssertionID: fwd.AssertionID,
			BavReceiptSig: fwd.BavReceiptSig, Capsule: json.RawMessage(caps),
			ActionType: fwd.ActionType, AnchorAssertionID: fwd.Anchor, GraceIndex: fwd.GraceIndex,
		})
	}
	return out, rows.Err()
}

func hexs(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, c := range b {
		out[2*i], out[2*i+1] = digits[c>>4], digits[c&15]
	}
	return string(out)
}

func (s *Service) notices(ctx context.Context, dev ids.UUID) ([]Notice, error) {
	rows, err := s.d.Pool.Query(ctx, `SELECT item_id, inline_payload FROM device_inbox
		WHERE device_id = $1 AND frame_kind IN ('NOTICE','CONTROL') ORDER BY created_at, item_id LIMIT $2`, dev, inboxPageLimit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Notice
	for rows.Next() {
		var id ids.UUID
		var raw []byte
		if err := rows.Scan(&id, &raw); err != nil {
			return nil, err
		}
		var n struct {
			Kind string          `json:"kind"`
			Body json.RawMessage `json:"body"`
		}
		if err := json.Unmarshal(raw, &n); err != nil {
			return nil, err
		}
		out = append(out, Notice{ItemID: id.String(), Kind: n.Kind, Body: n.Body})
	}
	return out, rows.Err()
}

// fanout pushes message.new for msg to every delivery-set device that has a
// capsule and a live socket; offline devices get a content-free wake-up.
func (s *Service) fanout(ctx context.Context, msg ids.UUID) {
	rows, err := s.d.Pool.Query(ctx, `SELECT device_id, capsule IS NOT NULL FROM device_inbox WHERE message_id = $1`, msg)
	if err != nil {
		return
	}
	type tgt struct {
		dev     ids.UUID
		capsule bool
	}
	var ts []tgt
	for rows.Next() {
		var t tgt
		if rows.Scan(&t.dev, &t.capsule) == nil {
			ts = append(ts, t)
		}
	}
	rows.Close()
	for _, t := range ts {
		if !t.capsule {
			continue // waits for POST /capsules
		}
		c, ok := s.d.Gateway.Registry().ForDevice(t.dev)
		if !ok {
			var conv ids.UUID
			if s.d.Pool.QueryRow(ctx, `SELECT conversation_id FROM queued_messages WHERE message_id = $1`, msg).Scan(&conv) == nil {
				s.wake(ctx, t.dev, conv)
			}
			continue
		}
		items, err := s.inbox(ctx, s.d.Pool, t.dev, ` AND i.message_id = $2`, msg)
		if err != nil {
			continue
		}
		for _, it := range items {
			_ = c.Send(ctx, "message.new", "", it)
		}
	}
}

// drain sends a newly connected device its whole undelivered queue.
func (s *Service) drain(ctx context.Context, c *gateway.Conn) {
	_ = s.sync(ctx, c)
}

func (s *Service) sync(ctx context.Context, c *gateway.Conn) error {
	items, err := s.inbox(ctx, s.d.Pool, c.Principal.DeviceID, "")
	if err != nil {
		return err
	}
	for _, it := range items {
		if err := c.Send(ctx, "message.new", "", it); err != nil {
			return err
		}
	}
	ns, err := s.notices(ctx, c.Principal.DeviceID)
	if err != nil {
		return err
	}
	for _, n := range ns {
		if err := c.Send(ctx, "notice", "", n); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) wsSync(ctx context.Context, c *gateway.Conn, f gateway.Frame) (string, any, error) {
	if err := s.sync(ctx, c); err != nil {
		return "", nil, wsErr("message.sync", err)
	}
	return "message.synced", map[string]any{"server_time": ms(s.now())}, nil
}

type ackBody struct {
	MessageID string `json:"message_id"`
}

func parseMessageID(raw json.RawMessage) (ids.UUID, error) {
	var b ackBody
	if err := decodeStrict(raw, &b); err != nil {
		return ids.UUID{}, err
	}
	id, err := ids.ParseKind(b.MessageID, ids.Message)
	if err != nil {
		return ids.UUID{}, problem.New(problem.BadRequest, "message_id is malformed")
	}
	return id, nil
}

// wsAck: the device decrypted, verified (§7.3) and persisted the message
// (INV-34). Its pending and inbox rows are deleted; at the last ack the
// sealed content, capsules and envelope are deleted (INV-30).
func (s *Service) wsAck(ctx context.Context, c *gateway.Conn, f gateway.Frame) (string, any, error) {
	msg, err := parseMessageID(f.D)
	if err != nil {
		return "", nil, err
	}
	released := false
	err = s.tx(ctx, func(tx pgx.Tx) error {
		if err := lockMessage(ctx, tx, msg); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM message_pending WHERE message_id = $1 AND device_id = $2`, msg, c.Principal.DeviceID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return problem.New(problem.NotFound, "no pending delivery of this message for this device")
		}
		if _, err := tx.Exec(ctx, `DELETE FROM device_inbox WHERE device_id = $1 AND message_id = $2`, c.Principal.DeviceID, msg); err != nil {
			return err
		}
		released, err = releaseIfDone(ctx, tx, msg)
		return err
	})
	if err != nil {
		return "", nil, wsErr("message.delivery_ack", err)
	}
	return "message.delivery_acked", map[string]any{"message_id": ids.Wire(ids.Message, msg), "released": released}, nil
}

// lockMessage serializes acks of one message (FOR UPDATE on its row).
func lockMessage(ctx context.Context, tx pgx.Tx, msg ids.UUID) error {
	var one int
	err := tx.QueryRow(ctx, `SELECT 1 FROM queued_messages WHERE message_id = $1 FOR UPDATE`, msg).Scan(&one)
	if errors.Is(err, pgx.ErrNoRows) {
		return problem.New(problem.NotFound, "message is not queued")
	}
	return err
}

// releaseIfDone deletes the content once no delivery-set device is pending.
func releaseIfDone(ctx context.Context, tx pgx.Tx, msg ids.UUID) (bool, error) {
	var left int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM message_pending WHERE message_id = $1`, msg).Scan(&left); err != nil {
		return false, err
	}
	if left > 0 {
		return false, nil
	}
	if _, err := tx.Exec(ctx, `DELETE FROM queued_messages WHERE message_id = $1`, msg); err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM queue_expiry WHERE message_id = $1`, msg); err != nil {
		return false, err
	}
	return true, nil
}

// wsNack: the device could not decrypt the capsule. The sender is asked for
// a fresh capsule; after NackLimit nacks the device must restore the
// message from a sibling and its pending row is cleared.
func (s *Service) wsNack(ctx context.Context, c *gateway.Conn, f gateway.Frame) (string, any, error) {
	msg, err := parseMessageID(f.D)
	if err != nil {
		return "", nil, err
	}
	dev := c.Principal.DeviceID
	var (
		count        int
		senderDev    ids.UUID
		assertionEnv []byte
		noticeID     ids.UUID
		released     bool
	)
	err = s.tx(ctx, func(tx pgx.Tx) error {
		if err := lockMessage(ctx, tx, msg); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `UPDATE message_pending SET nack_count = nack_count + 1
			WHERE message_id = $1 AND device_id = $2 RETURNING nack_count`, msg, dev).Scan(&count)
		if errors.Is(err, pgx.ErrNoRows) {
			return problem.New(problem.NotFound, "no pending delivery of this message for this device")
		}
		if err != nil {
			return err
		}
		if count >= NackLimit {
			if _, err := tx.Exec(ctx, `DELETE FROM message_pending WHERE message_id = $1 AND device_id = $2`, msg, dev); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `DELETE FROM device_inbox WHERE device_id = $1 AND message_id = $2`, dev, msg); err != nil {
				return err
			}
			released, err = releaseIfDone(ctx, tx, msg)
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT sender_device_id, assertion_envelope FROM queued_messages WHERE message_id = $1`,
			msg).Scan(&senderDev, &assertionEnv); err != nil {
			return err
		}
		var fwd struct {
			AssertionID string `json:"assertion_id"`
		}
		_ = json.Unmarshal(assertionEnv, &fwd)
		payload, _ := json.Marshal(map[string]any{"kind": "message.capsule_request", "body": map[string]any{
			"assertion_id": fwd.AssertionID, "message_id": ids.Wire(ids.Message, msg), "device_id": ids.Wire(ids.Device, dev),
		}})
		now := s.now()
		noticeID = ids.NewV7(now)
		_, err = tx.Exec(ctx, `INSERT INTO device_inbox (device_id, day, item_id, frame_kind, inline_payload, created_at)
			VALUES ($1,$2,$3,'NOTICE',$4,$5)`, senderDev, now.UTC().Format("2006-01-02"), noticeID, payload, now)
		return err
	})
	if err != nil {
		return "", nil, wsErr("message.nack", err)
	}
	mw := ids.Wire(ids.Message, msg)
	if count >= NackLimit {
		return "message.restore_from_sibling", map[string]any{"message_id": mw, "released": released}, nil
	}
	if sc, ok := s.d.Gateway.Registry().ForDevice(senderDev); ok {
		if ns, err := s.notices(ctx, senderDev); err == nil {
			for _, n := range ns {
				if n.ItemID == noticeID.String() {
					_ = sc.Send(ctx, "notice", "", n)
				}
			}
		}
	}
	return "message.nacked", map[string]any{"message_id": mw, "nack_count": count}, nil
}

// wsNoticeAck deletes one NOTICE/CONTROL item of the caller's device.
func (s *Service) wsNoticeAck(ctx context.Context, c *gateway.Conn, f gateway.Frame) (string, any, error) {
	var b struct {
		ItemID string `json:"item_id"`
	}
	if err := decodeStrict(f.D, &b); err != nil {
		return "", nil, err
	}
	id, err := ids.ParseUUID(b.ItemID)
	if err != nil {
		return "", nil, problem.New(problem.BadRequest, "item_id is malformed")
	}
	tag, err := s.d.Pool.Exec(ctx, `DELETE FROM device_inbox WHERE device_id = $1 AND item_id = $2
		AND frame_kind IN ('NOTICE','CONTROL')`, c.Principal.DeviceID, id)
	if err != nil {
		return "", nil, wsErr("notice.ack", err)
	}
	if tag.RowsAffected() == 0 {
		return "", nil, problem.New(problem.NotFound, "no such notice")
	}
	return "notice.acked", map[string]any{"item_id": b.ItemID}, nil
}

type capsulesBody struct {
	RecipientEnvelopes []RecipientEnvelope `json:"recipient_envelopes"`
}

// httpCapsules supplies missing or re-encrypted capsules against an
// accepted assertion (INV-33): the content row must still exist, the caller
// must be the sending device, and every device must still be pending in the
// snapshotted delivery set. Any violation rejects the whole request.
func (s *Service) httpCapsules(w http.ResponseWriter, r *http.Request) {
	p, ok := principal(w, r)
	if !ok {
		return
	}
	aid, err := ids.ParseKind(r.PathValue("assertion_id"), ids.Assertion)
	if err != nil {
		problem.Write(w, r, problem.New(problem.BadRequest, "assertion_id is malformed"))
		return
	}
	raw, ok := readBody(w, r, maxCapsuleBody)
	if !ok {
		return
	}
	var b capsulesBody
	if err := decodeStrict(raw, &b); err != nil {
		fail(w, r, err)
		return
	}
	if len(b.RecipientEnvelopes) == 0 || len(b.RecipientEnvelopes) > MaxRecipients {
		fail(w, r, problem.New(problem.BadRequest, "1..%d recipient envelopes required", MaxRecipients))
		return
	}
	caps := map[ids.UUID][]byte{}
	for _, e := range b.RecipientEnvelopes {
		dev, err := ids.ParseKind(e.DeviceID, ids.Device)
		if err != nil {
			fail(w, r, problem.New(problem.BadRequest, "recipient device_id is malformed"))
			return
		}
		if _, dup := caps[dev]; dup || len(e.Capsule) == 0 || string(e.Capsule) == "null" || len(e.Capsule) > MaxCapsule {
			fail(w, r, problem.New(problem.BadRequest, "duplicate, missing or oversize capsule"))
			return
		}
		caps[dev] = []byte(e.Capsule)
	}
	var msg ids.UUID
	err = s.tx(r.Context(), func(tx pgx.Tx) error {
		var sender ids.UUID
		err := tx.QueryRow(r.Context(), `SELECT message_id, sender_device_id FROM queued_messages
			WHERE assertion_id = $1 AND batch_index = 0 FOR UPDATE`, aid).Scan(&msg, &sender)
		if errors.Is(err, pgx.ErrNoRows) {
			return problem.New(problem.NotFound, "no queued content for this assertion")
		}
		if err != nil {
			return err
		}
		if sender != p.DeviceID {
			return problem.New(problem.ForbiddenTarget, "only the sending device may supply capsules")
		}
		for dev, c := range caps {
			tag, err := tx.Exec(r.Context(), `UPDATE device_inbox i SET capsule = $3 FROM message_pending mp
				WHERE i.device_id = $1 AND i.message_id = $2 AND mp.message_id = i.message_id AND mp.device_id = i.device_id`,
				dev, msg, c)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return problem.New(problem.ForbiddenTarget, "device %s is not pending in this message's delivery set",
					ids.Wire(ids.Device, dev))
			}
		}
		return nil
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	go s.fanoutTo(context.WithoutCancel(r.Context()), msg, caps)
	accepted := make([]string, 0, len(caps))
	for dev := range caps {
		accepted = append(accepted, ids.Wire(ids.Device, dev))
	}
	writeJSON(w, http.StatusOK, map[string]any{"assertion_id": ids.Wire(ids.Assertion, aid),
		"message_id": ids.Wire(ids.Message, msg), "accepted": accepted})
}

// fanoutTo pushes msg to the given devices only.
func (s *Service) fanoutTo(ctx context.Context, msg ids.UUID, devs map[ids.UUID][]byte) {
	for dev := range devs {
		c, ok := s.d.Gateway.Registry().ForDevice(dev)
		if !ok {
			continue
		}
		items, err := s.inbox(ctx, s.d.Pool, dev, ` AND i.message_id = $2`, msg)
		if err != nil {
			continue
		}
		for _, it := range items {
			_ = c.Send(ctx, "message.new", "", it)
		}
	}
}
