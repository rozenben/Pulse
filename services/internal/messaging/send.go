package messaging

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"pulse/services/internal/bavclient"
	"pulse/services/internal/gated"
	"pulse/services/internal/gateway"
	"pulse/services/internal/ids"
	"pulse/services/internal/outbox"
	"pulse/services/internal/problem"
	"pulse/services/internal/ratelimit"
	"pulse/services/internal/session"
)

// RecipientEnvelope is one per-device Key Capsule (opaque to the server).
type RecipientEnvelope struct {
	DeviceID string          `json:"device_id"`
	Capsule  json.RawMessage `json:"capsule"`
}

// SendBody is the POST /v1/messages (and WS message.send) body (§11.5).
type SendBody struct {
	ConversationID     string              `json:"conversation_id"`
	ClientMessageID    string              `json:"client_message_id,omitempty"`
	Ciphertext         string              `json:"ciphertext"`
	RecipientEnvelopes []RecipientEnvelope `json:"recipient_envelopes"`
	Assertion          json.RawMessage     `json:"action_assertion"`
}

// prepared is a validated send, derived entirely from received bytes.
type prepared struct {
	convID      ids.UUID
	convWire    string
	sealed      []byte
	contentHash string
	capsules    map[ids.UUID][]byte
	// fwdExtra are extra members of the forwarded envelope (grace linkage).
	fwdExtra map[string]any
}

func (s *Service) prepare(raw []byte) (*SendBody, *prepared, error) {
	var b SendBody
	if err := decodeStrict(raw, &b); err != nil {
		return nil, nil, err
	}
	cid, err := ids.ParseKind(b.ConversationID, ids.Conversation)
	if err != nil {
		return nil, nil, problem.New(problem.BadRequest, "conversation_id is malformed")
	}
	sealed, err := b64.DecodeString(b.Ciphertext)
	if err != nil {
		return nil, nil, problem.New(problem.BadRequest, "ciphertext must be base64url without padding")
	}
	if len(sealed) < MinSealed || len(sealed) > MaxSealed {
		return nil, nil, problem.New(problem.PayloadTooLarge, "sealed content must be %d..%d bytes", MinSealed, MaxSealed)
	}
	if sealed[0] != 0x01 {
		return nil, nil, problem.New(problem.BadRequest, "unknown sealed content version")
	}
	if len(b.RecipientEnvelopes) > MaxRecipients {
		return nil, nil, problem.New(problem.BadRequest, "at most %d recipient envelopes", MaxRecipients)
	}
	caps := map[ids.UUID][]byte{}
	for _, e := range b.RecipientEnvelopes {
		dev, err := ids.ParseKind(e.DeviceID, ids.Device)
		if err != nil {
			return nil, nil, problem.New(problem.BadRequest, "recipient device_id is malformed")
		}
		if _, dup := caps[dev]; dup {
			return nil, nil, problem.New(problem.BadRequest, "duplicate recipient envelope for %s", e.DeviceID)
		}
		if len(e.Capsule) == 0 || string(e.Capsule) == "null" || len(e.Capsule) > MaxCapsule {
			return nil, nil, problem.New(problem.BadRequest, "capsule missing or larger than %d bytes", MaxCapsule)
		}
		caps[dev] = []byte(e.Capsule)
	}
	// INV-4/INV-29: content_hash is recomputed from the received bytes.
	h := sha256.Sum256(sealed)
	return &b, &prepared{convID: cid, convWire: ids.Wire(ids.Conversation, cid), sealed: sealed,
		contentHash: "sha256:" + hex.EncodeToString(h[:]), capsules: caps}, nil
}

// conversationAccess is what authorization needs to know.
type conversationAccess struct {
	kind      string
	createdBy ids.UUID
	accepted  bool
}

// authorize requires a current membership. A missing conversation and a
// non-member are indistinguishable (403 FORBIDDEN_TARGET).
func (s *Service) authorize(ctx context.Context, q gated.Querier, user, conv ids.UUID, lock bool) (*conversationAccess, error) {
	sql := `SELECT c.kind, c.created_by, c.accepted_at IS NOT NULL FROM conversations c
		JOIN conversation_members m ON m.conversation_id = c.id AND m.user_id = $2 AND m.left_at IS NULL
		WHERE c.id = $1`
	if lock {
		sql += ` FOR UPDATE OF c`
	}
	var a conversationAccess
	err := q.QueryRow(ctx, sql, conv, user).Scan(&a.kind, &a.createdBy, &a.accepted)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, problem.New(problem.ForbiddenTarget, "not a member of this conversation")
	}
	if err != nil {
		return nil, err
	}
	if blocked, err := s.blockedPeer(ctx, q, conv, user); err != nil {
		return nil, err
	} else if blocked {
		return nil, problem.New(problem.ForbiddenTarget, "a member of this conversation blocks you or is blocked")
	}
	if a.kind != "DIRECT" {
		// Group delivery is MLS (M25); refuse rather than mis-deliver.
		return nil, problem.New(problem.ForbiddenTarget, "group messaging is not available yet")
	}
	return &a, nil
}

// sendResult is the stored, replayable outcome of an accepted send.
type sendResult struct {
	MessageID   ids.UUID
	ConvID      ids.UUID
	Seq         int64
	ServerTs    time.Time
	SetSize     int
	Missing     []string
	Ignored     []string
	Receipt     string // bav_receipt_sig, b64url
	fresh       bool
	assertionID ids.UUID
}

func (r *sendResult) body() map[string]any {
	missing, ignored := r.Missing, r.Ignored
	if missing == nil {
		missing = []string{}
	}
	if ignored == nil {
		ignored = []string{}
	}
	return map[string]any{
		"message_id":         ids.Wire(ids.Message, r.MessageID),
		"conversation_id":    ids.Wire(ids.Conversation, r.ConvID),
		"conversation_seq":   r.Seq,
		"server_ts":          ms(r.ServerTs),
		"biometric_verified": true,
		"delivery_set_size":  r.SetSize,
		"missing_capsules":   missing,
		"ignored_envelopes":  ignored,
		// The sender keeps it in its evidence tuple (§17.9).
		"bav_receipt_sig": r.Receipt,
	}
}

// send runs one MESSAGE_SEND through the §8.4 write path.
// wsConn is the WebSocket connection id for WS sends ("" for HTTP); only a
// WS anchor can carry a grace grant (INV-24).
func (s *Service) send(ctx context.Context, p session.Principal, raw []byte, envelope json.RawMessage, wsConn string) (*gated.Response, error) {
	if p.DeviceID == (ids.UUID{}) {
		return nil, problem.New(problem.SessionInvalid, "session has no device")
	}
	_, pr, err := s.prepare(raw)
	if err != nil {
		return nil, err
	}
	var res *sendResult
	tgt := bavclient.Target{Type: "conversation", ID: pr.convWire}
	resp, err := s.d.Exec.Run(ctx, gated.Action{
		Principal: p, ActionType: "MESSAGE_SEND", Envelope: envelope,
		Target: &tgt, ContentHash: pr.contentHash, WSConnectionID: wsConn,
		Authorize: func(ctx context.Context) error {
			_, err := s.authorize(ctx, s.d.Pool, p.UserID, pr.convID, false)
			return err
		},
		RateLimits: []gated.RateRule{{Limit: ratelimit.MessageSend, Subject: ids.Wire(ids.User, p.UserID), Cost: 1}},
		Persist: func(ctx context.Context, tx pgx.Tx, v *gated.Verified) (*gated.Result, error) {
			r, err := s.persist(ctx, tx, p, pr, envelope, v)
			if err != nil {
				return nil, err
			}
			res = r
			return &gated.Result{Status: http.StatusCreated, ResourceID: ids.Wire(ids.Message, r.MessageID), Body: r.body()}, nil
		},
		Lookup: func(ctx context.Context, q gated.Querier, v *gated.Verified) (*gated.Result, bool, error) {
			r, found, err := s.lookup(ctx, q, v)
			if err != nil || !found {
				return nil, found, err
			}
			return &gated.Result{Status: http.StatusOK, Body: r.body()}, true, nil
		},
		Event: func(v *gated.Verified, r *gated.Result) *gated.Event {
			return &gated.Event{Stream: "messaging", Type: "message.accepted", Data: map[string]any{
				"message_id": r.ResourceID, "conversation_id": pr.convWire, "assertion_id": v.AssertionID,
				"conversation_seq": r.Body["conversation_seq"],
			}}
		},
	})
	if err != nil {
		return nil, err
	}
	if res != nil && res.fresh {
		// Fan-out runs after commit; it never blocks or fails the ack.
		go s.fanout(context.WithoutCancel(ctx), res.MessageID)
	}
	return resp, nil
}

func (s *Service) persist(ctx context.Context, tx pgx.Tx, p session.Principal, pr *prepared,
	envelope json.RawMessage, v *gated.Verified) (*sendResult, error) {
	acc, err := s.authorize(ctx, tx, p.UserID, pr.convID, true)
	if err != nil {
		return nil, err
	}
	now := s.now()
	var seq int64
	if err := tx.QueryRow(ctx, `UPDATE conversations SET next_seq = next_seq + 1
		WHERE id = $1 RETURNING next_seq - 1`, pr.convID).Scan(&seq); err != nil {
		return nil, fmt.Errorf("allocate seq: %w", err)
	}
	set, err := deliverySet(ctx, tx, pr.convID, p.DeviceID)
	if err != nil {
		return nil, err
	}
	receipt := ""
	if len(v.Receipts) > 0 {
		receipt = v.Receipts[0].BavReceiptSig
	}
	fwdBody := map[string]any{"assertion": envelope, "assertion_id": v.AssertionID, "bav_receipt_sig": receipt}
	for k, val := range pr.fwdExtra {
		fwdBody[k] = val
	}
	fwd, err := json.Marshal(fwdBody)
	if err != nil {
		return nil, err
	}
	hash := sha256.Sum256(pr.sealed)
	msgID := ids.NewV7(now)
	if _, err := tx.Exec(ctx, `INSERT INTO queued_messages (message_id, conversation_id, conversation_seq,
		sender_user_id, sender_device_id, assertion_id, batch_index, sealed_content, content_hash,
		assertion_envelope, server_ts, expires_at, backstop_at)
		VALUES ($1,$2,$3,$4,$5,$6,0,$7,$8,$9,$10,$11,$12)`,
		msgID, pr.convID, seq, p.UserID, p.DeviceID, v.AssertionUUID, pr.sealed, hash[:], fwd,
		now, now.Add(QueueTTL), now.Add(QueueBackstop)); err != nil {
		return nil, fmt.Errorf("insert queued message: %w", err)
	}
	res := &sendResult{MessageID: msgID, ConvID: pr.convID, Seq: seq, ServerTs: now, SetSize: len(set),
		Receipt: receipt, fresh: true, assertionID: v.AssertionUUID}
	inSet := map[ids.UUID]bool{}
	day := now.UTC().Format("2006-01-02")
	for _, d := range set {
		inSet[d.device] = true
		capsule := pr.capsules[d.device] // nil: supplied later via /capsules
		if capsule == nil {
			res.Missing = append(res.Missing, ids.Wire(ids.Device, d.device))
		}
		if _, err := tx.Exec(ctx, `INSERT INTO message_pending (message_id, device_id, user_id) VALUES ($1,$2,$3)`,
			msgID, d.device, d.user); err != nil {
			return nil, fmt.Errorf("insert pending: %w", err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_inbox (device_id, day, item_id, frame_kind, message_id,
			conversation_id, conversation_seq, capsule, created_at) VALUES ($1,$2,$3,'MESSAGE',$4,$5,$6,$7,$8)`,
			d.device, day, ids.NewV7(now), msgID, pr.convID, seq, capsule, now); err != nil {
			return nil, fmt.Errorf("insert inbox: %w", err)
		}
	}
	for dev := range pr.capsules {
		if !inSet[dev] {
			res.Ignored = append(res.Ignored, ids.Wire(ids.Device, dev))
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO queue_expiry (expiry_hour, shard, message_id) VALUES ($1,$2,$3)`,
		now.Add(QueueTTL).Truncate(time.Hour), shard(msgID), msgID); err != nil {
		return nil, fmt.Errorf("insert expiry: %w", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO message_send_results (assertion_id, batch_index, message_id,
		conversation_id, conversation_seq, server_ts, delivery_set) VALUES ($1,0,$2,$3,$4,$5,$6)`,
		v.AssertionUUID, msgID, pr.convID, seq, now, len(set)); err != nil {
		return nil, fmt.Errorf("insert send result: %w", err)
	}
	// A reply from the recipient of a message request accepts it.
	if !acc.accepted && acc.createdBy != p.UserID {
		if _, err := tx.Exec(ctx, `UPDATE conversations SET accepted_at = $2 WHERE id = $1 AND accepted_at IS NULL`,
			pr.convID, now); err != nil {
			return nil, err
		}
	}
	return res, nil
}

func shard(id ids.UUID) int16 {
	h := fnv.New32a()
	_, _ = h.Write(id[:])
	return int16(h.Sum32() % 256)
}

type member struct{ device, user ids.UUID }

// deliverySet snapshots the delivery set (INV-31): every live E2EE endpoint
// of every current member, including the sender's siblings, excluding the
// sending device and revoked, lost, dormant, unpublished (PENDING/HOLD) and
// non-signing-capable credential states. Signing devices need a PROBATION or
// ACTIVE credential; FROZEN devices are excluded (stricter reading).
func deliverySet(ctx context.Context, tx pgx.Tx, conv, senderDevice ids.UUID) ([]member, error) {
	rows, err := tx.Query(ctx, `SELECT d.id, d.user_id FROM devices d
		JOIN conversation_members m ON m.user_id = d.user_id AND m.conversation_id = $1 AND m.left_at IS NULL
		WHERE d.id <> $2 AND d.revoked_at IS NULL AND d.lost_at IS NULL AND d.dormant_since IS NULL
		  AND d.e2ee_published_at IS NOT NULL
		  AND (d.kind = 'COMPANION' OR EXISTS (SELECT 1 FROM credentials c
		        WHERE c.device_id = d.id AND c.status IN ('PROBATION','ACTIVE')))
		ORDER BY d.id`, conv, senderDevice)
	if err != nil {
		return nil, fmt.Errorf("delivery set: %w", err)
	}
	defer rows.Close()
	var out []member
	for rows.Next() {
		var m member
		if err := rows.Scan(&m.device, &m.user); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// lookup returns the stored result of an accepted send (idempotent retry).
func (s *Service) lookup(ctx context.Context, q gated.Querier, v *gated.Verified) (*sendResult, bool, error) {
	r := &sendResult{}
	err := q.QueryRow(ctx, `SELECT message_id, conversation_id, conversation_seq, server_ts, delivery_set
		FROM message_send_results WHERE assertion_id = $1 AND batch_index = 0`, v.AssertionUUID).
		Scan(&r.MessageID, &r.ConvID, &r.Seq, &r.ServerTs, &r.SetSize)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var receipt []byte
	if err := q.QueryRow(ctx, `SELECT bav_receipt_sig FROM message_assertions
		WHERE assertion_id = $1 AND batch_index = 0`, v.AssertionUUID).Scan(&receipt); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, false, err
	}
	r.Receipt = base64.RawURLEncoding.EncodeToString(receipt)
	rows, err := s.d.Pool.Query(ctx, `SELECT device_id FROM device_inbox
		WHERE message_id = $1 AND capsule IS NULL ORDER BY device_id`, r.MessageID)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	for rows.Next() {
		var d ids.UUID
		if err := rows.Scan(&d); err != nil {
			return nil, false, err
		}
		r.Missing = append(r.Missing, ids.Wire(ids.Device, d))
	}
	return r, true, rows.Err()
}

func (s *Service) httpSend(w http.ResponseWriter, r *http.Request, g *gateway.GatedRequest) {
	resp, err := s.send(r.Context(), g.Principal, g.Body, g.Assertion, "")
	if err != nil {
		problem.WriteError(w, r, wsErr("POST /v1/messages", err))
		return
	}
	writeJSON(w, resp.Status, resp.Body)
}

func (s *Service) wsSend(ctx context.Context, c *gateway.Conn, f gateway.Frame) (string, any, error) {
	a, p := gateway.ExtractAssertion(f.D, gateway.AssertionField)
	if p != nil {
		return "", nil, p
	}
	resp, err := s.send(ctx, c.Principal, f.D, a, c.ID)
	if err != nil {
		return "", nil, wsErr("message.send", err)
	}
	return "message.ack", resp.Body, nil
}

// wake sends a content-free push to an offline device.
func (s *Service) wake(ctx context.Context, dev ids.UUID, conv ids.UUID) {
	if s.d.Push == nil {
		return
	}
	_ = s.d.Push.Send(ctx, outbox.Message{Channel: outbox.Push, Recipient: ids.Wire(ids.Device, dev),
		Kind: "message.wake", Body: map[string]any{"conversation_id": ids.Wire(ids.Conversation, conv)}})
}
