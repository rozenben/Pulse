package messaging

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/jackc/pgx/v5"

	"pulse/services/internal/ids"
	"pulse/services/internal/problem"
)

// Control messages (§2.3 of the digest: "Message delete is an E2EE control
// message, and the server drops the message if it is still queued").
//
// POST /v1/conversations/{id}/control is session-only: a control grants no
// authority. Its content is a per-device Double Ratchet message the server
// cannot read; recipients decide whether to apply it (a delete is applied
// only to a message whose verified sender is the user whose E2EE session
// carried the control). The server's only effect besides relaying is
// dropping a still-queued message, and only for the message's own sender.

const maxControlBody = MaxRecipients*MaxCapsule/4 + 4096

type controlBody struct {
	ControlID          string              `json:"control_id"`
	DropMessageID      string              `json:"drop_message_id,omitempty"`
	RecipientEnvelopes []RecipientEnvelope `json:"recipient_envelopes"`
}

func (s *Service) httpControl(w http.ResponseWriter, r *http.Request) {
	p, ok := principal(w, r)
	if !ok {
		return
	}
	conv, err := ids.ParseKind(r.PathValue("id"), ids.Conversation)
	if err != nil {
		fail(w, r, problem.New(problem.BadRequest, "conversation id is malformed"))
		return
	}
	raw, ok := readBody(w, r, maxControlBody)
	if !ok {
		return
	}
	var b controlBody
	if err := decodeStrict(raw, &b); err != nil {
		fail(w, r, err)
		return
	}
	if len(b.ControlID) == 0 || len(b.ControlID) > 64 {
		fail(w, r, problem.New(problem.BadRequest, "control_id is required (≤ 64 chars)"))
		return
	}
	if len(b.RecipientEnvelopes) > MaxRecipients {
		fail(w, r, problem.New(problem.BadRequest, "at most %d recipient envelopes", MaxRecipients))
		return
	}
	caps := map[ids.UUID]json.RawMessage{}
	for _, e := range b.RecipientEnvelopes {
		dev, err := ids.ParseKind(e.DeviceID, ids.Device)
		if err != nil {
			fail(w, r, problem.New(problem.BadRequest, "recipient device_id is malformed"))
			return
		}
		if _, dup := caps[dev]; dup || len(e.Capsule) == 0 || string(e.Capsule) == "null" || len(e.Capsule) > MaxCapsule {
			fail(w, r, problem.New(problem.BadRequest, "duplicate, missing or oversize control envelope"))
			return
		}
		caps[dev] = e.Capsule
	}
	var drop ids.UUID
	if b.DropMessageID != "" {
		if drop, err = ids.ParseKind(b.DropMessageID, ids.Message); err != nil {
			fail(w, r, problem.New(problem.BadRequest, "drop_message_id is malformed"))
			return
		}
	}
	var (
		delivered []ids.UUID
		items     []ids.UUID
		ignored   = []string{}
		dropped   bool
	)
	err = s.tx(r.Context(), func(tx pgx.Tx) error {
		if _, err := s.authorize(r.Context(), tx, p.UserID, conv, false); err != nil {
			return err
		}
		if drop != (ids.UUID{}) {
			tag, err := tx.Exec(r.Context(), `DELETE FROM queued_messages
				WHERE message_id = $1 AND conversation_id = $2 AND sender_user_id = $3`, drop, conv, p.UserID)
			if err != nil {
				return err
			}
			if dropped = tag.RowsAffected() == 1; dropped {
				if _, err := tx.Exec(r.Context(), `DELETE FROM queue_expiry WHERE message_id = $1`, drop); err != nil {
					return err
				}
			}
		}
		set, err := deliverySet(r.Context(), tx, conv, p.DeviceID)
		if err != nil {
			return err
		}
		inSet := map[ids.UUID]bool{}
		for _, m := range set {
			inSet[m.device] = true
		}
		now := s.now()
		day := now.UTC().Format("2006-01-02")
		for dev, c := range caps {
			if !inSet[dev] {
				ignored = append(ignored, ids.Wire(ids.Device, dev))
				continue
			}
			payload, err := json.Marshal(map[string]any{"kind": "message.control", "body": map[string]any{
				"conversation_id":  ids.Wire(ids.Conversation, conv),
				"sender_user_id":   ids.Wire(ids.User, p.UserID),
				"sender_device_id": ids.Wire(ids.Device, p.DeviceID),
				"control_id":       b.ControlID,
				"capsule":          c,
			}})
			if err != nil {
				return err
			}
			item := ids.NewV7(now)
			if _, err := tx.Exec(r.Context(), `INSERT INTO device_inbox (device_id, day, item_id, frame_kind,
				conversation_id, inline_payload, created_at) VALUES ($1,$2,$3,'CONTROL',$4,$5,$6)`,
				dev, day, item, conv, payload, now); err != nil {
				return err
			}
			delivered = append(delivered, dev)
			items = append(items, item)
		}
		return nil
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	ctx := context.WithoutCancel(r.Context())
	out := make([]string, 0, len(delivered))
	for i, dev := range delivered {
		s.PushNotice(ctx, dev, items[i])
		out = append(out, ids.Wire(ids.Device, dev))
	}
	writeJSON(w, http.StatusOK, map[string]any{"control_id": b.ControlID, "delivered": out,
		"ignored_envelopes": ignored, "dropped": dropped})
}
