package messaging

import (
	"context"
	"encoding/json"
	"log"
	"net/http"

	"github.com/jackc/pgx/v5"

	"pulse/services/internal/bavclient"
	"pulse/services/internal/gated"
	"pulse/services/internal/gateway"
	"pulse/services/internal/ids"
	"pulse/services/internal/problem"
	"pulse/services/internal/ratelimit"
)

// GraceMaxSealed is the server-enforced grace content limit (INV-21).
const GraceMaxSealed = 4096

// GraceSendBody is the WS message.send_grace body (digest §10, D-10).
type GraceSendBody struct {
	ConversationID     string              `json:"conversation_id"`
	ClientMessageID    string              `json:"client_message_id,omitempty"`
	Ciphertext         string              `json:"ciphertext"`
	RecipientEnvelopes []RecipientEnvelope `json:"recipient_envelopes"`
	GraceAssertion     json.RawMessage     `json:"grace_assertion"`
}

// registerGrace wires the grace WS ops and the socket-close chain ender.
func (s *Service) registerGrace(g *gateway.Gateway) {
	g.HandleOp("message.send_grace", s.wsSendGrace)
	g.HandleOp("grace.end", s.wsGraceEnd)
	g.OnClose(func(c *gateway.Conn) {
		// Socket closed or replaced: the chain anchored on it ends (INV-26).
		if c.Principal.CredentialID == (ids.UUID{}) {
			return
		}
		if _, err := s.d.Exec.EndGrace(context.Background(), bavclient.GraceEndRequest{
			CredentialID:   ids.Wire(ids.Credential, c.Principal.CredentialID),
			WSConnectionID: c.ID, Reason: "socket_closed",
		}); err != nil {
			log.Printf("messaging: end grace on close: %v", err)
		}
	})
}

// wsSendGrace runs one MESSAGE_SEND_GRACE frame. It is WebSocket-only: the
// connection id binds it to the anchor's socket (INV-24).
func (s *Service) wsSendGrace(ctx context.Context, c *gateway.Conn, f gateway.Frame) (string, any, error) {
	p := c.Principal
	if p.DeviceID == (ids.UUID{}) {
		return "", nil, problem.New(problem.SessionInvalid, "session has no device")
	}
	var b GraceSendBody
	if err := decodeStrict(f.D, &b); err != nil {
		s.endOwnChain(ctx, c, "malformed_frame")
		return "", nil, err
	}
	// Reuse the MESSAGE_SEND preparation (content_hash from the received
	// bytes, capsule validation) on an equivalent body.
	raw, err := json.Marshal(SendBody{ConversationID: b.ConversationID, ClientMessageID: b.ClientMessageID,
		Ciphertext: b.Ciphertext, RecipientEnvelopes: b.RecipientEnvelopes})
	if err != nil {
		return "", nil, err
	}
	_, pr, err := s.prepare(raw)
	if err != nil {
		s.endOwnChain(ctx, c, "malformed_frame")
		return "", nil, err
	}
	var res *sendResult
	resp, err := s.d.Exec.RunGrace(ctx, gated.GraceAction{
		Principal: p, Envelope: b.GraceAssertion,
		ConversationID: pr.convWire, ContentHash: pr.contentHash, SealedLen: len(pr.sealed),
		WSConnectionID: c.ID,
		Authorize: func(ctx context.Context) error {
			_, err := s.authorize(ctx, s.d.Pool, p.UserID, pr.convID, false)
			return err
		},
		// Grace messages count against MESSAGE_SEND limits (§5.6.4 step 8).
		RateLimits: []gated.RateRule{{Limit: ratelimit.MessageSend, Subject: ids.Wire(ids.User, p.UserID), Cost: 1}},
		Persist: func(ctx context.Context, tx pgx.Tx, v *gated.Verified) (*gated.Result, error) {
			pr.fwdExtra = graceLinkage(v)
			r, err := s.persist(ctx, tx, p, pr, b.GraceAssertion, v)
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
				"conversation_seq": r.Body["conversation_seq"], "action_type": bavclient.GraceActionType,
			}}
		},
	})
	if err != nil {
		// Any rejected grace message ends the chain (INV-24), including
		// rejections before the BAV (authorization, rate limit). Idempotent.
		s.endOwnChain(context.WithoutCancel(ctx), c, "grace_rejected")
		return "", nil, wsErr("message.send_grace", err)
	}
	if res != nil && res.fresh {
		go s.fanout(context.WithoutCancel(ctx), res.MessageID)
	}
	return "message.ack", resp.Body, nil
}

// graceLinkage is what recipients need to find the anchor (INV-27).
func graceLinkage(v *gated.Verified) map[string]any {
	out := map[string]any{"action_type": bavclient.GraceActionType}
	if v.Outcome != nil {
		if g := bavclient.ParseGrant(v.Outcome.Grace); g != nil {
			out["anchor_assertion_id"] = g.AnchorAssertionID
			out["grace_index"] = g.GraceIndex
		}
	}
	return out
}

// endOwnChain ends the session credential's chain after a rejected frame
// that never reached the BAV (any failed grace message ends it, INV-24).
func (s *Service) endOwnChain(ctx context.Context, c *gateway.Conn, reason string) {
	if c.Principal.CredentialID == (ids.UUID{}) {
		return
	}
	if _, err := s.d.Exec.EndGrace(ctx, bavclient.GraceEndRequest{
		CredentialID: ids.Wire(ids.Credential, c.Principal.CredentialID), Reason: reason,
	}); err != nil {
		log.Printf("messaging: end grace: %v", err)
	}
}

// wsGraceEnd is the session-only grace.end frame.
func (s *Service) wsGraceEnd(ctx context.Context, c *gateway.Conn, f gateway.Frame) (string, any, error) {
	if c.Principal.CredentialID == (ids.UUID{}) {
		return "", nil, problem.New(problem.SessionInvalid, "session has no credential")
	}
	ended, err := s.d.Exec.EndGrace(ctx, bavclient.GraceEndRequest{
		CredentialID: ids.Wire(ids.Credential, c.Principal.CredentialID), Reason: "client_end",
	})
	if err != nil {
		return "", nil, wsErr("grace.end", err)
	}
	if ended == nil {
		ended = []bavclient.EndedChain{}
	}
	return "grace.ended", map[string]any{"reason": "client_end", "chains": ended}, nil
}

// blockedPeer reports whether any other current member and user block
// each other in either direction.
func (s *Service) blockedPeer(ctx context.Context, q gated.Querier, conv, user ids.UUID) (bool, error) {
	var b bool
	err := q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM conversation_members m JOIN blocks b
		ON (b.blocker_id = m.user_id AND b.blocked_id = $2) OR (b.blocker_id = $2 AND b.blocked_id = m.user_id)
		WHERE m.conversation_id = $1 AND m.user_id <> $2 AND m.left_at IS NULL)`, conv, user).Scan(&b)
	return b, err
}
