// Package messaging is the Messaging Service (DESIGN §8.3, §11.5, §17):
// MESSAGE_SEND through the gated write path, the store-and-forward queue
// and WebSocket delivery.
//
//   - POST /v1/messages and WS message.send (→ message.ack): the server
//     recomputes content_hash = SHA-256(C) from the received ciphertext
//     (INV-4, INV-29), authorizes membership before the BAV, and after a
//     BAV OK writes queued_messages, one message_pending and one
//     device_inbox row per delivery-set device and a queue_expiry row in the
//     same transaction as the verification-token check (INV-1).
//   - The delivery set is snapshotted at acceptance and never extended
//     (INV-31): live E2EE endpoints of current members, minus the sending
//     device, minus revoked, lost, dormant, PENDING and HOLD devices.
//   - WS message.new fan-out, message.delivery_ack (deletes the device's rows
//     and the content at the last ack, INV-30), message.nack (capsule
//     re-request; restore-from-sibling after 5), notice.ack.
//   - POST /v1/messages/{assertion_id}/capsules: extra capsules only for an
//     accepted assertion, existing content and pending delivery-set devices
//     (INV-33).
//   - GET /v1/conversations and GET /v1/conversations/{id}/messages return
//     only the caller device's own undelivered queue.
//
// The server never sees plaintext: C, capsules and the forwarded assertion
// are opaque bytes here.
package messaging

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"pulse/services/internal/clock"
	"pulse/services/internal/gated"
	"pulse/services/internal/gateway"
	"pulse/services/internal/ids"
	"pulse/services/internal/messaging/reaper"
	"pulse/services/internal/outbox"
	"pulse/services/internal/problem"
	"pulse/services/internal/session"
)

// Queue parameters (digest §12).
const (
	QueueTTL       = 30 * 24 * time.Hour
	QueueBackstop  = 31 * 24 * time.Hour
	NackLimit      = 5
	MaxSealed      = 1<<20 + 128 // C for a 1 MiB P plus header, r and tag
	MinSealed      = 1 + 32 + 24 + 16
	MaxCapsule     = 64 << 10
	MaxRecipients  = 64 // envelopes per request (1:1: peer + both users' siblings)
	maxReadBody    = 64 << 10
	maxCapsuleBody = MaxRecipients*MaxCapsule/4 + 4096
	inboxPageLimit = 500
)

var b64 = base64.RawURLEncoding

// Deps wires a Service.
type Deps struct {
	Pool    *pgxpool.Pool
	Clock   clock.Clock
	Exec    *gated.Executor
	Gateway *gateway.Gateway
	// Push receives content-free wake-ups for offline devices (dev outbox
	// stands in for APNs/FCM). Optional.
	Push outbox.Sink
}

// Service is the Messaging Service.
type Service struct {
	d Deps
}

// New returns a Service and registers its WebSocket ops and hooks.
func New(d Deps) (*Service, error) {
	if d.Pool == nil || d.Clock == nil || d.Exec == nil || d.Gateway == nil {
		return nil, errors.New("messaging: Pool, Clock, Exec and Gateway are required")
	}
	s := &Service{d: d}
	g := d.Gateway
	g.HandleOp("message.send", s.wsSend)
	g.HandleOp("message.delivery_ack", s.wsAck)
	g.HandleOp("message.nack", s.wsNack)
	g.HandleOp("notice.ack", s.wsNoticeAck)
	g.HandleOp("message.sync", s.wsSync)
	s.registerGrace(g)
	g.OnConnect(func(c *gateway.Conn) {
		ctx := c.Context()
		// Liveness and dormancy reactivation (§17.7) before the drain, so
		// the device.reactivated notice is part of the first sync.
		if err := s.tx(ctx, func(tx pgx.Tx) error {
			_, err := reaper.Touch(ctx, tx, c.Principal.DeviceID, s.now())
			return err
		}); err != nil && ctx.Err() == nil {
			log.Printf("messaging: touch device: %v", err)
		}
		s.drain(ctx, c)
	})
	return s, nil
}

// Mount registers the HTTP routes (gated ones through the gateway).
func (s *Service) Mount(mux *http.ServeMux, gw *gateway.Gateway) {
	gw.HandleGated(mux, "POST /v1/messages", s.httpSend)
	gw.HandleRead(mux, "POST /v1/messages/{assertion_id}/capsules", s.httpCapsules)
	gw.HandleRead(mux, "POST /v1/conversations", s.httpCreateConversation)
	gw.HandleRead(mux, "POST /v1/conversations/{id}/accept", s.httpAccept)
	gw.HandleRead(mux, "GET /v1/conversations", s.httpListConversations)
	gw.HandleRead(mux, "GET /v1/conversations/{id}/messages", s.httpQueue)
	gw.HandleRead(mux, "POST /v1/conversations/{id}/control", s.httpControl)
}

func (s *Service) now() time.Time { return s.d.Clock.Now().UTC().Truncate(time.Microsecond) }

func (s *Service) tx(ctx context.Context, f func(pgx.Tx) error) error {
	tx, err := s.d.Pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := f(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// principal requires a full session bound to a device.
func principal(w http.ResponseWriter, r *http.Request) (session.Principal, bool) {
	p, ok := session.FromContext(r.Context())
	if !ok || p.Scope != session.ScopeSession || !p.HasUser() || p.DeviceID == (ids.UUID{}) {
		problem.Write(w, r, problem.New(problem.SessionInvalid, "session has no device"))
		return p, false
	}
	return p, true
}

// decodeStrict decodes one JSON object with unknown members refused.
func decodeStrict(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return problem.New(problem.BadRequest, "malformed JSON body: %v", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return problem.New(problem.BadRequest, "trailing data after JSON body")
	}
	return nil
}

func readBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, bool) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		problem.Write(w, r, problem.New(problem.PayloadTooLarge, "body too large or unreadable"))
		return nil, false
	}
	return raw, true
}

func writeJSON(w http.ResponseWriter, status int, v any) { gateway.WriteJSON(w, status, v) }

func fail(w http.ResponseWriter, r *http.Request, err error) {
	if _, ok := problem.As(err); !ok {
		log.Printf("messaging: %s %s: %v", r.Method, r.URL.Path, err)
		err = problem.New(problem.Internal, "internal error")
	}
	problem.WriteError(w, r, err)
}

// wsErr maps an internal error to a safe frame error.
func wsErr(op string, err error) error {
	if _, ok := problem.As(err); ok {
		return err
	}
	log.Printf("messaging: ws %s: %v", op, err)
	return problem.New(problem.Internal, "internal error")
}

func ms(t time.Time) int64 { return t.UnixMilli() }

// PushNotice sends a freshly queued NOTICE item to the device's live socket,
// if any (the reaper's Notifier). Offline devices get it at the next sync.
func (s *Service) PushNotice(ctx context.Context, dev, item ids.UUID) {
	c, ok := s.d.Gateway.Registry().ForDevice(dev)
	if !ok {
		return
	}
	ns, err := s.notices(ctx, dev)
	if err != nil {
		return
	}
	want := item.String()
	for _, n := range ns {
		if n.ItemID == want {
			_ = c.Send(ctx, "notice", "", n)
			return
		}
	}
}
