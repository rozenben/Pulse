package messaging_test

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"pulse/services/internal/ids"
)

func b64dec(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }
func b64enc(b []byte) string          { return base64.RawURLEncoding.EncodeToString(b) }

// The schema refuses queued content without an assertion (INV-1), with a
// hash that is not SHA-256(C), or that does not match its assertion row.
func TestSchemaRefusesUnassertedQueueRows(t *testing.T) {
	e := newEnv(t)
	alice, bob, conv := e.pair()
	m := e.seal(alice, conv, "schema", bob)
	r := e.post(alice, body(t, conv, m, bob))
	e.Want(r, 201, "")
	ctx := context.Background()
	now := time.Now()
	cid := uuidOf(t, conv)
	uid, did := uuidOf(t, alice.UserID), uuidOf(t, alice.DeviceID)
	aid := uuidOf(t, r.Body["assertion_id"].(string))
	sealed, _ := b64dec(m.SealedContent)
	ins := `INSERT INTO queued_messages (message_id, conversation_id, conversation_seq, sender_user_id,
		sender_device_id, assertion_id, sealed_content, content_hash, assertion_envelope, server_ts, expires_at, backstop_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,sha256($7),'\x00',now(),now()+interval '30 days',now()+interval '31 days')`
	cases := map[string][]any{
		"NULL assertion_id":     {ids.NewV7(now), cid, 100, uid, did, nil, sealed},
		"unknown assertion_id":  {ids.NewV7(now), cid, 101, uid, did, ids.NewV7(now), sealed},
		"content not asserted":  {ids.NewV7(now), cid, 102, uid, did, aid, append([]byte{1}, make([]byte, 100)...)},
		"assertion of a sender": {ids.NewV7(now), cid, 103, uuidOf(t, bob.UserID), uuidOf(t, bob.DeviceID), aid, sealed},
	}
	for name, args := range cases {
		if _, err := e.Pool.Exec(ctx, ins, args...); err == nil {
			t.Fatalf("%s: insert succeeded", name)
		}
	}
	if _, err := e.Pool.Exec(ctx, `INSERT INTO queued_messages (message_id, conversation_id, conversation_seq,
		sender_user_id, sender_device_id, assertion_id, sealed_content, content_hash, assertion_envelope, server_ts,
		expires_at, backstop_at) VALUES ($1,$2,200,$3,$4,$5,$6,'\x0000000000000000000000000000000000000000000000000000000000000000',
		'\x00',now(),now()+interval '30 days',now()+interval '31 days')`,
		ids.NewV7(now), cid, uid, did, aid, sealed); err == nil {
		t.Fatal("content_hash != sha256(sealed_content) accepted")
	}
	if n := e.Count(`SELECT count(*) FROM queued_messages`); n != 1 {
		t.Fatalf("queued_messages = %d", n)
	}
}

// An identical retry after delivery returns the original result and never
// re-enqueues (INV-10); a different payload under the same challenge is
// refused.
func TestIdempotentRetryAfterDelivery(t *testing.T) {
	e := newEnv(t)
	alice, bob, conv := e.pair()
	m := e.seal(alice, conv, "once", bob)
	b := body(t, conv, m, bob)
	r := e.post(alice, b)
	e.Want(r, 201, "")
	w := e.dial(bob)
	w.message()
	w.send("message.delivery_ack", "", map[string]any{"message_id": r.Body["message_id"]})
	w.until("message.delivery_acked")
	if n := e.Count(`SELECT count(*) FROM queued_messages`); n != 0 {
		t.Fatal("not released")
	}
	again := e.post(alice, b)
	e.Want(again, 200, "")
	if again.Body["replayed"] != true || again.Body["message_id"] != r.Body["message_id"] ||
		again.Body["conversation_seq"] != r.Body["conversation_seq"] || again.Body["assertion_id"] != r.Body["assertion_id"] {
		t.Fatalf("retry: %s vs %s", again.Raw, r.Raw)
	}
	for _, tbl := range []string{"queued_messages", "message_pending", "device_inbox", "queue_expiry"} {
		if n := e.Count(`SELECT count(*) FROM ` + tbl); n != 0 {
			t.Fatalf("retry re-enqueued into %s", tbl)
		}
	}
	if n := e.Count(`SELECT next_seq FROM conversations WHERE id = $1`, uuidOf(t, conv)); n != 2 {
		t.Fatalf("next_seq = %d after a retry", n)
	}
	w.quiet("message.new", 300*time.Millisecond)
	// Same signed envelope, different ciphertext: refused, nothing queued.
	raw, _ := b64dec(m.SealedContent)
	raw[len(raw)-1] ^= 0x80
	b["ciphertext"] = b64enc(raw)
	if res := e.post(alice, b); res.Status < 400 {
		t.Fatalf("altered retry accepted: %s", res.Raw)
	}
	if n := e.Count(`SELECT count(*) FROM queued_messages`); n != 0 {
		t.Fatal("altered retry queued")
	}
}

// Sequence numbers are allocated per conversation; a reply accepts a
// message request.
func TestSequenceAndReplyAcceptsRequest(t *testing.T) {
	e := newEnv(t)
	alice, bob, conv := e.pair()
	for i := 1; i <= 2; i++ {
		r := e.post(alice, body(t, conv, e.seal(alice, conv, "n", bob), bob))
		e.Want(r, 201, "")
		if r.Body["conversation_seq"].(float64) != float64(i) {
			t.Fatalf("seq: %s", r.Raw)
		}
	}
	// Alice (creator) cannot accept her own request.
	e.Want(e.Do(alice.Dev, "POST", "/v1/conversations/"+conv+"/accept", nil, alice.AT), 403, "FORBIDDEN_TARGET")
	if n := e.Count(`SELECT count(*) FROM conversations WHERE accepted_at IS NULL`); n != 1 {
		t.Fatal("accepted too early")
	}
	e.publish(alice, 2)
	e.connect(bob, alice)
	r := e.post(bob, body(t, conv, e.seal(bob, conv, "reply", alice), alice))
	e.Want(r, 201, "")
	if r.Body["conversation_seq"].(float64) != 3 {
		t.Fatalf("seq: %s", r.Raw)
	}
	if n := e.Count(`SELECT count(*) FROM conversations WHERE accepted_at IS NOT NULL`); n != 1 {
		t.Fatal("reply did not accept the request")
	}
	// Session-only reads need a session; no token is 401.
	e.Want(e.Do(nil, "GET", "/v1/conversations", nil, ""), 401, "")
}

// Nacks re-request a capsule from the sender; the 5th nack tells the
// device to restore from a sibling and clears its pending row.
func TestNackRequestsCapsuleThenRestoreFromSibling(t *testing.T) {
	e := newEnv(t)
	alice, bob, conv := e.pair()
	r := e.post(alice, body(t, conv, e.seal(alice, conv, "nack me", bob), bob))
	e.Want(r, 201, "")
	mid := r.Body["message_id"].(string)
	wa := e.dial(alice)
	wb := e.dial(bob)
	wb.message()
	wb.send("message.nack", "n1", map[string]any{"message_id": mid})
	if f := wb.until("message.nacked"); !strings.Contains(string(f.D), `"nack_count":1`) {
		t.Fatalf("nack: %s", f.D)
	}
	n := wa.until("notice")
	if !strings.Contains(string(n.D), "message.capsule_request") || !strings.Contains(string(n.D), bob.DeviceID) ||
		!strings.Contains(string(n.D), r.Body["assertion_id"].(string)) {
		t.Fatalf("notice: %s", n.D)
	}
	var item struct {
		ItemID string `json:"item_id"`
	}
	mustJSON(t, n.D, &item)
	wa.send("notice.ack", "", map[string]any{"item_id": item.ItemID})
	wa.until("notice.acked")
	for i := 2; i <= 4; i++ {
		wb.send("message.nack", "", map[string]any{"message_id": mid})
		wb.until("message.nacked")
	}
	wb.send("message.nack", "", map[string]any{"message_id": mid})
	if f := wb.until("message.restore_from_sibling"); !strings.Contains(string(f.D), `"released":true`) {
		t.Fatalf("restore: %s", f.D)
	}
	if n := e.Count(`SELECT count(*) FROM message_pending`); n != 0 {
		t.Fatal("pending row kept after the nack limit")
	}
	if n := e.Count(`SELECT count(*) FROM queued_messages`); n != 0 {
		t.Fatal("content kept with an empty delivery set")
	}
	// Notices for alice: 4 capsule requests, 1 acked.
	if n := e.Count(`SELECT count(*) FROM device_inbox WHERE frame_kind = 'NOTICE' AND device_id = $1`, uuidOf(t, alice.DeviceID)); n != 3 {
		t.Fatalf("notices = %d", n)
	}
}
