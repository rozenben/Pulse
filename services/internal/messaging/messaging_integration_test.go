package messaging_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"pulse/services/internal/ids"
)

const secret = "attack at dawn: the plaintext the server must never see"

// A valid send creates the queue rows and the message_assertions row; the
// server stores only sealed content, and the recipient opens it from the
// message.new frame.
func TestValidSendQueuesSealedContentOnly(t *testing.T) {
	e := newEnv(t)
	alice, bob, conv := e.pair()
	m := e.seal(alice, conv, secret, bob)
	r := e.post(alice, body(t, conv, m, bob))
	e.Want(r, 201, "")
	if r.Body["biometric_verified"] != true || r.Body["next_challenge"] == nil || r.Body["conversation_seq"].(float64) != 1 {
		t.Fatalf("ack: %s", r.Raw)
	}
	if mc := r.Body["missing_capsules"].([]any); len(mc) != 0 {
		t.Fatalf("missing capsules: %v", mc)
	}
	msg := uuidOf(t, r.Body["message_id"].(string))
	aid := uuidOf(t, r.Body["assertion_id"].(string))
	if n := e.Count(`SELECT count(*) FROM queued_messages WHERE message_id = $1 AND assertion_id = $2`, msg, aid); n != 1 {
		t.Fatalf("queued_messages = %d", n)
	}
	if n := e.Count(`SELECT count(*) FROM message_assertions WHERE assertion_id = $1 AND resource_id = $2`,
		aid, r.Body["message_id"]); n != 1 {
		t.Fatalf("message_assertions = %d", n)
	}
	if n := e.Count(`SELECT count(*) FROM message_pending WHERE message_id = $1 AND device_id = $2`, msg, uuidOf(t, bob.DeviceID)); n != 1 {
		t.Fatalf("pending = %d", n)
	}
	if n := e.Count(`SELECT count(*) FROM device_inbox WHERE message_id = $1 AND capsule IS NOT NULL`, msg); n != 1 {
		t.Fatalf("inbox = %d", n)
	}
	if n := e.Count(`SELECT count(*) FROM queue_expiry WHERE message_id = $1`, msg); n != 1 {
		t.Fatalf("queue_expiry = %d", n)
	}
	// INV-29: no plaintext anywhere in the queue or assertion tables.
	for _, q := range []string{
		`SELECT count(*) FROM queued_messages WHERE position($1::bytea IN sealed_content) > 0 OR position($1::bytea IN assertion_envelope) > 0`,
		`SELECT count(*) FROM device_inbox WHERE position($1::bytea IN coalesce(capsule, '')) > 0`,
		`SELECT count(*) FROM message_assertions WHERE position($1::bytea IN signed_payload) > 0`,
	} {
		if n := e.Count(q, []byte("attack at dawn")); n != 0 {
			t.Fatalf("plaintext found: %s", q)
		}
	}
	// Bob connects; the drain delivers the item, he opens and verifies it.
	w := e.dial(bob)
	nm := w.message()
	if nm.MessageID != r.Body["message_id"] || nm.AssertionID != r.Body["assertion_id"] || nm.BavReceiptSig == "" ||
		nm.ContentHash != m.ContentHash || nm.SealedContent != m.SealedContent || nm.SenderDeviceID != alice.DeviceID {
		t.Fatalf("message.new: %+v", nm)
	}
	o, err := bob.Dev.OpenMessage(e.credentials(bob, alice), alice.CredentialID, conv, nm.SealedContent, nm.Capsule)
	if err != nil || o.Text != secret {
		t.Fatalf("open: %v %+v", err, o)
	}
	// The queue read shows bob's own undelivered item; alice's is empty.
	q := e.Do(bob.Dev, "GET", "/v1/conversations/"+conv+"/messages?after_seq=0", nil, bob.AT)
	e.Want(q, 200, "")
	if n := len(q.Body["messages"].([]any)); n != 1 {
		t.Fatalf("bob queue: %s", q.Raw)
	}
	q = e.Do(bob.Dev, "GET", "/v1/conversations/"+conv+"/messages?after_seq=1", nil, bob.AT)
	if n := len(q.Body["messages"].([]any)); n != 0 {
		t.Fatalf("after_seq filter: %s", q.Raw)
	}
	q = e.Do(alice.Dev, "GET", "/v1/conversations/"+conv+"/messages", nil, alice.AT)
	e.Want(q, 200, "")
	if n := len(q.Body["messages"].([]any)); n != 0 || q.Body["last_seq"].(float64) != 1 {
		t.Fatalf("alice queue: %s", q.Raw)
	}
	// Conversation listing for both members; a reply is not needed to list.
	l := e.Do(bob.Dev, "GET", "/v1/conversations", nil, bob.AT)
	e.Want(l, 200, "")
	cs := l.Body["conversations"].([]any)
	if len(cs) != 1 || cs[0].(map[string]any)["conversation_id"] != conv || cs[0].(map[string]any)["accepted"] != false {
		t.Fatalf("list: %s", l.Raw)
	}
	// Re-creating from bob's side returns the same conversation.
	again := e.Do(bob.Dev, "POST", "/v1/conversations", map[string]any{"kind": "DIRECT", "peer_user_id": alice.UserID}, bob.AT)
	e.Want(again, 200, "")
	if again.Body["conversation_id"] != conv {
		t.Fatalf("direct dedupe: %s", again.Raw)
	}
}

// A ciphertext that differs from the signed content_hash is rejected by the
// BAV (INV-4) and nothing is queued; a non-member is refused before the BAV.
func TestHashMismatchAndNonMemberQueueNothing(t *testing.T) {
	e := newEnv(t)
	alice, bob, conv := e.pair()
	m := e.seal(alice, conv, "signed text", bob)
	b := body(t, conv, m, bob)
	raw, _ := b64dec(m.SealedContent)
	raw[len(raw)-1] ^= 0x01
	b["ciphertext"] = b64enc(raw)
	e.Want(e.post(alice, b), 422, "ASSERTION_PAYLOAD_MISMATCH")

	// Another conversation id than the signed target.
	carol := e.FirstDevice("ios")
	other := e.conversation(alice, carol)
	m2 := e.seal(alice, conv, "wrong target", bob)
	b2 := body(t, other, m2, bob)
	e.Want(e.post(alice, b2), 422, "ASSERTION_PAYLOAD_MISMATCH")

	// Carol is not a member of alice↔bob; nor is an unknown conversation.
	mc := e.seal(carol, conv, "intruder")
	e.Want(e.post(carol, body(t, conv, mc)), 403, "FORBIDDEN_TARGET")
	unknown := ids.Wire(ids.Conversation, ids.NewV7(time.Now()))
	mu := e.seal(carol, unknown, "nowhere")
	e.Want(e.post(carol, body(t, unknown, mu)), 403, "FORBIDDEN_TARGET")

	for _, tbl := range []string{"queued_messages", "message_pending", "device_inbox", "queue_expiry", "message_assertions", "message_send_results"} {
		if n := e.Count(`SELECT count(*) FROM ` + tbl); n != 0 {
			t.Fatalf("%s has %d rows after rejected sends", tbl, n)
		}
	}
	// Missing assertion: 428 at the edge, on HTTP and WS.
	delete(b, "action_assertion")
	e.Want(e.post(alice, b), 428, "ASSERTION_REQUIRED")
	w := e.dial(alice)
	w.send("message.send", "1", b)
	f := w.until("error")
	if !strings.Contains(string(f.D), "ASSERTION_REQUIRED") {
		t.Fatalf("ws error: %s", f.D)
	}
}

// Content stays until the last delivery-set device acks; then queue, pending
// and inbox rows are gone (INV-30). Acks need a pending row.
func TestFinalAckDeletesContent(t *testing.T) {
	e := newEnv(t)
	alice, bob, conv := e.pair()
	sib := e.sibling(bob, "ACTIVE")
	wb, ws2 := e.dial(bob), e.dial(sib)
	m := e.seal(alice, conv, "two devices", bob)
	// Sending over the WebSocket: message.send → message.ack.
	wa := e.dial(alice)
	wa.send("message.send", "s1", body(t, conv, m, bob))
	ackF := wa.until("message.ack")
	var ack map[string]any
	_ = json.Unmarshal(ackF.D, &ack)
	if ack["delivery_set_size"].(float64) != 2 || len(ack["missing_capsules"].([]any)) != 1 ||
		ack["missing_capsules"].([]any)[0] != sib.DeviceID || ackF.ID != "s1" {
		t.Fatalf("ws ack: %s", ackF.D)
	}
	msg := uuidOf(t, ack["message_id"].(string))
	// Bob gets it live; the sibling has no capsule yet and gets nothing.
	nm := wb.message()
	if nm.MessageID != ack["message_id"] {
		t.Fatalf("bob got %+v", nm)
	}
	ws2.quiet("message.new", 300*time.Millisecond)
	// The sibling acking before receiving still counts (it is pending), but
	// first bob acks: content remains for the sibling.
	wb.send("message.delivery_ack", "a1", map[string]any{"message_id": ack["message_id"]})
	f := wb.until("message.delivery_acked")
	if !strings.Contains(string(f.D), `"released":false`) {
		t.Fatalf("bob ack: %s", f.D)
	}
	if n := e.Count(`SELECT count(*) FROM queued_messages WHERE message_id = $1`, msg); n != 1 {
		t.Fatal("content deleted before the last ack")
	}
	// A second ack from bob is refused (no pending row).
	wb.send("message.delivery_ack", "a2", map[string]any{"message_id": ack["message_id"]})
	if f := wb.until("error"); !strings.Contains(string(f.D), "NOT_FOUND") {
		t.Fatalf("double ack: %s", f.D)
	}
	// Alice (sender, not in the set) cannot ack it away either.
	wa.send("message.delivery_ack", "a3", map[string]any{"message_id": ack["message_id"]})
	if f := wa.until("error"); !strings.Contains(string(f.D), "NOT_FOUND") {
		t.Fatalf("sender ack: %s", f.D)
	}
	ws2.send("message.delivery_ack", "a4", map[string]any{"message_id": ack["message_id"]})
	f = ws2.until("message.delivery_acked")
	if !strings.Contains(string(f.D), `"released":true`) {
		t.Fatalf("final ack: %s", f.D)
	}
	for _, tbl := range []string{"queued_messages", "message_pending", "device_inbox", "queue_expiry"} {
		if n := e.Count(`SELECT count(*) FROM `+tbl+` WHERE message_id = $1`, msg); n != 0 {
			t.Fatalf("%s still has rows after the final ack", tbl)
		}
	}
	// The assertion record is retained (35 days, M12 purges).
	if n := e.Count(`SELECT count(*) FROM message_assertions WHERE resource_id = $1`, ack["message_id"]); n != 1 {
		t.Fatal("assertion record missing")
	}
}

// The delivery set excludes the sending device and revoked, dormant, lost,
// PENDING, HOLD and FROZEN devices, includes the sender's own siblings, and
// is never extended by a later device (INV-31).
func TestDeliverySetSnapshot(t *testing.T) {
	e := newEnv(t)
	alice, bob, conv := e.pair()
	aliceSib := e.sibling(alice, "PROBATION")
	include := []string{bob.DeviceID, aliceSib.DeviceID}
	exclude := []string{
		e.sibling(bob, "REVOKED").DeviceID,
		e.sibling(bob, "PENDING").DeviceID,
		e.sibling(bob, "HOLD").DeviceID,
		e.sibling(bob, "FROZEN").DeviceID,
		e.sibling(bob, "ACTIVE", "dormant_since = now()").DeviceID,
		e.sibling(bob, "ACTIVE", "lost_at = now()").DeviceID,
		e.sibling(bob, "ACTIVE", "e2ee_published_at = NULL").DeviceID,
		alice.DeviceID,
	}
	m := e.seal(alice, conv, "snapshot", bob)
	r := e.post(alice, body(t, conv, m, bob))
	e.Want(r, 201, "")
	msg := uuidOf(t, r.Body["message_id"].(string))
	if r.Body["delivery_set_size"].(float64) != float64(len(include)) {
		t.Fatalf("delivery set: %s", r.Raw)
	}
	for _, d := range include {
		if n := e.Count(`SELECT count(*) FROM message_pending WHERE message_id = $1 AND device_id = $2`, msg, uuidOf(t, d)); n != 1 {
			t.Fatalf("device %s missing from the delivery set", d)
		}
	}
	for _, d := range exclude {
		if n := e.Count(`SELECT count(*) FROM message_pending WHERE message_id = $1 AND device_id = $2`, msg, uuidOf(t, d)); n != 0 {
			t.Fatalf("excluded device %s is in the delivery set", d)
		}
		if n := e.Count(`SELECT count(*) FROM device_inbox WHERE message_id = $1 AND device_id = $2`, msg, uuidOf(t, d)); n != 0 {
			t.Fatalf("excluded device %s has an inbox row", d)
		}
	}
	// A device added after acceptance is never added to the set.
	late := e.sibling(bob, "ACTIVE")
	if n := e.Count(`SELECT count(*) FROM message_pending WHERE device_id = $1`, uuidOf(t, late.DeviceID)); n != 0 {
		t.Fatal("delivery set extended")
	}
	wl := e.dial(late)
	wl.quiet("message.new", 300*time.Millisecond)
	// It cannot be given a capsule either.
	c := e.Do(alice.Dev, "POST", "/v1/messages/"+r.Body["assertion_id"].(string)+"/capsules",
		map[string]any{"recipient_envelopes": []any{map[string]any{"device_id": late.DeviceID, "capsule": map[string]any{"x": 1}}}}, alice.AT)
	e.Want(c, 403, "FORBIDDEN_TARGET")
}

// Extra capsules are accepted only for an accepted assertion, while the
// content exists, from the sending device, and for pending delivery-set
// devices (INV-33).
func TestCapsulesOnlyForAcceptedAssertionAndDeliverySet(t *testing.T) {
	e := newEnv(t)
	alice, bob, conv := e.pair()
	sib := e.sibling(bob, "ACTIVE")
	carol := e.FirstDevice("android")
	m := e.seal(alice, conv, "capsule later", bob)
	r := e.post(alice, body(t, conv, m, bob))
	e.Want(r, 201, "")
	aid, mid := r.Body["assertion_id"].(string), r.Body["message_id"].(string)
	capsFor := func(devs ...string) map[string]any {
		var l []any
		for _, d := range devs {
			l = append(l, map[string]any{"device_id": d, "capsule": map[string]any{"ratchet": "opaque"}})
		}
		return map[string]any{"recipient_envelopes": l}
	}
	path := "/v1/messages/" + aid + "/capsules"
	// Unknown assertion.
	unknown := ids.Wire(ids.Assertion, ids.NewV7(time.Now()))
	e.Want(e.Do(alice.Dev, "POST", "/v1/messages/"+unknown+"/capsules", capsFor(sib.DeviceID), alice.AT), 404, "NOT_FOUND")
	// Not the sending device.
	e.Want(e.Do(bob.Dev, "POST", path, capsFor(sib.DeviceID), bob.AT), 403, "FORBIDDEN_TARGET")
	// A device outside the delivery set (and the whole request is refused).
	e.Want(e.Do(alice.Dev, "POST", path, capsFor(sib.DeviceID, carol.DeviceID), alice.AT), 403, "FORBIDDEN_TARGET")
	if n := e.Count(`SELECT count(*) FROM device_inbox WHERE device_id = $1 AND capsule IS NOT NULL`, uuidOf(t, sib.DeviceID)); n != 0 {
		t.Fatal("partial capsule write")
	}
	// Valid: the sibling is pending without a capsule.
	w := e.dial(sib)
	ok := e.Do(alice.Dev, "POST", path, capsFor(sib.DeviceID), alice.AT)
	e.Want(ok, 200, "")
	if nm := w.message(); nm.MessageID != mid || !strings.Contains(string(nm.Capsule), "opaque") {
		t.Fatalf("sibling got %+v", nm)
	}
	// After every device acked, the content is gone and capsules are refused.
	w.send("message.delivery_ack", "", map[string]any{"message_id": mid})
	w.until("message.delivery_acked")
	wb := e.dial(bob)
	wb.message()
	wb.send("message.delivery_ack", "", map[string]any{"message_id": mid})
	wb.until("message.delivery_acked")
	e.Want(e.Do(alice.Dev, "POST", path, capsFor(sib.DeviceID), alice.AT), 404, "NOT_FOUND")
	_ = context.Background()
}
