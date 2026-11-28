package messaging_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"pulse/services/internal/grace"
	"pulse/services/internal/ratelimit"
	"pulse/services/internal/stacktest"
	"pulse/simdriver"
)

// graceEnv is a pair with an accepted conversation and alice's socket.
type graceEnv struct {
	*env
	t          *testing.T
	alice, bob *stacktest.Account
	conv       string
	wa         *ws
	n          int
	capsule    json.RawMessage // opaque to the server; reused for grace frames
}

func newGrace(t *testing.T) *graceEnv {
	e := newEnv(t)
	alice, bob, conv := e.pair()
	// Grace needs an accepted conversation (INV-21).
	e.Want(e.Do(bob.Dev, "POST", "/v1/conversations/"+conv+"/accept", nil, bob.AT), 200, "")
	g := &graceEnv{env: e, t: t, alice: alice, bob: bob, conv: conv}
	g.wa = e.dial(alice)
	t.Cleanup(func() { g.limits(120, 10) })
	return g
}

func (g *graceEnv) limits(x, y int) stacktest.Resp {
	return g.Do(g.alice.Dev, "POST", "/v1/dev/grace/limits", map[string]any{"x_max": x, "y_max": y}, "")
}

// reply waits for the frame answering request id.
func (w *ws) reply(id string) frame {
	w.t.Helper()
	timeout := time.After(5 * time.Second)
	for {
		select {
		case f := <-w.frames:
			if f.ID == id {
				return f
			}
		case err := <-w.errc:
			w.t.Fatalf("waiting for reply %s: %v", id, err)
		case <-timeout:
			w.t.Fatalf("waiting for reply %s: timeout", id)
		}
	}
}

func (g *graceEnv) id() string { g.n++; return fmt.Sprintf("r%d", g.n) }

// sealAnchor seals a MESSAGE_SEND asking for a grant.
func (g *graceEnv) sealAnchor(from *stacktest.Account, conv string, x, y uint32, pv uint64, to ...*stacktest.Account) *simdriver.SentMessage {
	g.t.Helper()
	ch := g.MustChallenge(from, "MESSAGE_SEND")
	from.Dev.NowMs = g.Clk.Now().UnixMilli()
	recips := []string{}
	for _, a := range to {
		recips = append(recips, a.CredentialID)
	}
	m, err := from.Dev.SendMessage(simdriver.SendMessageRequest{ConversationID: conv, Text: "anchor",
		ChallengeID: ch.ChallengeID, Challenge: ch.Challenge, Recipients: recips,
		Grace: &simdriver.GraceAsk{XS: x, YMax: y, PolicyVersion: pv}}, true)
	if err != nil {
		g.t.Fatalf("send-message: %v", err)
	}
	return m
}

// anchor sends an anchor over w and returns the ack body.
func (g *graceEnv) anchorOn(w *ws, x, y uint32, pv uint64) map[string]any {
	g.t.Helper()
	m := g.sealAnchor(g.alice, g.conv, x, y, pv, g.bob)
	g.capsule = m.Capsule(g.bob.CredentialID)
	id := g.id()
	w.send("message.send", id, body(g.t, g.conv, m, g.bob))
	f := w.reply(id)
	if f.Op != "message.ack" {
		g.t.Fatalf("anchor: %s %s", f.Op, f.D)
	}
	var ack map[string]any
	_ = json.Unmarshal(f.D, &ack)
	return ack
}

// granted sends an anchor and requires a grant.
func (g *graceEnv) granted(x, y uint32) (anchorID string) {
	g.t.Helper()
	ack := g.anchorOn(g.wa, x, y, 1)
	gr, _ := ack["grace"].(map[string]any)
	if gr == nil || gr["y_max"].(float64) != float64(y) || gr["grace_expires_at"].(float64) <= 0 {
		g.t.Fatalf("anchor ack has no grant: %v", ack)
	}
	return ack["assertion_id"].(string)
}

// graceSend signs the next grace message with the simulator's GK and sends
// it on w. mutate may alter the frame body before it is sent.
func (g *graceEnv) graceSend(w *ws, anchorID string, size int, mutate func(map[string]any)) frame {
	g.t.Helper()
	c := make([]byte, size)
	_, _ = rand.Read(c)
	c[0] = 0x01
	h := sha256.Sum256(c)
	g.alice.Dev.NowMs = g.Clk.Now().UnixMilli()
	sg, err := g.alice.Dev.SignGrace(simdriver.GraceRequest{AnchorAssertionID: anchorID,
		ContentHash: "sha256:" + hex.EncodeToString(h[:]), ContentLen: min(size, 4096)})
	if err != nil {
		g.t.Fatalf("sign-grace: %v", err)
	}
	env, _ := json.Marshal(sg.Envelope)
	b := map[string]any{"conversation_id": g.conv, "ciphertext": base64.RawURLEncoding.EncodeToString(c),
		"recipient_envelopes": []any{map[string]any{"device_id": g.bob.DeviceID, "capsule": g.capsule}},
		"grace_assertion":     json.RawMessage(env)}
	if mutate != nil {
		mutate(b)
	}
	id := g.id()
	w.send("message.send_grace", id, b)
	return w.reply(id)
}

func (g *graceEnv) wantAck(f frame) map[string]any {
	g.t.Helper()
	if f.Op != "message.ack" {
		g.t.Fatalf("grace frame rejected: %s %s", f.Op, f.D)
	}
	var ack map[string]any
	_ = json.Unmarshal(f.D, &ack)
	return ack
}

func (g *graceEnv) wantErr(f frame, code string) {
	g.t.Helper()
	if f.Op != "error" || !strings.Contains(string(f.D), `"`+code+`"`) {
		g.t.Fatalf("want error %s, got %s %s", code, f.Op, f.D)
	}
}

// dead asserts the server holds no chain for alice: the next otherwise
// valid grace frame is GRACE_NOT_ACTIVE.
func (g *graceEnv) dead(anchorID string) {
	g.t.Helper()
	g.wantErr(g.graceSend(g.wa, anchorID, 120, nil), "GRACE_NOT_ACTIVE")
}

func TestGraceChainOverWebSocket(t *testing.T) {
	g := newGrace(t)
	wb := g.dial(g.bob)
	anchor := g.granted(60, 3)
	_ = wb.message() // the anchor
	for i := 1; i <= 3; i++ {
		ack := g.wantAck(g.graceSend(g.wa, anchor, 200, nil))
		if ack["assertion_id"] == anchor || ack["assertion_id"] == nil {
			t.Fatalf("grace ack: %v", ack)
		}
		// The recipient gets the linkage it needs to find the anchor.
		f := wb.until("message.new")
		var nm map[string]any
		_ = json.Unmarshal(f.D, &nm)
		raw := string(f.D)
		if !strings.Contains(raw, `"MESSAGE_SEND_GRACE"`) || !strings.Contains(raw, anchor) ||
			!strings.Contains(raw, fmt.Sprintf(`"grace_index":%d`, i)) {
			t.Fatalf("message.new lacks grace linkage: %s", raw)
		}
	}
	// Each grace message has its own message_assertions row linked to the anchor.
	if n := g.Count(`SELECT count(DISTINCT assertion_id) FROM message_assertions
		WHERE anchor_assertion_id = $1 AND grace_index BETWEEN 1 AND 3`, uuidOf(t, anchor)); n != 3 {
		t.Fatalf("grace assertion rows: %d", n)
	}
	// ... and every queued grace message resolves to one (INV-32).
	if n := g.Count(`SELECT count(*) FROM queued_messages q JOIN message_assertions a
		ON a.assertion_id = q.assertion_id WHERE a.anchor_assertion_id = $1`, uuidOf(t, anchor)); n != 3 {
		t.Fatalf("queued grace messages: %d", n)
	}
}

func TestGrantRefusedStillAcceptsMessage(t *testing.T) {
	g := newGrace(t)
	// Over HTTP there is no connection to bind the chain to.
	m := g.sealAnchor(g.alice, g.conv, 60, 5, 1, g.bob)
	r := g.post(g.alice, body(t, g.conv, m, g.bob))
	g.Want(r, 201, "")
	if v, ok := r.Body["grace"]; !ok || v != nil {
		t.Fatalf("HTTP anchor must report grace:null: %s", r.Raw)
	}
	// Exceeds the default policy (60 s / 5); stale policy_version.
	for _, c := range []struct {
		x, y uint32
		pv   uint64
	}{{120, 5, 1}, {60, 10, 1}, {60, 5, 7}} {
		ack := g.anchorOn(g.wa, c.x, c.y, c.pv)
		if ack["grace"] != nil || ack["message_id"] == nil {
			t.Fatalf("%+v: want accepted with grace:null, got %v", c, ack)
		}
	}
	// Unaccepted conversation (a pending message request).
	carol := g.FirstDevice("ios")
	g.publish(carol, 2)
	g.connect(g.alice, carol)
	pending := g.conversation(g.alice, carol)
	m = g.sealAnchor(g.alice, pending, 60, 5, 1, carol)
	id := g.id()
	g.wa.send("message.send", id, body(t, pending, m, carol))
	f := g.wa.reply(id)
	if f.Op != "message.ack" || !strings.Contains(string(f.D), `"grace":null`) {
		t.Fatalf("pending conversation: %s %s", f.Op, f.D)
	}
}

func TestBadGraceFrameKillsChain(t *testing.T) {
	g := newGrace(t)
	// (Signed before any chain exists: an ASK signature ends the simulator's chain.)
	var other map[string]any
	_ = json.Unmarshal(g.Sign(g.alice, g.MustChallenge(g.alice, "MESSAGE_SEND"), "MESSAGE_SEND",
		simdriver.Target{Type: "conversation", ID: g.conv}, "sha256:"+strings.Repeat("0", 64)), &other)
	askSig := other["signature"]
	// Sealed content over 4 KB.
	anchor := g.granted(60, 5)
	f := g.graceSend(g.wa, anchor, 4097, nil)
	if f.Op != "error" {
		t.Fatalf("oversize grace accepted: %s", f.D)
	}
	g.dead(anchor)
	// Ciphertext differs from the signed content_hash.
	anchor = g.granted(60, 5)
	g.wantErr(g.graceSend(g.wa, anchor, 100, func(b map[string]any) {
		b["ciphertext"] = base64.RawURLEncoding.EncodeToString(append([]byte{1}, make([]byte, 99)...))
	}), "ASSERTION_PAYLOAD_MISMATCH")
	g.dead(anchor)
	// Tampered GK signature: a well-formed signature by another key (the ASK).
	anchor = g.granted(60, 5)
	f = g.graceSend(g.wa, anchor, 100, func(b map[string]any) {
		var env map[string]any
		_ = json.Unmarshal(b["grace_assertion"].(json.RawMessage), &env)
		env["signature"] = askSig
		raw, _ := json.Marshal(env)
		b["grace_assertion"] = json.RawMessage(raw)
	})
	g.wantErr(f, "ASSERTION_SIGNATURE_INVALID")
	g.dead(anchor)
	// Nothing from the rejected frames was queued.
	if n := g.Count(`SELECT count(*) FROM message_assertions WHERE grace_index IS NOT NULL`); n != 0 {
		t.Fatalf("rejected grace frames left %d assertion rows", n)
	}
}

func TestGraceBoundToAnchorSocket(t *testing.T) {
	g := newGrace(t)
	anchor := g.granted(60, 5)
	// A newer connection of the same device replaces the anchor socket and
	// cannot use the chain.
	w2 := g.dial(g.alice)
	g.wantErr(g.graceSend(w2, anchor, 100, nil), "GRACE_NOT_ACTIVE")
	// Even a frame naming the right anchor stays dead afterwards.
	g.wantErr(g.graceSend(w2, anchor, 100, nil), "GRACE_NOT_ACTIVE")
	// The anchor socket closes; the next connection finds no chain.
	g.wa = w2
	anchor = g.granted(60, 5)
	_ = w2.c.CloseNow()
	w3 := g.dial(g.alice)
	g.wantErr(g.graceSend(w3, anchor, 100, nil), "GRACE_NOT_ACTIVE")
	// The chain state itself is gone (not merely unreachable from w3).
	id := g.id()
	w3.send("grace.end", id, map[string]any{})
	deadline := time.Now().Add(3 * time.Second)
	for {
		f := w3.reply(id)
		if strings.Contains(string(f.D), `"chains":[]`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("chain survived its socket: %s", f.D)
		}
		id = g.id()
		w3.send("grace.end", id, map[string]any{})
	}
}

// setPolicy posts a GRACE_POLICY_SET for owner.
func (g *graceEnv) setPolicy(owner *stacktest.Account, scope string, x, y int, version int64) stacktest.Resp {
	g.t.Helper()
	h, _, err := grace.ContentHash(scope, x, y, version)
	if err != nil {
		g.t.Fatal(err)
	}
	tgt := simdriver.Target{Type: "user", ID: owner.UserID}
	if strings.HasPrefix(scope, "cnv_") {
		tgt = simdriver.Target{Type: "conversation", ID: scope}
	}
	ch := g.MustChallenge(owner, "GRACE_POLICY_SET")
	owner.Dev.NowMs = g.Clk.Now().UnixMilli()
	sa, err := owner.Dev.SignMgmt(simdriver.SingleRequest{MgmtType: "GRACE_POLICY_SET", Target: tgt,
		ContentHash: h, ChallengeID: ch.ChallengeID, Challenge: ch.Challenge}, true)
	if err != nil {
		g.t.Fatal(err)
	}
	env, _ := json.Marshal(sa.Envelope)
	return g.Do(owner.Dev, "POST", "/v1/grace/policy", map[string]any{"scope": scope, "x": x, "y": y,
		"policy_version": version, "action_assertion": json.RawMessage(env)}, owner.AT)
}

func TestPolicySetEndsChainAndBoundsGrants(t *testing.T) {
	g := newGrace(t)
	// A policy write needs an assertion (INV-1) ...
	g.Want(g.Do(g.bob.Dev, "POST", "/v1/grace/policy", map[string]any{"scope": "default", "x": 15, "y": 1,
		"policy_version": 2}, g.bob.AT), 428, "ASSERTION_REQUIRED")
	// ... and must name head + 1.
	g.Want(g.setPolicy(g.bob, "default", 30, 2, 5), 409, "VERSION_CONFLICT")
	anchor := g.granted(60, 5)
	// Bob tightens his default: alice's chain ends at once, she is told.
	r := g.setPolicy(g.bob, "default", 30, 2, 2)
	g.Want(r, 200, "")
	pf := g.wa.until("grace.policy")
	if !strings.Contains(string(pf.D), `"policy_version":2`) {
		t.Fatalf("grace.policy frame: %s", pf.D)
	}
	g.dead(anchor)
	if n := g.Count(`SELECT count(*) FROM grace_policies p JOIN action_assertions a ON a.assertion_id = p.assertion_id
		WHERE p.user_id = $1 AND a.action_type = 'GRACE_POLICY_SET'`, uuidOf(t, g.bob.UserID)); n != 1 {
		t.Fatalf("policy row not backed by its assertion: %d", n)
	}
	// Old version and over-policy grants are refused; an in-policy one works.
	if ack := g.anchorOn(g.wa, 30, 2, 1); ack["grace"] != nil {
		t.Fatalf("stale policy_version granted: %v", ack)
	}
	if ack := g.anchorOn(g.wa, 60, 5, 2); ack["grace"] != nil {
		t.Fatalf("over-policy grant: %v", ack)
	}
	ack := g.anchorOn(g.wa, 30, 2, 2)
	if ack["grace"] == nil {
		t.Fatalf("in-policy grant refused: %v", ack)
	}
	anchor = ack["assertion_id"].(string)
	// Per-chat Off ("Require verification") ends it again and disables grace.
	g.Want(g.setPolicy(g.bob, g.conv, 0, 0, 3), 200, "")
	g.dead(anchor)
	if ack := g.anchorOn(g.wa, 15, 1, 3); ack["grace"] != nil {
		t.Fatalf("grant with grace Off: %v", ack)
	}
	// The effective view agrees.
	e := g.Do(g.alice.Dev, "GET", "/v1/conversations/"+g.conv+"/grace", nil, g.alice.AT)
	g.Want(e, 200, "")
	if e.Body["y_eff"].(float64) != 0 || e.Body["policy_version"].(float64) != 3 {
		t.Fatalf("effective: %s", e.Raw)
	}
	// Bob's own view names the record the values come from (the per-chat
	// one), so his clients know which of their signatures supersedes it.
	o := g.Do(g.bob.Dev, "GET", "/v1/conversations/"+g.conv+"/grace", nil, g.bob.AT)
	g.Want(o, 200, "")
	if op, _ := o.Body["own_policy"].(map[string]any); op == nil || op["scope"] != "chat" ||
		op["x"].(float64) != 0 || op["y"].(float64) != 0 || op["policy_version"].(float64) != 3 {
		t.Fatalf("own policy: %s", o.Raw)
	}
	// Out-of-range values and x_s > 120 / y > 10 policies are refused.
	g.Want(g.setPolicy(g.bob, "default", 121, 5, 4), 400, "")
	g.Want(g.setPolicy(g.bob, "default", 60, 11, 4), 400, "")
}

func TestBlockKillSwitchEndFrameAndNewAnchor(t *testing.T) {
	g := newGrace(t)
	// grace.end (session-only).
	anchor := g.granted(60, 5)
	id := g.id()
	g.wa.send("grace.end", id, map[string]any{})
	if f := g.wa.reply(id); f.Op != "grace.ended" || !strings.Contains(string(f.D), anchor) {
		t.Fatalf("grace.end: %s %s", f.Op, f.D)
	}
	g.dead(anchor)
	// Kill switch: live chains end and no grant is issued while it is on.
	anchor = g.granted(60, 5)
	g.Want(g.limits(0, 0), 200, "")
	g.dead(anchor)
	if ack := g.anchorOn(g.wa, 60, 5, 1); ack["grace"] != nil || ack["message_id"] == nil {
		t.Fatalf("kill switch on: %v", ack)
	}
	// The system maximum can never be raised past 120 / 10.
	r := g.limits(500, 50)
	g.Want(r, 200, "")
	if r.Body["x_max"].(float64) != 120 || r.Body["y_max"].(float64) != 10 {
		t.Fatalf("limits: %s", r.Raw)
	}
	// A new anchor in another chat ends the previous chain.
	carol := g.FirstDevice("ios")
	g.publish(carol, 2)
	g.connect(g.alice, carol)
	other := g.conversation(g.alice, carol)
	anchor = g.granted(60, 5)
	m := g.sealAnchor(g.alice, other, 60, 5, 1, carol)
	id = g.id()
	g.wa.send("message.send", id, body(t, other, m, carol))
	if f := g.wa.reply(id); f.Op != "message.ack" {
		t.Fatalf("second anchor: %s", f.D)
	}
	// The old chain is gone (the new chat is a pending request, so it got
	// no grant of its own; the Rust suite covers chain replacement).
	id = g.id()
	g.wa.send("grace.end", id, map[string]any{})
	if f := g.wa.reply(id); !strings.Contains(string(f.D), `"chains":[]`) {
		t.Fatalf("chains after a new anchor: %s", f.D)
	}
	// A block by the recipient ends the chain; sends are then refused.
	anchor = g.granted(60, 5)
	g.Want(g.Do(g.bob.Dev, "POST", "/v1/blocks", map[string]any{"user_id": g.alice.UserID}, g.bob.AT), 200, "")
	f := g.graceSend(g.wa, anchor, 100, nil)
	if f.Op != "error" {
		t.Fatalf("grace after block accepted: %s", f.D)
	}
	g.Want(g.Do(g.bob.Dev, "DELETE", "/v1/blocks/"+g.alice.UserID, nil, g.bob.AT), 204, "")
	g.dead(anchor)
}

func TestRevokedOrFrozenCredentialEndsChain(t *testing.T) {
	g := newGrace(t)
	ctx := context.Background()
	anchor := g.granted(60, 5)
	if _, err := g.Pool.Exec(ctx, `UPDATE credentials SET status = 'FROZEN' WHERE id = $1`,
		uuidOf(t, g.alice.CredentialID)); err != nil {
		t.Fatal(err)
	}
	g.wantErr(g.graceSend(g.wa, anchor, 100, nil), "CREDENTIAL_REVOKED")
	if _, err := g.Pool.Exec(ctx, `UPDATE credentials SET status = 'ACTIVE' WHERE id = $1`,
		uuidOf(t, g.alice.CredentialID)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5100 * time.Millisecond) // status cache TTL (≤ 5 s)
	g.dead(anchor)
	// Account freeze.
	anchor = g.granted(60, 5)
	if _, err := g.Pool.Exec(ctx, `UPDATE users SET frozen_at = now() WHERE id = $1`, uuidOf(t, g.alice.UserID)); err != nil {
		t.Fatal(err)
	}
	g.wantErr(g.graceSend(g.wa, anchor, 100, nil), "ACCOUNT_FROZEN")
}

func TestGraceCountsAgainstMessageSendLimit(t *testing.T) {
	g := newGrace(t)
	anchor := g.granted(60, 5)
	g.wantAck(g.graceSend(g.wa, anchor, 100, nil))
	// Drain what is left of alice's MESSAGE_SEND budget.
	for {
		d, err := g.Limiter.Allow(context.Background(), ratelimit.MessageSend, g.alice.UserID, 1)
		if err != nil {
			t.Fatal(err)
		}
		if !d.Allowed {
			break
		}
	}
	g.wantErr(g.graceSend(g.wa, anchor, 100, nil), "RATE_LIMITED")
	// A rejected grace frame ends the chain, whatever the reason.
	id := g.id()
	g.wa.send("grace.end", id, map[string]any{})
	if f := g.wa.reply(id); !strings.Contains(string(f.D), `"chains":[]`) {
		t.Fatalf("chain survived a rate-limited frame: %s", f.D)
	}
}

func TestNoGraceWithRedisDown(t *testing.T) {
	g := newGrace(t)
	anchor := g.granted(60, 5)
	g.Redis.Stop()
	f := g.graceSend(g.wa, anchor, 100, nil)
	if f.Op != "error" {
		t.Fatalf("grace accepted with Redis down: %s", f.D)
	}
	g.Redis.Start()
	// Fail closed: nothing was queued, and the chain is not resumed.
	if n := g.Count(`SELECT count(*) FROM message_assertions WHERE anchor_assertion_id = $1`, uuidOf(t, anchor)); n != 0 {
		t.Fatalf("grace rows with Redis down: %d", n)
	}
	w := g.dial(g.alice)
	g.wantErr(g.graceSend(w, anchor, 100, nil), "GRACE_NOT_ACTIVE")
}
