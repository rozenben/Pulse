package messaging_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"pulse/services/internal/ids"
	"pulse/services/internal/session"
	"pulse/services/internal/stacktest"
	"pulse/simdriver"
)

type env struct {
	*stacktest.Stack
}

func newEnv(t *testing.T) *env { return &env{stacktest.New(t, stacktest.Options{})} }

func (e *env) publish(a *stacktest.Account, n int) {
	e.T.Helper()
	u, err := a.Dev.Prekeys(n)
	if err != nil {
		e.T.Fatal(err)
	}
	e.Want(e.Do(a.Dev, "PUT", "/v1/keys/signed-prekey", u.SignedPrekey, a.AT), 200, "")
	e.Want(e.Do(a.Dev, "POST", "/v1/keys/one-time-prekeys", map[string]any{"one_time_prekeys": u.OneTimePrekeys}, a.AT), 201, "")
}

func (e *env) credentials(caller, owner *stacktest.Account) json.RawMessage {
	e.T.Helper()
	r := e.Do(caller.Dev, "GET", "/v1/users/"+owner.UserID+"/credentials", nil, caller.AT)
	e.Want(r, 200, "")
	return r.Raw
}

// connect opens a ratchet session from a to b's directory bundle.
func (e *env) connect(a, b *stacktest.Account) {
	e.T.Helper()
	r := e.Do(a.Dev, "GET", "/v1/users/"+b.UserID+"/prekey-bundles", nil, a.AT)
	e.Want(r, 200, "")
	var bs struct {
		Bundles []json.RawMessage `json:"bundles"`
	}
	_ = json.Unmarshal(r.Raw, &bs)
	if len(bs.Bundles) != 1 {
		e.T.Fatalf("want 1 bundle, got %d", len(bs.Bundles))
	}
	if _, err := a.Dev.SessionInit(bs.Bundles[0], e.credentials(a, b)); err != nil {
		e.T.Fatalf("session-init: %v", err)
	}
}

// conversation creates the DIRECT conversation between a and b.
func (e *env) conversation(a, b *stacktest.Account) string {
	e.T.Helper()
	r := e.Do(a.Dev, "POST", "/v1/conversations", map[string]any{"kind": "DIRECT", "peer_user_id": b.UserID}, a.AT)
	e.Want(r, 201, "")
	return r.Body["conversation_id"].(string)
}

// pair onboards alice and bob, opens alice→bob and their conversation.
func (e *env) pair() (alice, bob *stacktest.Account, conv string) {
	e.T.Helper()
	alice, bob = e.FirstDevice("ios"), e.FirstDevice("android")
	e.publish(bob, 4)
	e.connect(alice, bob)
	return alice, bob, e.conversation(alice, bob)
}

// seal has from's simulator seal, sign MESSAGE_SEND and encrypt capsules.
func (e *env) seal(from *stacktest.Account, conv, text string, to ...*stacktest.Account) *simdriver.SentMessage {
	e.T.Helper()
	ch := e.MustChallenge(from, "MESSAGE_SEND")
	from.Dev.NowMs = e.Clk.Now().UnixMilli()
	recips := []string{}
	for _, a := range to {
		recips = append(recips, a.CredentialID)
	}
	m, err := from.Dev.SendMessage(simdriver.SendMessageRequest{ConversationID: conv, Text: text,
		ChallengeID: ch.ChallengeID, Challenge: ch.Challenge, Recipients: recips}, true)
	if err != nil {
		e.T.Fatalf("send-message: %v", err)
	}
	return m
}

// body is the POST /v1/messages body with envelopes for the given accounts.
func body(t *testing.T, conv string, m *simdriver.SentMessage, to ...*stacktest.Account) map[string]any {
	t.Helper()
	env, err := json.Marshal(m.Assertion.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	envs := []map[string]any{}
	for _, a := range to {
		envs = append(envs, map[string]any{"device_id": a.DeviceID, "capsule": m.Capsule(a.CredentialID)})
	}
	return map[string]any{"conversation_id": conv, "ciphertext": m.SealedContent,
		"recipient_envelopes": envs, "action_assertion": json.RawMessage(env)}
}

func (e *env) post(from *stacktest.Account, b map[string]any) stacktest.Resp {
	e.T.Helper()
	return e.Do(from.Dev, "POST", "/v1/messages", b, from.AT)
}

func uuidOf(t *testing.T, wire string) ids.UUID {
	t.Helper()
	_, u, err := ids.Parse(wire)
	if err != nil {
		t.Fatalf("parse %q: %v", wire, err)
	}
	return u
}

// sibling inserts another device of owner with a credential in status and
// a signing session (DPoP-bound to a fresh simulator key). mods are
// extra SQL assignments for the devices row (e.g. "lost_at = now()").
func (e *env) sibling(owner *stacktest.Account, status string, mods ...string) *stacktest.Account {
	e.T.Helper()
	ctx := context.Background()
	now := e.Clk.Now()
	uid := uuidOf(e.T.(*testing.T), owner.UserID)
	did, cid := ids.NewV7(now), ids.NewV7(now)
	exec := func(q string, args ...any) {
		if _, err := e.Pool.Exec(ctx, q, args...); err != nil {
			e.T.Fatalf("%s: %v", q, err)
		}
	}
	exec(`INSERT INTO devices (id, user_id, platform, e2ee_identity_key, e2ee_key_cross_sig, e2ee_published_at)
	      VALUES ($1, $2, 'ANDROID', '\x01', '\x02', now())`, did, uid)
	if len(mods) > 0 {
		exec(`UPDATE devices SET `+strings.Join(mods, ", ")+` WHERE id = $1`, did)
	}
	exec(`INSERT INTO credentials (id, user_id, device_id, kind, public_key_cose, key_security_level,
	        biometric_bound, attestation_format, attestation_verified, attestation_strength, attested_at,
	        status, role, onboarding_flow, hold_until, revoked_at)
	      VALUES ($1, $2, $3, 'ANDROID_KEYSTORE', '\x01', 'STRONGBOX', TRUE, 'android-key', TRUE,
	        'DEV_TEST_ATTESTED', now(), $4, 'LINKED', 'A',
	        CASE WHEN $4 = 'HOLD' THEN now() + interval '1 day' END,
	        CASE WHEN $4 = 'REVOKED' THEN now() END)`, cid, uid, did, status)
	if status == "REVOKED" {
		exec(`UPDATE devices SET revoked_at = now() WHERE id = $1`, did)
	}
	d := e.Device("android")
	p, err := d.DPoPProof("GET", e.Srv.URL+"/v1/ws", "", "")
	if err != nil {
		e.T.Fatal(err)
	}
	tok, err := e.Sessions.IssueSession(ctx, session.SessionParams{UserID: uid, DeviceID: did, CredentialID: cid,
		DeviceKind: session.KindSigning, JKT: p.Jkt})
	if err != nil {
		e.T.Fatal(err)
	}
	return &stacktest.Account{Dev: d, UserID: owner.UserID, DeviceID: ids.Wire(ids.Device, did),
		CredentialID: ids.Wire(ids.Credential, cid), AT: tok.AccessToken}
}

// ---------------------------------------------------------------- WebSocket

type frame struct {
	Op string          `json:"op"`
	ID string          `json:"id"`
	D  json.RawMessage `json:"d"`
}

type ws struct {
	t      *testing.T
	c      *websocket.Conn
	frames chan frame
	errc   chan error
}

func (e *env) dial(a *stacktest.Account) *ws {
	e.T.Helper()
	h := e.AuthHeaders(a.Dev, "GET", e.Srv.URL+"/v1/ws", a.AT)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(e.Srv.URL, "http")+"/v1/ws",
		&websocket.DialOptions{HTTPHeader: h})
	if err != nil {
		e.T.Fatal(err)
	}
	c.SetReadLimit(8 << 20)
	t := e.T.(*testing.T)
	t.Cleanup(func() { _ = c.CloseNow() })
	w := &ws{t: t, c: c, frames: make(chan frame, 256), errc: make(chan error, 1)}
	// One background reader: a timed-out Read would close the connection,
	// so waits time out on the channel instead.
	go func() {
		for {
			_, b, err := c.Read(context.Background())
			if err != nil {
				w.errc <- err
				return
			}
			var f frame
			if err := json.Unmarshal(b, &f); err != nil {
				w.errc <- err
				return
			}
			w.frames <- f
		}
	}()
	return w
}

func (w *ws) send(op, id string, d any) {
	w.t.Helper()
	raw, _ := json.Marshal(d)
	b, _ := json.Marshal(frame{Op: op, ID: id, D: raw})
	if err := w.c.Write(context.Background(), websocket.MessageText, b); err != nil {
		w.t.Fatal(err)
	}
}

// until reads frames until one has op (or fails after 5 s).
func (w *ws) until(op string) frame {
	w.t.Helper()
	timeout := time.After(5 * time.Second)
	for {
		select {
		case f := <-w.frames:
			if f.Op == op {
				return f
			}
			if f.Op == "error" && op != "error" && !strings.Contains(string(f.D), "challenge.pool") {
				w.t.Fatalf("waiting for %s: error frame %s", op, f.D)
			}
		case err := <-w.errc:
			w.t.Fatalf("waiting for %s: %v", op, err)
		case <-timeout:
			w.t.Fatalf("waiting for %s: timeout", op)
		}
	}
}

// quiet asserts that no frame with op arrives within d.
func (w *ws) quiet(op string, d time.Duration) {
	w.t.Helper()
	timeout := time.After(d)
	for {
		select {
		case f := <-w.frames:
			if f.Op == op {
				w.t.Fatalf("unexpected %s frame: %s", op, f.D)
			}
		case err := <-w.errc:
			w.errc <- err
			return
		case <-timeout:
			return
		}
	}
}

type newMessage struct {
	ItemID          string          `json:"item_id"`
	MessageID       string          `json:"message_id"`
	ConversationID  string          `json:"conversation_id"`
	ConversationSeq int64           `json:"conversation_seq"`
	SenderDeviceID  string          `json:"sender_device_id"`
	SealedContent   string          `json:"sealed_content"`
	ContentHash     string          `json:"content_hash"`
	Assertion       json.RawMessage `json:"assertion"`
	AssertionID     string          `json:"assertion_id"`
	BavReceiptSig   string          `json:"bav_receipt_sig"`
	Capsule         json.RawMessage `json:"capsule"`
}

func (w *ws) message() newMessage {
	w.t.Helper()
	f := w.until("message.new")
	var m newMessage
	if err := json.Unmarshal(f.D, &m); err != nil {
		w.t.Fatal(err)
	}
	return m
}

func mustJSON(t *testing.T, raw []byte, v any) {
	t.Helper()
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatal(err)
	}
}
