package messaging_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"pulse/services/internal/stacktest"
	"pulse/simdriver"
)

// These tests drive the real pulse-client binary (crates/pulse-client)
// against the real stack: Go gateway + messaging service + Rust BAV.

func clientBin(t *testing.T) string {
	t.Helper()
	b := os.Getenv("PULSE_CLIENT_BIN")
	if b == "" {
		b = filepath.Join(simdriver.RepoRoot(), "target", "debug", "pulse-client")
	}
	if _, err := os.Stat(b); err != nil {
		if os.Getenv("PULSE_REQUIRE_CLIENT") == "1" {
			t.Fatalf("pulse-client not built at %s", b)
		}
		t.Skip("pulse-client not built; run make test-client-messaging")
	}
	return b
}

type cli struct {
	e   *env
	bin string
	a   *stacktest.Account
	db  string
}

func (e *env) cli(t *testing.T, a *stacktest.Account) *cli {
	return &cli{e: e, bin: clientBin(t), a: a, db: filepath.Join(t.TempDir(), "store.db")}
}

// run executes one pulse-client command; ok reports the exit status.
func (c *cli) run(args ...string) (map[string]any, bool) {
	c.e.T.Helper()
	full := append([]string{"--server", c.e.Srv.URL, "--device", c.a.Dev.State, "--token", c.a.AT, "--db", c.db}, args...)
	cmd := exec.Command(c.bin, full...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	var v map[string]any
	if jerr := json.Unmarshal(out, &v); jerr != nil {
		c.e.T.Fatalf("pulse-client %v: bad output %q (stderr %q, err %v)", args, out, stderr.String(), err)
	}
	return v, err == nil
}

func (c *cli) must(args ...string) map[string]any {
	c.e.T.Helper()
	v, ok := c.run(args...)
	if !ok {
		c.e.T.Fatalf("pulse-client %v failed: %v", args, v)
	}
	return v
}

func list(v map[string]any, key string) []map[string]any {
	raw, _ := v[key].([]any)
	out := make([]map[string]any, 0, len(raw))
	for _, x := range raw {
		m, _ := x.(map[string]any)
		out = append(out, m)
	}
	return out
}

func TestClientEndToEnd(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.FirstDevice("ios"), e.FirstDevice("android")
	e.publish(bob, 4)
	e.publish(alice, 4)
	conv := e.conversation(alice, bob)
	ac, bc := e.cli(t, alice), e.cli(t, bob)

	// A failed biometric prompt sends nothing.
	if v, ok := ac.run("send", "--conversation", conv, "--text", "nope"); ok {
		t.Fatalf("send without biometric succeeded: %v", v)
	}
	if n := e.Count(`SELECT count(*) FROM queued_messages`); n != 0 {
		t.Fatalf("queued after failed biometric: %d", n)
	}

	m1 := ac.must("send", "--conversation", conv, "--text", "hello bob", "--biometric-ok")
	m2 := ac.must("send", "--conversation", conv, "--text", "oops", "--biometric-ok")
	m3 := ac.must("send", "--conversation", conv, "--text", "third", "--biometric-ok")
	if m1["conversation_seq"].(float64) != 1 || m3["conversation_seq"].(float64) != 3 {
		t.Fatalf("unexpected seqs: %v %v", m1, m3)
	}
	// The server never sees plaintext (INV-29).
	if n := e.Count(`SELECT count(*) FROM queued_messages WHERE position($1::bytea IN sealed_content) > 0`, []byte("hello bob")); n != 0 {
		t.Fatal("plaintext stored on the server")
	}

	// Delete-for-everyone before delivery: the server drops the queued message.
	ac.must("delete", "--message", m2["message_id"].(string))
	if n := e.Count(`SELECT count(*) FROM queued_messages`); n != 2 {
		t.Fatalf("want 2 queued after delete, got %d", n)
	}

	// Bob verifies, stores, then acks: the queue empties.
	items := list(bc.must("sync"), "items")
	accepted := 0
	for _, it := range items {
		if it["outcome"] == "accepted" {
			accepted++
			if it["acked"] != true {
				t.Fatalf("accepted but not acked: %v", it)
			}
		}
		if it["outcome"] == "dropped" {
			t.Fatalf("unexpected drop: %v", it)
		}
	}
	if accepted != 2 {
		t.Fatalf("want 2 accepted, got %d: %v", accepted, items)
	}
	if n := e.Count(`SELECT count(*) FROM queued_messages`); n != 0 {
		t.Fatalf("queue not emptied by acks: %d", n)
	}

	entries := list(bc.must("timeline", "--conversation", conv), "entries")
	var texts, kinds []string
	for _, en := range entries {
		kinds = append(kinds, en["kind"].(string))
		texts = append(texts, en["text"].(string))
		if en["kind"] == "message" && en["badge"] != "Biometrically verified" {
			t.Fatalf("badge: %v", en)
		}
	}
	if strings.Join(kinds, ",") != "message,gap,message" {
		t.Fatalf("timeline kinds %v (%v)", kinds, entries)
	}
	if texts[0] != "hello bob" || texts[2] != "third" || !strings.Contains(texts[1], "1 message") ||
		!strings.Contains(texts[1], "not delivered") {
		t.Fatalf("timeline texts %v", texts)
	}

	// Bob replies on the established session; Alice verifies it.
	bc.must("send", "--conversation", conv, "--text", "hi alice", "--biometric-ok")
	got := list(ac.must("sync"), "items")
	if len(got) == 0 || got[len(got)-1]["outcome"] != "accepted" {
		t.Fatalf("alice sync: %v", got)
	}

	// Delete-for-everyone after delivery: Bob's copy becomes a tombstone.
	ac.must("delete", "--message", m1["message_id"].(string))
	applied := false
	for _, it := range list(bc.must("sync"), "items") {
		if it["outcome"] == "control" && it["applied"] == true {
			applied = true
		}
	}
	if !applied {
		t.Fatal("delete control not applied by bob")
	}
	entries = list(bc.must("timeline", "--conversation", conv), "entries")
	if entries[0]["kind"] != "deleted" {
		t.Fatalf("want deleted tombstone first, got %v", entries[0])
	}
	if len(list(bc.must("reports"), "reports")) != 0 {
		t.Fatal("unexpected security reports")
	}
}

// A server that tampers with queued content cannot get it rendered or
// acked: the client drops it, files a report, and the row stays queued.
func TestClientDropsServerTamperedContent(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.FirstDevice("ios"), e.FirstDevice("android")
	e.publish(bob, 4)
	conv := e.conversation(alice, bob)
	ac, bc := e.cli(t, alice), e.cli(t, bob)
	ac.must("send", "--conversation", conv, "--text", "original", "--biometric-ok")
	// A malicious operator bypasses the schema's own consistency trigger.
	if _, err := e.Pool.Exec(t.Context(), `BEGIN; SET LOCAL session_replication_role = replica; UPDATE queued_messages
		SET sealed_content = set_byte(sealed_content, 40, get_byte(sealed_content, 40) # 1),
		    content_hash = sha256(set_byte(sealed_content, 40, get_byte(sealed_content, 40) # 1)); COMMIT`); err != nil {
		t.Fatal(err)
	}
	items := list(bc.must("sync"), "items")
	if len(items) != 1 || items[0]["outcome"] != "dropped" {
		t.Fatalf("want one dropped item, got %v", items)
	}
	if n := len(list(bc.must("timeline", "--conversation", conv), "entries")); n != 0 {
		t.Fatalf("tampered message rendered (%d entries)", n)
	}
	if n := len(list(bc.must("reports"), "reports")); n != 1 {
		t.Fatalf("want 1 report, got %d", n)
	}
	if n := e.Count(`SELECT count(*) FROM message_pending`); n != 1 {
		t.Fatalf("dropped message was acked (pending=%d)", n)
	}
}

// The control endpoint grants nothing: non-members are refused and only
// the sender's own queued message can be dropped.
func TestControlEndpointAuthorization(t *testing.T) {
	e := newEnv(t)
	alice, bob, conv := e.pair()
	mallory := e.FirstDevice("android")
	m := e.seal(alice, conv, "keep me", bob)
	r := e.post(alice, body(t, conv, m, bob))
	e.Want(r, 201, "")
	msgID := r.Body["message_id"].(string)

	ctl := map[string]any{"control_id": "c-1", "drop_message_id": msgID, "recipient_envelopes": []any{}}
	e.Want(e.Do(mallory.Dev, "POST", "/v1/conversations/"+conv+"/control", ctl, mallory.AT), 403, "FORBIDDEN_TARGET")
	// Bob is a member but not the sender: nothing is dropped.
	rb := e.Do(bob.Dev, "POST", "/v1/conversations/"+conv+"/control", ctl, bob.AT)
	e.Want(rb, 200, "")
	if rb.Body["dropped"] != false || e.Count(`SELECT count(*) FROM queued_messages`) != 1 {
		t.Fatalf("non-sender dropped a queued message: %v", rb.Body)
	}
	ra := e.Do(alice.Dev, "POST", "/v1/conversations/"+conv+"/control", ctl, alice.AT)
	e.Want(ra, 200, "")
	if ra.Body["dropped"] != true || e.Count(`SELECT count(*) FROM queued_messages`) != 0 {
		t.Fatalf("sender could not drop own queued message: %v", ra.Body)
	}
}
