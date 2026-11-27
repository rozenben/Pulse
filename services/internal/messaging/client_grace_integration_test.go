package messaging_test

import (
	"context"
	"strings"
	"testing"
)

// The real pulse-client binary drives quick send over the real WebSocket
// gateway and the Rust BAV: the first message prompts and anchors, the
// follow-ups go out as grace, and the recipient renders them linked to the
// anchor and never with the verified shield. "Require verification" then
// stops the sender from getting grants for that chat.
func TestClientQuickSendGraceEndToEnd(t *testing.T) {
	g := newGrace(t)
	ac, bc := g.cli(t, g.alice), g.cli(t, g.bob)

	out := ac.must("quick-send", "--conversation", g.conv,
		"--text", "one", "--text", "two", "--text", "three", "--biometric-ok")
	sends := list(out, "sends")
	if len(sends) != 3 {
		t.Fatalf("sends: %v", out)
	}
	if sends[0]["mode"] != "verified" || sends[0]["anchored"] != true {
		t.Fatalf("first send should anchor: %v", sends[0])
	}
	for i, s := range sends[1:] {
		if s["mode"] != "grace" || s["grace_index"].(float64) != float64(i+1) {
			t.Fatalf("send %d should be grace #%d: %v", i+1, i+1, s)
		}
	}
	if n := g.Count(`SELECT count(*) FROM message_assertions WHERE grace_index IS NOT NULL`); n != 2 {
		t.Fatalf("want 2 grace assertion rows, got %d", n)
	}
	// Leaving the chat sent grace.end: no chain state is left.
	if n := g.RDB.Exists(context.Background(), "grace:"+g.alice.CredentialID).Val(); n != 0 {
		t.Fatal("grace chain state left after leave_chat")
	}

	items := list(bc.must("sync"), "items")
	for _, it := range items {
		if it["outcome"] != "accepted" {
			t.Fatalf("bob sync: %v", items)
		}
	}
	entries := list(bc.must("timeline", "--conversation", g.conv), "entries")
	if len(entries) != 3 {
		t.Fatalf("timeline: %v", entries)
	}
	anchorID := entries[0]["message_id"]
	if entries[0]["badge"] != "Biometrically verified" || entries[0]["text"] != "one" {
		t.Fatalf("anchor entry: %v", entries[0])
	}
	for _, en := range entries[1:] {
		badge, _ := en["badge"].(string)
		if badge == "Biometrically verified" || !strings.HasPrefix(badge, "Grace") {
			t.Fatalf("grace entry badge: %v", en)
		}
		link, _ := en["grace"].(map[string]any)
		if link == nil || link["anchor_message_id"] != anchorID {
			t.Fatalf("grace entry not linked to the anchor: %v", en)
		}
	}
	if len(list(bc.must("reports"), "reports")) != 0 {
		t.Fatal("unexpected security reports")
	}

	// Bob requires verification for this chat: alice gets no grant, and
	// every message needs the biometric.
	bc.must("require-verification", "--conversation", g.conv, "--biometric-ok")
	out = ac.must("quick-send", "--conversation", g.conv, "--text", "four", "--text", "five", "--biometric-ok")
	for _, s := range list(out, "sends") {
		if s["mode"] != "verified" || s["anchored"] != false {
			t.Fatalf("after require-verification: %v", s)
		}
	}
	// Without the biometric nothing goes out.
	if v, ok := ac.run("quick-send", "--conversation", g.conv, "--text", "six"); ok {
		t.Fatalf("quick send without biometric succeeded: %v", v)
	}
}
