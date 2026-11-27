package social_test

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"pulse/services/internal/social"
	"pulse/simdriver"
)

// literalHash hashes a hand-written JCS string, independent of the server's
// hash helpers, so a regression that drops a field from the hash input fails.
func literalHash(jcs string) string {
	h := sha256.Sum256([]byte(jcs))
	return "sha256:" + hex.EncodeToString(h[:])
}

func editJCS(text, audience string, base int) string {
	return fmt.Sprintf(`{"audience":%q,"base_version":%d,"media":[],"text":%q}`, audience, base, text)
}

func commentJCS(text string) string { return fmt.Sprintf(`{"media":[],"text":%q}`, text) }

func TestContentHashKnownAnswers(t *testing.T) {
	if got := hv(social.PostEditHash("abc", nil, "PUBLIC", 3)); got != literalHash(editJCS("abc", "PUBLIC", 3)) {
		t.Fatalf("PostEditHash diverges from literal JCS: %s", got)
	}
	if got := hv(social.CommentHash("abc", nil)); got != literalHash(commentJCS("abc")) {
		t.Fatalf("CommentHash diverges from literal JCS: %s", got)
	}
	if got := hv(social.PostCreateHash("abc", nil, "FRIENDS")); got != literalHash(`{"audience":"FRIENDS","media":[],"text":"abc"}`) {
		t.Fatalf("PostCreateHash diverges from literal JCS: %s", got)
	}
}

func TestTamperedEditAndComment(t *testing.T) {
	e := newEnv(t)
	alice := e.FirstDevice("android")
	pidA := e.createPost(alice, "post A", "PUBLIC")
	pidB := e.createPost(alice, "post B", "PUBLIC")

	sign := func(pid, text string, base int) any {
		ch := e.MustChallenge(alice, "POST_EDIT")
		return e.Sign(alice, ch, "POST_EDIT", simdriver.Target{Type: "post", ID: pid},
			literalHash(editJCS(text, "PUBLIC", base)))
	}
	cases := []struct {
		name, path, text string
		base             int
		env              any
	}{
		{"edit text altered", pidA, "altered", 1, sign(pidA, "signed", 1)},
		{"base_version altered", pidA, "signed", 1, sign(pidA, "signed", 2)},
		{"envelope for A sent to B", pidB, "signed", 1, sign(pidA, "signed", 1)},
	}
	for _, c := range cases {
		r := e.Do(alice.Dev, "PATCH", "/v1/posts/"+c.path, map[string]any{"base_version": c.base, "text": c.text,
			"audience": "PUBLIC", "action_assertion": c.env}, alice.AT)
		if r.Status != 422 || !strings.Contains(string(r.Raw), "ASSERTION_PAYLOAD_MISMATCH") {
			t.Fatalf("%s: want 422 ASSERTION_PAYLOAD_MISMATCH, got %d %s", c.name, r.Status, r.Raw)
		}
	}
	if n := e.Count(`SELECT count(*) FROM post_revisions`); n != 2 {
		t.Fatalf("revisions written by tampered edits: %d", n)
	}

	// Comment text altered after signing.
	ch := e.MustChallenge(alice, "COMMENT_CREATE")
	env := e.Sign(alice, ch, "COMMENT_CREATE", simdriver.Target{Type: "post", ID: pidA}, literalHash(commentJCS("signed")))
	r := e.Do(alice.Dev, "POST", "/v1/comments", map[string]any{"post_id": pidA, "text": "altered",
		"action_assertion": env}, alice.AT)
	e.Want(r, 422, "ASSERTION_PAYLOAD_MISMATCH")
	if n := e.Count(`SELECT count(*) FROM comments`); n != 0 {
		t.Fatalf("comment written: %d", n)
	}

	// Sanity: the untampered literal-hash edit succeeds.
	r = e.Do(alice.Dev, "PATCH", "/v1/posts/"+pidA, map[string]any{"base_version": 1, "text": "signed",
		"audience": "PUBLIC", "action_assertion": sign(pidA, "signed", 1)}, alice.AT)
	e.Want(r, 200, "")
}

func TestRevisionHistoryRespectsPerRevisionAudience(t *testing.T) {
	e := newEnv(t)
	alice, stranger := e.FirstDevice("android"), e.FirstDevice("ios")
	pid := e.createPost(alice, "secret first draft", "ONLY_ME")
	ch := e.MustChallenge(alice, "POST_EDIT")
	env := e.Sign(alice, ch, "POST_EDIT", simdriver.Target{Type: "post", ID: pid},
		literalHash(editJCS("public now", "PUBLIC", 1)))
	e.Want(e.Do(alice.Dev, "PATCH", "/v1/posts/"+pid, map[string]any{"base_version": 1, "text": "public now",
		"audience": "PUBLIC", "action_assertion": env}, alice.AT), 200, "")

	r := e.Do(stranger.Dev, "GET", "/v1/posts/"+pid+"/revisions", nil, stranger.AT)
	e.Want(r, 200, "")
	if strings.Contains(string(r.Raw), "secret first draft") {
		t.Fatalf("restricted revision leaked: %s", r.Raw)
	}
	if !strings.Contains(string(r.Raw), "public now") {
		t.Fatalf("public revision missing: %s", r.Raw)
	}
	r = e.Do(alice.Dev, "GET", "/v1/posts/"+pid+"/revisions", nil, alice.AT)
	if !strings.Contains(string(r.Raw), "secret first draft") {
		t.Fatalf("author must see all revisions: %s", r.Raw)
	}
}
