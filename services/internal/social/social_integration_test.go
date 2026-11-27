package social_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"pulse/services/internal/social"
	"pulse/services/internal/stacktest"
	"pulse/simdriver"
)

type env struct{ *stacktest.Stack }

func newEnv(t *testing.T) *env { return &env{stacktest.New(t, stacktest.Options{})} }

// createPost posts text to a's own timeline with a fresh POST_CREATE
// assertion and returns the post id.
func (e *env) createPost(a *stacktest.Account, text, audience string) string {
	e.T.Helper()
	r := e.postTo(a, a.UserID, "timeline", text, audience)
	e.Want(r, 201, "")
	return r.Body["post_id"].(string)
}

func (e *env) postTo(a *stacktest.Account, container, ttype, text, audience string) stacktest.Resp {
	e.T.Helper()
	h := hv(social.PostCreateHash(text, nil, audience))
	ch := e.MustChallenge(a, "POST_CREATE")
	env := e.Sign(a, ch, "POST_CREATE", simdriver.Target{Type: ttype, ID: container}, h)
	return e.Do(a.Dev, "POST", "/v1/posts", map[string]any{"container_id": container, "text": text,
		"audience": audience, "action_assertion": env}, a.AT)
}

// hv unwraps a content-hash helper result; the inputs are test constants.
func hv(h string, _ []byte, err error) string {
	if err != nil {
		panic(err)
	}
	return h
}

func (e *env) comment(a *stacktest.Account, postID string, parent *string, text string) stacktest.Resp {
	e.T.Helper()
	h := hv(social.CommentHash(text, nil))
	target := simdriver.Target{Type: "post", ID: postID}
	if parent != nil {
		target = simdriver.Target{Type: "comment", ID: *parent}
	}
	ch := e.MustChallenge(a, "COMMENT_CREATE")
	env := e.Sign(a, ch, "COMMENT_CREATE", target, h)
	body := map[string]any{"post_id": postID, "text": text, "action_assertion": env}
	if parent != nil {
		body["parent_comment_id"] = *parent
	}
	return e.Do(a.Dev, "POST", "/v1/comments", body, a.AT)
}

func (e *env) editEnvelope(a *stacktest.Account, postID, text string, base int) json.RawMessage {
	e.T.Helper()
	h := hv(social.PostEditHash(text, nil, "PUBLIC", base))
	ch := e.MustChallenge(a, "POST_EDIT")
	return e.Sign(a, ch, "POST_EDIT", simdriver.Target{Type: "post", ID: postID}, h)
}

func TestPostEditCommentLifecycle(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.FirstDevice("android"), e.FirstDevice("ios")

	pid := e.createPost(alice, "hello world", "PUBLIC")
	if n := e.Count(`SELECT count(*) FROM posts p JOIN action_assertions a ON a.assertion_id = p.assertion_id
		WHERE a.action_type = 'POST_CREATE'`); n != 1 {
		t.Fatalf("post with POST_CREATE assertion: %d", n)
	}

	// Edit twice; each revision carries its own assertion.
	for i, text := range []string{"hello edited", "hello again"} {
		env := e.editEnvelope(alice, pid, text, i+1)
		r := e.Do(alice.Dev, "PATCH", "/v1/posts/"+pid, map[string]any{"base_version": i + 1, "text": text,
			"audience": "PUBLIC", "action_assertion": env}, alice.AT)
		e.Want(r, 200, "")
		if v, _ := r.Body["version"].(float64); int(v) != i+2 {
			t.Fatalf("version after edit %d: %v", i, r.Body["version"])
		}
	}
	if n := e.Count(`SELECT count(DISTINCT assertion_id) FROM post_revisions`); n != 3 {
		t.Fatalf("distinct revision assertions: %d", n)
	}
	if n := e.Count(`SELECT count(*) FROM post_revisions r JOIN action_assertions a ON a.assertion_id = r.assertion_id
		WHERE a.action_type = 'POST_EDIT'`); n != 2 {
		t.Fatalf("POST_EDIT revisions: %d", n)
	}
	g := e.Do(bob.Dev, "GET", "/v1/posts/"+pid, nil, bob.AT)
	e.Want(g, 200, "")
	if g.Body["text"] != "hello again" {
		t.Fatalf("post body: %s", g.Raw)
	}
	rv := e.Do(bob.Dev, "GET", "/v1/posts/"+pid+"/revisions", nil, bob.AT)
	e.Want(rv, 200, "")
	if revs, _ := rv.Body["revisions"].([]any); len(revs) != 3 {
		t.Fatalf("revisions: %s", rv.Raw)
	}

	// Comment and one-level reply from bob.
	c := e.comment(bob, pid, nil, "nice")
	e.Want(c, 201, "")
	cid := c.Body["comment_id"].(string)
	rep := e.comment(alice, pid, &cid, "thanks")
	e.Want(rep, 201, "")
	rid := rep.Body["comment_id"].(string)
	// A reply to a reply is rejected.
	e.Want(e.comment(bob, pid, &rid, "deeper"), 422, "REPLY_DEPTH_EXCEEDED")
	if n := e.Count(`SELECT count(*) FROM comments`); n != 2 {
		t.Fatalf("comments: %d", n)
	}
	cl := e.Do(alice.Dev, "GET", "/v1/posts/"+pid+"/comments", nil, alice.AT)
	e.Want(cl, 200, "")
	if cs, _ := cl.Body["comments"].([]any); len(cs) != 2 {
		t.Fatalf("comment list: %s", cl.Raw)
	}
}

func TestTamperedBodyAndWrongActionType(t *testing.T) {
	e := newEnv(t)
	alice := e.FirstDevice("android")

	// Body altered after signing.
	h := hv(social.PostCreateHash("signed text", nil, "PUBLIC"))
	ch := e.MustChallenge(alice, "POST_CREATE")
	env := e.Sign(alice, ch, "POST_CREATE", simdriver.Target{Type: "timeline", ID: alice.UserID}, h)
	r := e.Do(alice.Dev, "POST", "/v1/posts", map[string]any{"container_id": alice.UserID,
		"text": "altered text", "audience": "PUBLIC", "action_assertion": env}, alice.AT)
	e.Want(r, 422, "ASSERTION_PAYLOAD_MISMATCH")
	// Audience altered after signing is also a mismatch.
	ch = e.MustChallenge(alice, "POST_CREATE")
	env = e.Sign(alice, ch, "POST_CREATE", simdriver.Target{Type: "timeline", ID: alice.UserID}, h)
	r = e.Do(alice.Dev, "POST", "/v1/posts", map[string]any{"container_id": alice.UserID,
		"text": "signed text", "audience": "FRIENDS", "action_assertion": env}, alice.AT)
	e.Want(r, 422, "ASSERTION_PAYLOAD_MISMATCH")

	pid := e.createPost(alice, "real", "PUBLIC")

	// A POST_CREATE assertion presented to the comment endpoint.
	chc := hv(social.CommentHash("hi", nil))
	for _, chType := range []string{"POST_CREATE", "COMMENT_CREATE"} {
		ch = e.MustChallenge(alice, chType)
		env = e.Sign(alice, ch, "POST_CREATE", simdriver.Target{Type: "timeline", ID: alice.UserID}, chc)
		r = e.Do(alice.Dev, "POST", "/v1/comments", map[string]any{"post_id": pid, "text": "hi",
			"action_assertion": env}, alice.AT)
		e.Want(r, 403, "ASSERTION_ACTION_MISMATCH")
	}
	// Comment target swapped to another post after signing.
	other := e.createPost(alice, "other", "PUBLIC")
	ch = e.MustChallenge(alice, "COMMENT_CREATE")
	env = e.Sign(alice, ch, "COMMENT_CREATE", simdriver.Target{Type: "post", ID: other}, chc)
	r = e.Do(alice.Dev, "POST", "/v1/comments", map[string]any{"post_id": pid, "text": "hi",
		"action_assertion": env}, alice.AT)
	e.Want(r, 422, "ASSERTION_PAYLOAD_MISMATCH")

	if n := e.Count(`SELECT count(*) FROM comments`); n != 0 {
		t.Fatalf("comments written: %d", n)
	}
	if n := e.Count(`SELECT count(*) FROM posts`); n != 2 {
		t.Fatalf("posts written: %d", n)
	}
}

func TestStaleBaseVersionConsumesChallenge(t *testing.T) {
	e := newEnv(t)
	alice := e.FirstDevice("android")
	pid := e.createPost(alice, "v1", "PUBLIC")

	// Two edits signed against base_version 1; the first wins.
	first := e.editEnvelope(alice, pid, "v2", 1)
	stale := e.editEnvelope(alice, pid, "v2b", 1)
	e.Want(e.Do(alice.Dev, "PATCH", "/v1/posts/"+pid, map[string]any{"base_version": 1, "text": "v2",
		"audience": "PUBLIC", "action_assertion": first}, alice.AT), 200, "")
	body := map[string]any{"base_version": 1, "text": "v2b", "audience": "PUBLIC", "action_assertion": stale}
	r := e.Do(alice.Dev, "PATCH", "/v1/posts/"+pid, body, alice.AT)
	e.Want(r, 409, "VERSION_CONFLICT")
	if r.Body["challenge_consumed"] != true {
		t.Fatalf("challenge_consumed missing: %s", r.Raw)
	}
	// Resubmitting the same envelope cannot succeed: the challenge is burned.
	r = e.Do(alice.Dev, "PATCH", "/v1/posts/"+pid, body, alice.AT)
	if r.Status == 200 {
		t.Fatalf("replayed stale edit accepted: %s", r.Raw)
	}
	if n := e.Count(`SELECT count(*) FROM post_revisions`); n != 2 {
		t.Fatalf("revisions: %d", n)
	}
	// Only the author can edit.
	bob := e.FirstDevice("ios")
	env := e.editEnvelope(bob, pid, "hijack", 2)
	e.Want(e.Do(bob.Dev, "PATCH", "/v1/posts/"+pid, map[string]any{"base_version": 2, "text": "hijack",
		"audience": "PUBLIC", "action_assertion": env}, bob.AT), 403, "FORBIDDEN_TARGET")
}

func TestBlockedAndNonMemberForbidden(t *testing.T) {
	e := newEnv(t)
	alice, bob, carol := e.FirstDevice("android"), e.FirstDevice("ios"), e.FirstDevice("android")
	pid := e.createPost(alice, "public post", "PUBLIC")

	e.Want(e.Do(alice.Dev, "POST", "/v1/blocks", map[string]any{"user_id": bob.UserID}, alice.AT), 200, "")
	e.Want(e.comment(bob, pid, nil, "hey"), 403, "FORBIDDEN_TARGET")
	// The blocked user no longer sees the post.
	e.Want(e.Do(bob.Dev, "GET", "/v1/posts/"+pid, nil, bob.AT), 404, "")

	// Posting to someone else's timeline is forbidden.
	e.Want(e.postTo(carol, alice.UserID, "timeline", "graffiti", "PUBLIC"), 403, "FORBIDDEN_TARGET")

	// A non-member cannot post to a group.
	g := e.Do(alice.Dev, "POST", "/v1/groups", map[string]any{"name": "Climbers"}, alice.AT)
	e.Want(g, 201, "")
	gid := g.Body["id"].(string)
	e.Want(e.postTo(carol, gid, "group", "let me in", "GROUP"), 403, "FORBIDDEN_TARGET")
	e.Want(e.postTo(alice, gid, "group", "welcome", "GROUP"), 201, "")
	// Group posts are invisible to non-members.
	gp := e.Do(carol.Dev, "GET", "/v1/groups/"+gid+"/posts", nil, carol.AT)
	if gp.Status == 200 {
		if ps, _ := gp.Body["posts"].([]any); len(ps) != 0 {
			t.Fatalf("non-member sees group posts: %s", gp.Raw)
		}
	}
	// FRIENDS posts require friendship.
	fp := e.createPost(alice, "friends only", "FRIENDS")
	e.Want(e.comment(carol, fp, nil, "?"), 404, "")
	e.Want(e.Do(carol.Dev, "POST", "/v1/friends/requests", map[string]any{"user_id": alice.UserID}, carol.AT), 200, "")
	e.Want(e.Do(alice.Dev, "POST", "/v1/friends/requests/"+carol.UserID+"/accept", nil, alice.AT), 200, "")
	e.Want(e.comment(carol, fp, nil, "yay"), 201, "")
}

func TestSoftDeleteRestoreAndSessionOnlyWrite(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.FirstDevice("android"), e.FirstDevice("ios")
	pid := e.createPost(alice, "ephemeral", "PUBLIC")

	// Session-only write attempts are refused at the gateway.
	e.Want(e.Do(alice.Dev, "POST", "/v1/posts", map[string]any{"container_id": alice.UserID, "text": "x",
		"audience": "PUBLIC"}, alice.AT), 428, "ASSERTION_REQUIRED")
	e.Want(e.Do(alice.Dev, "PATCH", "/v1/posts/"+pid, map[string]any{"base_version": 1, "text": "x",
		"audience": "PUBLIC"}, alice.AT), 428, "ASSERTION_REQUIRED")
	e.Want(e.Do(bob.Dev, "POST", "/v1/comments", map[string]any{"post_id": pid, "text": "x"}, bob.AT), 428, "ASSERTION_REQUIRED")

	// Only the author can delete.
	if r := e.Do(bob.Dev, "DELETE", "/v1/posts/"+pid, nil, bob.AT); r.Status < 400 {
		t.Fatalf("non-author delete: %d %s", r.Status, r.Raw)
	}
	e.Want(e.Do(alice.Dev, "DELETE", "/v1/posts/"+pid, nil, alice.AT), 200, "")
	e.Want(e.Do(bob.Dev, "GET", "/v1/posts/"+pid, nil, bob.AT), 404, "")
	e.Want(e.Do(alice.Dev, "POST", "/v1/posts/"+pid+"/restore", nil, alice.AT), 200, "")
	e.Want(e.Do(bob.Dev, "GET", "/v1/posts/"+pid, nil, bob.AT), 200, "")

	// Comment delete and restore.
	c := e.comment(bob, pid, nil, "temp")
	e.Want(c, 201, "")
	cid := c.Body["comment_id"].(string)
	e.Want(e.Do(bob.Dev, "DELETE", "/v1/comments/"+cid, nil, bob.AT), 200, "")
	e.Want(e.Do(bob.Dev, "POST", "/v1/comments/"+cid+"/restore", nil, bob.AT), 200, "")

	// Past the 30-day window, restore is refused.
	e.Want(e.Do(alice.Dev, "DELETE", "/v1/posts/"+pid, nil, alice.AT), 200, "")
	// (Back-date the deletion rather than advancing the clock, which would
	// expire the 15-minute access token.)
	if _, err := e.Pool.Exec(context.Background(), `UPDATE posts SET deleted_at = deleted_at - $1::interval
		WHERE id = (SELECT id FROM posts ORDER BY created_at LIMIT 1)`,
		(social.RestoreWindow + time.Hour).String()); err != nil {
		t.Fatal(err)
	}
	e.Want(e.Do(alice.Dev, "POST", "/v1/posts/"+pid+"/restore", nil, alice.AT), 410, "RESTORE_EXPIRED")
}
