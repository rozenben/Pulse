package social_test

import (
	"context"
	"encoding/json"
	"testing"

	"pulse/services/internal/ids"
	"pulse/services/internal/social"
	"pulse/services/internal/stacktest"
	"pulse/simdriver"
)

func strp(s string) *string { return &s }

// age makes a's account older than the new-account period.
func (e *env) age(a *stacktest.Account) {
	e.T.Helper()
	u, err := ids.ParseKind(a.UserID, ids.User)
	if err != nil {
		e.T.Fatal(err)
	}
	if _, err := e.Pool.Exec(context.Background(),
		`UPDATE users SET created_at = created_at - interval '8 days' WHERE id = $1`, u); err != nil {
		e.T.Fatal(err)
	}
}

func targetType(id string) string {
	if len(id) > 4 && id[:4] == "cmt_" {
		return "comment"
	}
	return "post"
}

func (e *env) react(a *stacktest.Account, target string, reaction *string) stacktest.Resp {
	e.T.Helper()
	h := hv(social.ReactionHash(reaction))
	ch := e.MustChallenge(a, "REACTION_SET")
	env := e.Sign(a, ch, "REACTION_SET", simdriver.Target{Type: targetType(target), ID: target}, h)
	return e.Do(a.Dev, "POST", "/v1/reactions", map[string]any{"target_id": target, "reaction": reaction,
		"action_assertion": env}, a.AT)
}

type rItem struct {
	target   string
	reaction *string
}

// signBatch signs items under one prompt and returns (envelope, body items).
func (e *env) signBatch(a *stacktest.Account, items []rItem) (map[string]any, []map[string]any) {
	e.T.Helper()
	ch := e.MustChallenge(a, "REACTION_SET")
	var acts []simdriver.BatchItem
	var body []map[string]any
	for _, it := range items {
		acts = append(acts, simdriver.BatchItem{ActionType: "REACTION_SET",
			Target:      simdriver.Target{Type: targetType(it.target), ID: it.target},
			ContentHash: hv(social.ReactionHash(it.reaction))})
		body = append(body, map[string]any{"target_id": it.target, "reaction": it.reaction})
	}
	a.Dev.NowMs = e.Clk.Now().UnixMilli()
	sa, err := a.Dev.SignBatch(simdriver.BatchRequest{Actions: acts, ChallengeID: ch.ChallengeID,
		Challenge: ch.Challenge}, true)
	if err != nil {
		e.T.Fatal(err)
	}
	raw, _ := json.Marshal(sa.Envelope)
	var env map[string]any
	if err := json.Unmarshal(raw, &env); err != nil {
		e.T.Fatal(err)
	}
	return env, body
}

func (e *env) batch(a *stacktest.Account, env map[string]any, body []map[string]any) stacktest.Resp {
	e.T.Helper()
	return e.Do(a.Dev, "POST", "/v1/reactions/batch", map[string]any{"items": body, "action_assertion": env}, a.AT)
}

func (e *env) counts(a *stacktest.Account, target string) map[string]any {
	e.T.Helper()
	r := e.Do(a.Dev, "GET", "/v1/reactions?target_id="+target, nil, a.AT)
	e.Want(r, 200, "")
	return r.Body
}

func TestReactionSetChangeRemove(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.FirstDevice("android"), e.FirstDevice("ios")
	pid := e.createPost(alice, "react to me", "PUBLIC")

	// No assertion: 428 at the edge, nothing written.
	e.Want(e.Do(bob.Dev, "POST", "/v1/reactions", map[string]any{"target_id": pid, "reaction": "LIKE"}, bob.AT),
		428, "ASSERTION_REQUIRED")

	r := e.react(bob, pid, strp("LIKE"))
	e.Want(r, 200, "")
	if r.Body["previous_reaction"] != nil || r.Body["assertion_id"] == nil || r.Body["next_challenge"] == nil {
		t.Fatalf("set response: %s", r.Raw)
	}
	if c := e.counts(alice, pid); c["counts"].(map[string]any)["LIKE"] != float64(1) || c["total"] != float64(1) {
		t.Fatalf("counts after LIKE: %v", c)
	}
	r = e.react(bob, pid, strp("LOVE"))
	e.Want(r, 200, "")
	if r.Body["previous_reaction"] != "LIKE" {
		t.Fatalf("change response: %s", r.Raw)
	}
	c := e.counts(bob, pid)
	if cs := c["counts"].(map[string]any); cs["LOVE"] != float64(1) || cs["LIKE"] != nil || c["my_reaction"] != "LOVE" {
		t.Fatalf("counts after change: %v", c)
	}
	r = e.react(bob, pid, nil)
	e.Want(r, 200, "")
	if r.Body["previous_reaction"] != "LOVE" || r.Body["reaction"] != nil {
		t.Fatalf("remove response: %s", r.Raw)
	}
	if c := e.counts(bob, pid); c["total"] != float64(0) || c["my_reaction"] != nil {
		t.Fatalf("counts after removal: %v", c)
	}
	// One row per user per target, now NONE; three distinct assertions.
	if n := e.Count(`SELECT count(*) FROM reactions WHERE reaction = 'NONE'`); n != 1 {
		t.Fatalf("reaction rows: %d", n)
	}
	if n := e.Count(`SELECT count(*) FROM action_assertions WHERE action_type = 'REACTION_SET'`); n != 3 {
		t.Fatalf("REACTION_SET assertions: %d", n)
	}
	// "NONE" is not the wire form of removal (D-8); unknown values refused.
	for _, bad := range []string{"NONE", "MEH"} {
		e.Want(e.react(bob, pid, strp(bad)), 400, "BAD_REQUEST")
	}
	// The signed reaction value must match the body.
	h := hv(social.ReactionHash(strp("LIKE")))
	ch := e.MustChallenge(bob, "REACTION_SET")
	env := e.Sign(bob, ch, "REACTION_SET", simdriver.Target{Type: "post", ID: pid}, h)
	e.Want(e.Do(bob.Dev, "POST", "/v1/reactions", map[string]any{"target_id": pid, "reaction": "ANGRY",
		"action_assertion": env}, bob.AT), 422, "ASSERTION_PAYLOAD_MISMATCH")
	// A COMMENT_CREATE assertion is not a REACTION_SET.
	ch = e.MustChallenge(bob, "REACTION_SET")
	env = e.Sign(bob, ch, "COMMENT_CREATE", simdriver.Target{Type: "post", ID: pid}, h)
	e.Want(e.Do(bob.Dev, "POST", "/v1/reactions", map[string]any{"target_id": pid, "reaction": "LIKE",
		"action_assertion": env}, bob.AT), 403, "ASSERTION_ACTION_MISMATCH")

	// Replaying an accepted envelope returns the original result, no change.
	ch = e.MustChallenge(bob, "REACTION_SET")
	env = e.Sign(bob, ch, "REACTION_SET", simdriver.Target{Type: "post", ID: pid}, h)
	body := map[string]any{"target_id": pid, "reaction": "LIKE", "action_assertion": env}
	e.Want(e.Do(bob.Dev, "POST", "/v1/reactions", body, bob.AT), 200, "")
	rp := e.Do(bob.Dev, "POST", "/v1/reactions", body, bob.AT)
	e.Want(rp, 200, "")
	if rp.Body["replayed"] != true {
		t.Fatalf("replay: %s", rp.Raw)
	}
	if c := e.counts(alice, pid); c["total"] != float64(1) {
		t.Fatalf("counts after replay: %v", c)
	}

	// Reactions on comments work the same way; a block forbids reacting.
	cm := e.comment(alice, pid, nil, "a comment")
	e.Want(cm, 201, "")
	cid := cm.Body["comment_id"].(string)
	e.Want(e.react(bob, cid, strp("HAHA")), 200, "")
	e.Want(e.Do(alice.Dev, "POST", "/v1/blocks", map[string]any{"user_id": bob.UserID}, alice.AT), 200, "")
	e.Want(e.react(bob, cid, strp("SAD")), 403, "FORBIDDEN_TARGET")

	// Notifications: alice heard about bob's reactions (ids only).
	e.Pump()
	got := e.NotifyMem.For(alice.UserID)
	if len(got) < 2 {
		t.Fatalf("notifications to alice: %+v", got)
	}
	for _, m := range got {
		if m.Kind != "social.reaction" && m.Kind != "social.comment" {
			t.Fatalf("unexpected notification %+v", m)
		}
	}
	if len(e.NotifyMem.For(bob.UserID)) != 0 {
		t.Fatal("actor was notified of their own reaction")
	}
	if n := e.Count(`SELECT count(*) FROM dev_outbox WHERE kind = 'social.reaction' AND recipient = $1`, alice.UserID); n < 2 {
		t.Fatalf("dev outbox reaction notifications: %d", n)
	}
}

func TestReactionRowRequiresAssertion(t *testing.T) {
	e := newEnv(t)
	alice := e.FirstDevice("android")
	pid := e.createPost(alice, "x", "PUBLIC")
	u, _ := ids.ParseKind(alice.UserID, ids.User)
	p, _ := ids.ParseKind(pid, ids.Post)
	_, err := e.Pool.Exec(context.Background(), `INSERT INTO reactions (target_type, target_id, user_id, reaction,
		target_ref, content_hash, assertion_id, batch_index, updated_at)
		VALUES ('POST', $1, $2, 'LIKE', $3, decode(repeat('00', 32), 'hex'), $4, 0, now())`,
		p, u, pid, ids.NewV7(e.Clk.Now()))
	if err == nil {
		t.Fatal("reaction row without a verified assertion was accepted")
	}
	// The POST_CREATE assertion of the post is not a REACTION_SET either.
	_, err = e.Pool.Exec(context.Background(), `INSERT INTO reactions (target_type, target_id, user_id, reaction,
		target_ref, content_hash, assertion_id, batch_index, updated_at)
		SELECT 'POST', p.id, p.author_id, 'LIKE', $2, p.content_hash, p.assertion_id, 0, now() FROM posts p WHERE p.id = $1`,
		p, pid)
	if err == nil {
		t.Fatal("reaction row reusing a POST_CREATE assertion was accepted")
	}
}
