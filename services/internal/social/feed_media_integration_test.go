package social_test

import (
	"context"
	"encoding/base64"
	"testing"
	"time"

	"pulse/services/internal/ids"
	"pulse/services/internal/media"
	"pulse/services/internal/stacktest"
)

func (e *env) feedIDs(a *stacktest.Account) map[string]bool {
	e.T.Helper()
	e.Pump()
	r := e.Do(a.Dev, "GET", "/v1/feed?limit=50", nil, a.AT)
	e.Want(r, 200, "")
	out := map[string]bool{}
	for _, p := range r.Body["posts"].([]any) {
		out[p.(map[string]any)["post_id"].(string)] = true
	}
	return out
}

func TestFeedFriendsAndBlocks(t *testing.T) {
	e := newEnv(t)
	alice, bob, carol, dave := e.FirstDevice("android"), e.FirstDevice("ios"), e.FirstDevice("android"), e.FirstDevice("ios")
	friends := func(a, b *stacktest.Account) {
		e.Want(e.Do(a.Dev, "POST", "/v1/friends/requests", map[string]any{"user_id": b.UserID}, a.AT), 200, "")
		e.Want(e.Do(b.Dev, "POST", "/v1/friends/requests/"+a.UserID+"/accept", nil, b.AT), 200, "")
	}
	friends(alice, bob)
	friends(alice, carol)

	// Unauthenticated feed reads are refused.
	e.Want(e.Do(nil, "GET", "/v1/feed", nil, ""), 401, "SESSION_INVALID")

	bobPost := e.createPost(bob, "bob says hi", "FRIENDS")
	carolBefore := e.createPost(carol, "carol before the block", "FRIENDS")
	davePost := e.createPost(dave, "dave, a stranger", "FRIENDS")
	got := e.feedIDs(alice)
	if !got[bobPost] || !got[carolBefore] {
		t.Fatalf("friends' posts missing from feed: %v", got)
	}
	if got[davePost] {
		t.Fatal("a non-friend's FRIENDS post reached the feed")
	}
	if e.feedIDs(dave)[bobPost] {
		t.Fatal("bob's FRIENDS post reached a non-friend's feed")
	}

	// Alice blocks carol: carol's earlier post leaves the feed, later ones never enter.
	e.Want(e.Do(alice.Dev, "POST", "/v1/blocks", map[string]any{"user_id": carol.UserID}, alice.AT), 200, "")
	carolAfter := e.createPost(carol, "carol after the block", "FRIENDS")
	got = e.feedIDs(alice)
	if got[carolBefore] || got[carolAfter] {
		t.Fatalf("blocked author's posts in feed: %v", got)
	}
	if !got[bobPost] {
		t.Fatal("friend's post dropped")
	}
	// Every post still exists; only the feed view filters.
	if n := e.Count(`SELECT count(*) FROM posts WHERE deleted_at IS NULL`); n != 4 {
		t.Fatalf("posts: %d", n)
	}
	// A soft-deleted post leaves the feed.
	e.Want(e.Do(bob.Dev, "DELETE", "/v1/posts/"+bobPost, nil, bob.AT), 200, "")
	if e.feedIDs(alice)[bobPost] {
		t.Fatal("deleted post still in feed")
	}
}

func TestMediaBlobExpiry(t *testing.T) {
	e := newEnv(t)
	alice := e.FirstDevice("android")
	up := func(kind string, data []byte) stacktest.Resp {
		return e.Do(alice.Dev, "POST", "/v1/media/uploads", map[string]any{"kind": kind,
			"data": base64.RawURLEncoding.EncodeToString(data)}, alice.AT)
	}
	e.Want(e.Do(nil, "POST", "/v1/media/uploads", map[string]any{"kind": "E2EE", "data": "AAAA"}, ""), 401, "SESSION_INVALID")
	e.Want(up("SECRET", []byte("x")), 400, "")
	e.Want(up("E2EE", nil), 413, "")

	re := up("E2EE", []byte("ciphertext bytes"))
	e.Want(re, 201, "")
	rp := up("PUBLIC", []byte("public bytes"))
	e.Want(rp, 201, "")
	if re.Body["expires_at"] == nil || rp.Body["expires_at"] != nil {
		t.Fatalf("expiry metadata: %s / %s", re.Raw, rp.Raw)
	}
	eid, _ := ids.ParseKind(re.Body["media_id"].(string), ids.Media)
	pid, _ := ids.ParseKind(rp.Body["media_id"].(string), ids.Media)
	r := e.Do(alice.Dev, "GET", "/v1/media/"+re.Body["media_id"].(string), nil, alice.AT)
	if r.Status != 200 || string(r.Raw) != "ciphertext bytes" {
		t.Fatalf("download: %d %q", r.Status, r.Raw)
	}

	ctx := context.Background()
	// Just before the 30-day mark nothing is reaped.
	e.Clk.Advance(media.E2EETTL - time.Minute)
	if n, err := e.Media.Reap(ctx); err != nil || n != 0 {
		t.Fatalf("early reap: %d %v", n, err)
	}
	if _, _, err := e.Media.Get(ctx, eid); err != nil {
		t.Fatalf("E2EE blob gone early: %v", err)
	}
	// Past 30 days the E2EE blob is unreadable even before the reaper runs…
	e.Clk.Advance(2 * time.Minute)
	if _, _, err := e.Media.Get(ctx, eid); err == nil {
		t.Fatal("expired E2EE blob still served")
	}
	// …and the reaper removes its bytes and row; PUBLIC blobs stay.
	if n, err := e.Media.Reap(ctx); err != nil || n != 1 {
		t.Fatalf("reap: %d %v", n, err)
	}
	if e.Media.HasFile(eid) {
		t.Fatal("E2EE blob bytes still on disk")
	}
	if n := e.Count(`SELECT count(*) FROM media_blobs WHERE id = $1`, eid); n != 0 {
		t.Fatal("E2EE metadata row survived")
	}
	if _, data, err := e.Media.Get(ctx, pid); err != nil || string(data) != "public bytes" {
		t.Fatalf("PUBLIC blob: %v %q", err, data)
	}
}
