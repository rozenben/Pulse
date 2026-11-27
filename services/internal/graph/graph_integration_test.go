package graph_test

import (
	"testing"

	"pulse/services/internal/stacktest"
)

func TestFriendFollowBlock(t *testing.T) {
	s := stacktest.New(t, stacktest.Options{})
	alice, bob := s.FirstDevice("android"), s.FirstDevice("ios")

	// Graph operations are session-only; no session -> 401.
	s.Want(s.Do(nil, "POST", "/v1/friends/requests", map[string]any{"user_id": bob.UserID}, ""), 401, "SESSION_INVALID")
	// Cannot befriend oneself or a malformed id.
	if r := s.Do(alice.Dev, "POST", "/v1/friends/requests", map[string]any{"user_id": alice.UserID}, alice.AT); r.Status < 400 {
		t.Fatalf("self friend request accepted: %s", r.Raw)
	}
	s.Want(s.Do(alice.Dev, "POST", "/v1/friends/requests", map[string]any{"user_id": bob.UserID}, alice.AT), 200, "")
	// The requester cannot accept their own request.
	if r := s.Do(alice.Dev, "POST", "/v1/friends/requests/"+bob.UserID+"/accept", nil, alice.AT); r.Status < 400 {
		t.Fatalf("requester accepted own request: %s", r.Raw)
	}
	s.Want(s.Do(bob.Dev, "POST", "/v1/friends/requests/"+alice.UserID+"/accept", nil, bob.AT), 200, "")
	if n := s.Count(`SELECT count(*) FROM friendships WHERE status = 'ACCEPTED'`); n != 1 {
		t.Fatalf("accepted friendships: %d", n)
	}
	fl := s.Do(alice.Dev, "GET", "/v1/friends", nil, alice.AT)
	s.Want(fl, 200, "")
	if fs, _ := fl.Body["friends"].([]any); len(fs) != 1 {
		t.Fatalf("friends list: %s", fl.Raw)
	}

	// Follows both ways, then a block removes them and the friendship.
	s.Want(s.Do(alice.Dev, "POST", "/v1/follows", map[string]any{"followee_id": bob.UserID}, alice.AT), 200, "")
	s.Want(s.Do(bob.Dev, "POST", "/v1/follows", map[string]any{"followee_id": alice.UserID}, bob.AT), 200, "")
	if n := s.Count(`SELECT count(*) FROM follows`); n != 2 {
		t.Fatalf("follows: %d", n)
	}
	s.Want(s.Do(bob.Dev, "POST", "/v1/blocks", map[string]any{"user_id": alice.UserID}, bob.AT), 200, "")
	if n := s.Count(`SELECT count(*) FROM follows`); n != 0 {
		t.Fatalf("follows after block: %d", n)
	}
	if n := s.Count(`SELECT count(*) FROM friendships WHERE status = 'ACCEPTED'`); n != 0 {
		t.Fatalf("friendship survived block: %d", n)
	}
	// While blocked, neither side can re-follow or re-friend.
	if r := s.Do(alice.Dev, "POST", "/v1/follows", map[string]any{"followee_id": bob.UserID}, alice.AT); r.Status < 400 {
		t.Fatalf("follow while blocked: %s", r.Raw)
	}
	s.Want(s.Do(alice.Dev, "POST", "/v1/friends/requests", map[string]any{"user_id": bob.UserID}, alice.AT), 403, "FORBIDDEN_TARGET")
	bl := s.Do(bob.Dev, "GET", "/v1/blocks", nil, bob.AT)
	s.Want(bl, 200, "")
	if bs, _ := bl.Body["blocked"].([]any); len(bs) != 1 {
		t.Fatalf("block list: %s", bl.Raw)
	}
	s.Want(s.Do(bob.Dev, "DELETE", "/v1/blocks/"+alice.UserID, nil, bob.AT), 204, "")
	s.Want(s.Do(alice.Dev, "POST", "/v1/follows", map[string]any{"followee_id": bob.UserID}, alice.AT), 200, "")
}
