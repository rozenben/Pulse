package graph_test

import (
	"testing"

	"pulse/services/internal/stacktest"
)

func TestBlocks(t *testing.T) {
	s := stacktest.New(t, stacktest.Options{})
	alice, bob := s.FirstDevice("android"), s.FirstDevice("ios")

	// Blocks are session-only; no session -> 401.
	s.Want(s.Do(nil, "POST", "/v1/blocks", map[string]any{"user_id": alice.UserID}, ""), 401, "SESSION_INVALID")
	// Cannot block oneself.
	if r := s.Do(bob.Dev, "POST", "/v1/blocks", map[string]any{"user_id": bob.UserID}, bob.AT); r.Status < 400 {
		t.Fatalf("self block accepted: %s", r.Raw)
	}
	s.Want(s.Do(bob.Dev, "POST", "/v1/blocks", map[string]any{"user_id": alice.UserID}, bob.AT), 200, "")
	// Idempotent.
	s.Want(s.Do(bob.Dev, "POST", "/v1/blocks", map[string]any{"user_id": alice.UserID}, bob.AT), 200, "")
	bl := s.Do(bob.Dev, "GET", "/v1/blocks", nil, bob.AT)
	s.Want(bl, 200, "")
	if bs, _ := bl.Body["blocked"].([]any); len(bs) != 1 {
		t.Fatalf("block list: %s", bl.Raw)
	}
	// Alice's own list is empty: block lists are private.
	al := s.Do(alice.Dev, "GET", "/v1/blocks", nil, alice.AT)
	if bs, _ := al.Body["blocked"].([]any); len(bs) != 0 {
		t.Fatalf("alice block list: %s", al.Raw)
	}
	s.Want(s.Do(bob.Dev, "DELETE", "/v1/blocks/"+alice.UserID, nil, bob.AT), 204, "")
	if n := s.Count(`SELECT count(*) FROM blocks`); n != 0 {
		t.Fatalf("blocks after unblock: %d", n)
	}
}
