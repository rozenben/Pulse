package graph_test

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"pulse/services/internal/stacktest"
)

func TestUserLookup(t *testing.T) {
	s := stacktest.New(t, stacktest.Options{})
	alice, bob, carol := s.FirstDevice("android"), s.FirstDevice("ios"), s.FirstDevice("android")
	var bobName string
	if err := s.Pool.QueryRow(t.Context(), `SELECT handle FROM users WHERE phone_e164 = $1`, bob.Phone).Scan(&bobName); err != nil {
		t.Fatal(err)
	}
	q := func(a *stacktest.Account, h, at string) stacktest.Resp {
		return s.Do(a.Dev, "GET", "/v1/users/lookup?handle="+url.QueryEscape(h), nil, at)
	}

	// Session required.
	s.Want(q(alice, bob.Phone, ""), 401, "SESSION_INVALID")

	// Exact phone and exact @username both resolve to the same account.
	for _, h := range []string{bob.Phone, "@" + bobName, bobName, strings.ToUpper(bobName)} {
		r := q(alice, h, alice.AT)
		s.Want(r, 200, "")
		if r.Body["user_id"] != bob.UserID || r.Body["username"] != bobName || r.Body["display_name"] == nil {
			t.Fatalf("lookup %q: %s", h, r.Raw)
		}
		if _, leaked := r.Body["phone"]; leaked {
			t.Fatalf("lookup leaks phone: %s", r.Raw)
		}
	}

	// Partial and unknown handles find nothing.
	s.Want(q(alice, bob.Phone[:len(bob.Phone)-2], alice.AT), 404, "NOT_FOUND")
	s.Want(q(alice, "@"+bobName[:len(bobName)-1], alice.AT), 404, "NOT_FOUND")
	s.Want(q(alice, "@nobody_here_xyz", alice.AT), 404, "NOT_FOUND")
	s.Want(q(alice, "+15550000000", alice.AT), 404, "NOT_FOUND")
	// Wildcards and malformed input are rejected, never interpreted.
	for _, h := range []string{"%", "@u%", "u_%", "", "@", "+1"} {
		if r := q(alice, h, alice.AT); r.Status == 200 {
			t.Fatalf("lookup %q matched: %s", h, r.Raw)
		}
	}

	// Hit and miss take comparable time (latency floor).
	t0 := time.Now()
	q(alice, "@nobody_here_abc", alice.AT)
	if time.Since(t0) < 50*time.Millisecond {
		t.Fatalf("miss returned faster than the latency floor")
	}

	// Blocks hide the account in both directions, with the same 404.
	s.Want(s.Do(bob.Dev, "POST", "/v1/blocks", map[string]any{"user_id": carol.UserID}, bob.AT), 200, "")
	s.Want(q(carol, bob.Phone, carol.AT), 404, "NOT_FOUND")
	s.Want(q(bob, carol.Phone, bob.AT), 404, "NOT_FOUND")
	s.Want(s.Do(carol.Dev, "GET", "/v1/users/"+bob.UserID, nil, carol.AT), 404, "NOT_FOUND")
	s.Want(s.Do(alice.Dev, "GET", "/v1/users/"+bob.UserID, nil, alice.AT), 200, "")

	// Profile edit is visible through lookup.
	s.Want(s.Do(bob.Dev, "PATCH", "/v1/me", map[string]any{"display_name": "Bobby"}, bob.AT), 200, "")
	s.Want(s.Do(bob.Dev, "PATCH", "/v1/me", map[string]any{"display_name": ""}, bob.AT), 400, "")
	if r := q(alice, bob.Phone, alice.AT); r.Body["display_name"] != "Bobby" {
		t.Fatalf("display name: %s", r.Raw)
	}

	// Rate limited per session user.
	limited := false
	for i := 0; i < 40; i++ {
		if r := q(alice, "@nobody_"+string(rune('a'+i%26)), alice.AT); r.Status == 429 {
			s.Want(r, 429, "RATE_LIMITED")
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("lookup never rate limited")
	}
	// Another user is unaffected.
	s.Want(q(carol, alice.Phone, carol.AT), 200, "")
}
