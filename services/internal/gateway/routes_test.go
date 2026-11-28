package gateway

import (
	"strings"
	"testing"
)

func TestExtractAssertion(t *testing.T) {
	cases := []struct {
		body, code string
	}{
		{``, "ASSERTION_REQUIRED"},
		{`   `, "ASSERTION_REQUIRED"},
		{`{}`, "ASSERTION_REQUIRED"},
		{`{"action_assertion":null}`, "ASSERTION_REQUIRED"},
		{`{"nested":{"action_assertion":{}}}`, "ASSERTION_REQUIRED"},
		{`{"action_assertion":"x"}`, "ASSERTION_MALFORMED"},
		{`{"action_assertion":[1]}`, "ASSERTION_MALFORMED"},
		{`[]`, "BAD_REQUEST"},
		{`"s"`, "BAD_REQUEST"},
		{`{"action_assertion":{}} {}`, "BAD_REQUEST"},
		{`{"a":1,"a":2,"action_assertion":{}}`, "BAD_REQUEST"},
		{`{"action_assertion":{}`, "BAD_REQUEST"},
		{`{"action_assertion":{"version":1},"text":"hi"}`, ""},
	}
	for _, c := range cases {
		a, p := ExtractAssertion([]byte(c.body), AssertionField)
		if c.code == "" {
			if p != nil || !strings.HasPrefix(string(a), "{") {
				t.Errorf("%q: unexpected %v", c.body, p)
			}
			continue
		}
		if p == nil || string(p.Code) != c.code {
			t.Errorf("%q: want %s, got %v", c.body, c.code, p)
		}
	}
}

func TestEveryGatedRouteDeclaresTypes(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range GatedRoutes {
		if len(r.ActionTypes) == 0 || seen[r.Pattern] {
			t.Errorf("route %s: bad entry", r.Pattern)
		}
		seen[r.Pattern] = true
		if r.NoSession && r.ActionTypes[0] != "ONBOARDING_VETO" {
			t.Errorf("only the veto may skip the session: %s", r.Pattern)
		}
	}
	for _, p := range []string{"POST /v1/messages", "POST /v1/calls", "POST /v1/calls/{id}/answer"} {
		if !seen[p] {
			t.Errorf("gated route %s missing", p)
		}
	}
	// DESIGN Revision 3 removed the social feed: no gated route may remain
	// for it, nor bind one of its former action types.
	for _, r := range GatedRoutes {
		for _, gone := range []string{"/v1/" + "posts", "/v1/" + "comments", "/v1/" + "reactions", "/v1/" + "feed", "/v1/" + "follows", "/v1/" + "friends"} {
			if strings.Contains(r.Pattern, gone) {
				t.Errorf("removed social route still gated: %s", r.Pattern)
			}
		}
		for _, at := range r.ActionTypes {
			switch at {
			case "POST_" + "CREATE", "POST_" + "EDIT", "COMMENT_" + "CREATE", "REACTION_" + "SET":
				t.Errorf("route %s binds removed action type %s", r.Pattern, at)
			}
		}
	}
}
