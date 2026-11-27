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
	for _, p := range []string{"POST /v1/messages", "POST /v1/posts", "PATCH /v1/posts/{id}", "POST /v1/comments",
		"POST /v1/reactions", "POST /v1/reactions/batch", "POST /v1/calls", "POST /v1/calls/{id}/answer"} {
		if !seen[p] {
			t.Errorf("gated route %s missing", p)
		}
	}
}
