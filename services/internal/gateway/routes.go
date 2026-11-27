package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"pulse/services/internal/problem"
)

// MaxGatedBody bounds a gated request body (sealed content ≤ 1 MiB plus
// base64 and capsules).
const MaxGatedBody = 4 << 20

// AssertionField is the request member that carries the Action Assertion
// envelope (§11.2).
const AssertionField = "action_assertion"

// Route is one gated REST endpoint (digest §10). The edge pre-filter
// answers 428 ASSERTION_REQUIRED for any of them whose body lacks the
// assertion, before any domain handler runs (DESIGN §8.1 "Edge").
type Route struct {
	Pattern string // net/http pattern "METHOD /path"
	// ActionTypes lists the action or management types the route accepts
	// (several for link approval, whose type is chosen by the flow).
	ActionTypes []string
	// NoSession marks routes authorized by the assertion alone
	// (ONBOARDING_VETO, digest §4.2 step 2).
	NoSession bool
}

// GatedRoutes is the authoritative list of gated REST endpoints. A domain
// service can only mount a gated handler on a pattern listed here.
var GatedRoutes = []Route{
	{Pattern: "POST /v1/messages", ActionTypes: []string{"MESSAGE_SEND"}},
	{Pattern: "POST /v1/posts", ActionTypes: []string{"POST_CREATE"}},
	{Pattern: "PATCH /v1/posts/{id}", ActionTypes: []string{"POST_EDIT"}},
	{Pattern: "POST /v1/comments", ActionTypes: []string{"COMMENT_CREATE"}},
	{Pattern: "POST /v1/reactions", ActionTypes: []string{"REACTION_SET"}},
	{Pattern: "POST /v1/reactions/batch", ActionTypes: []string{"REACTION_SET", "MESSAGE_SEND"}},
	{Pattern: "POST /v1/calls", ActionTypes: []string{"CALL_PLACE"}},
	{Pattern: "POST /v1/calls/{id}/answer", ActionTypes: []string{"CALL_ANSWER"}},
	{Pattern: "POST /v1/calls/{id}/modify", ActionTypes: []string{"CALL_MODIFY"}},
	{Pattern: "POST /v1/grace/policy", ActionTypes: []string{"GRACE_POLICY_SET"}},
	{Pattern: "POST /v1/devices/link-sessions/{id}/approve",
		ActionTypes: []string{"DEVICE_LINK", "PRIMARY_TRANSFER", "PRIMARY_SPONSOR"}},
	{Pattern: "POST /v1/onboarding/{id}/recovery-attestations", ActionTypes: []string{"RECOVERY_ATTEST"}},
	{Pattern: "POST /v1/onboarding/{id}/veto", ActionTypes: []string{"ONBOARDING_VETO"}, NoSession: true},
	{Pattern: "POST /v1/account/unfreeze", ActionTypes: []string{"UNFREEZE"}},
	{Pattern: "DELETE /v1/devices/{id}", ActionTypes: []string{"DEVICE_REVOKE"}},
	{Pattern: "POST /v1/devices/{id}/reenroll-grant", ActionTypes: []string{"REENROLL_GRANT"}},
	{Pattern: "POST /v1/account/handle", ActionTypes: []string{"HANDLE_CHANGE"}},
	{Pattern: "POST /v1/account/recovery-contacts", ActionTypes: []string{"RECOVERY_CONTACTS_SET"}},
	{Pattern: "POST /v1/account/strict-mode", ActionTypes: []string{"STRICT_MODE_SET"}},
	{Pattern: "POST /v1/groups/{id}/changes", ActionTypes: []string{"GROUP_CHANGE"}},
}

// Ops that carry an assertion on the WebSocket and the member holding it.
var GatedOps = map[string]string{
	"message.send":       AssertionField,
	"message.send_grace": "grace_assertion",
	"call.place":         AssertionField,
	"call.answer":        AssertionField,
	"call.modify":        AssertionField,
}

func routeTable(rts []Route) (*http.ServeMux, map[string]Route) {
	m := http.NewServeMux()
	byPattern := map[string]Route{}
	for _, rt := range rts {
		m.Handle(rt.Pattern, http.NotFoundHandler())
		byPattern[rt.Pattern] = rt
	}
	return m, byPattern
}

type bodyKey struct{}

type gatedBody struct {
	raw       []byte
	assertion json.RawMessage
	route     Route
}

// ExtractAssertion parses a JSON object body and returns the member named
// field. A missing or null member is 428 ASSERTION_REQUIRED; a non-object
// member is 400 ASSERTION_MALFORMED; a body that is not a JSON object, or
// that repeats a top-level member, is 400 BAD_REQUEST.
func ExtractAssertion(body []byte, field string) (json.RawMessage, *problem.Problem) {
	dec := json.NewDecoder(bytes.NewReader(body))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		if len(bytes.TrimSpace(body)) == 0 {
			return nil, problem.New(problem.AssertionRequired, "%s is required", field)
		}
		return nil, problem.New(problem.BadRequest, "body must be a JSON object")
	}
	seen := map[string]bool{}
	var found json.RawMessage
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return nil, problem.New(problem.BadRequest, "malformed JSON body")
		}
		k, _ := kt.(string)
		if seen[k] {
			return nil, problem.New(problem.BadRequest, "duplicate member %q", k)
		}
		seen[k] = true
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, problem.New(problem.BadRequest, "malformed JSON body")
		}
		if k == field {
			found = v
		}
	}
	if _, err := dec.Token(); err != nil {
		return nil, problem.New(problem.BadRequest, "malformed JSON body")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, problem.New(problem.BadRequest, "trailing data after JSON body")
	}
	trimmed := bytes.TrimSpace(found)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, problem.New(problem.AssertionRequired, "%s is required", field)
	}
	if trimmed[0] != '{' {
		return nil, problem.New(problem.AssertionMalformed, "%s must be an object", field)
	}
	return trimmed, nil
}

// readGated reads and checks a gated body, returning it for the context.
func readGated(r *http.Request, rt Route) (*gatedBody, *problem.Problem) {
	raw, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, MaxGatedBody))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return nil, problem.New(problem.PayloadTooLarge, "body exceeds %d bytes", MaxGatedBody)
		}
		return nil, problem.New(problem.BadRequest, "unreadable body")
	}
	a, p := ExtractAssertion(raw, AssertionField)
	if p != nil {
		return nil, p
	}
	return &gatedBody{raw: raw, assertion: a, route: rt}, nil
}

// Edge is the assertion-presence pre-filter. It runs in front of every
// domain handler: a request matching a gated route without an assertion is
// answered 428 and never reaches the domain service.
func (g *Gateway) Edge(next http.Handler) http.Handler {
	table, routes := g.table, g.routes
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, pattern := table.Handler(r)
		rt, gated := routes[pattern]
		if !gated {
			next.ServeHTTP(w, r)
			return
		}
		gb, p := readGated(r, rt)
		if p != nil {
			problem.Write(w, r, p)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(gb.raw))
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), bodyKey{}, gb)))
	})
}
