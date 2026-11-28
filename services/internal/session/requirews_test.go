package session_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"pulse/services/internal/session"
)

// RequireWS accepts the token and DPoP proof as query parameters (browsers
// cannot set headers on a WebSocket upgrade), still verifying the proof;
// plain Require does not.
func TestRequireWSQueryCredentials(t *testing.T) {
	f := newFx(t)
	toks, key, _ := f.login(f.user(), session.KindSigning)
	h := &session.HTTP{M: f.m, PublicURL: "https://api.pulse.test"}
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(299) })
	ws := h.RequireWS(session.ScopeSession, ok)
	plain := h.Require(session.ScopeSession, ok)
	const wsURL = "https://api.pulse.test/v1/ws"
	do := func(hd http.Handler, method, proof string) int {
		q := url.Values{"access_token": {toks.AccessToken}, "dpop": {proof}}
		rec := httptest.NewRecorder()
		hd.ServeHTTP(rec, httptest.NewRequest(method, "/v1/ws?"+q.Encode(), nil))
		return rec.Code
	}
	if c := do(ws, "GET", f.proof(key, "GET", wsURL, toks.AccessToken)); c != 299 {
		t.Fatalf("valid query credentials: %d", c)
	}
	if c := do(plain, "GET", f.proof(key, "GET", wsURL, toks.AccessToken)); c != 401 {
		t.Fatalf("Require must ignore query credentials: %d", c)
	}
	if c := do(ws, "POST", f.proof(key, "POST", wsURL, toks.AccessToken)); c != 401 {
		t.Fatalf("query credentials only on GET: %d", c)
	}
	if c := do(ws, "GET", f.proof(key, "GET", "https://api.pulse.test/v1/other", toks.AccessToken)); c != 401 {
		t.Fatalf("proof for another htu accepted: %d", c)
	}
	p := f.proof(key, "GET", wsURL, toks.AccessToken)
	if c := do(ws, "GET", p); c != 299 {
		t.Fatalf("first use: %d", c)
	}
	if c := do(ws, "GET", p); c != 401 {
		t.Fatalf("replayed proof accepted: %d", c)
	}
}
