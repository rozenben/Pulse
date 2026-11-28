package session

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"pulse/services/internal/ids"
	"pulse/services/internal/problem"
)

type ctxKey struct{}

// FromContext returns the authenticated principal of a request.
func FromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(ctxKey{}).(Principal)
	return p, ok
}

// WithPrincipal stores p in ctx (used by the middleware and tests).
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, ctxKey{}, p)
}

// HTTP adapts a Manager to net/http.
type HTTP struct {
	M *Manager
	// PublicURL (scheme://host) overrides the request-derived DPoP htu origin.
	PublicURL string
}

// RequestHTU is the htu a DPoP proof for r must carry.
func (h *HTTP) RequestHTU(r *http.Request) string {
	origin := h.PublicURL
	if origin == "" {
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		origin = scheme + "://" + r.Host
	}
	return origin + r.URL.EscapedPath()
}

// credentials extracts the access token and the single DPoP proof.
func credentials(r *http.Request) (token, proof string, ok bool) {
	authz := r.Header.Get("Authorization")
	scheme, tok, found := strings.Cut(authz, " ")
	if !found || tok == "" || strings.ContainsAny(tok, " \t") {
		return "", "", false
	}
	// RFC 9449 uses the DPoP scheme; Bearer is accepted for compatibility
	// with §11.1, but a valid DPoP proof is required either way.
	if !strings.EqualFold(scheme, "DPoP") && !strings.EqualFold(scheme, "Bearer") {
		return "", "", false
	}
	proofs := r.Header.Values("DPoP")
	if len(proofs) != 1 || proofs[0] == "" {
		return "", "", false
	}
	return tok, proofs[0], true
}

// Require authenticates the request and admits only tokens of scope. An
// onboarding token on a session route (or vice versa) gets 403
// ONBOARDING_SCOPE (INV-3).
func (h *HTTP) Require(scope Scope, next http.Handler) http.Handler {
	return h.require(scope, false, next)
}

// RequireWS is Require for the WebSocket upgrade (GET /v1/ws). Browsers
// cannot set headers on a WebSocket handshake, so the access token and
// the DPoP proof may instead arrive as the `access_token` and `dpop` query
// parameters. The proof is still bound to GET, the /v1/ws htu (without the
// query), the token hash (ath) and a single-use jti, and is made with the
// client's non-extractable DPoP key.
func (h *HTTP) RequireWS(scope Scope, next http.Handler) http.Handler {
	return h.require(scope, true, next)
}

func (h *HTTP) require(scope Scope, allowQuery bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, proof, ok := credentials(r)
		if !ok && allowQuery && r.Method == http.MethodGet && r.Header.Get("Authorization") == "" {
			q := r.URL.Query()
			tok, proof = q.Get("access_token"), q.Get("dpop")
			ok = tok != "" && proof != "" && len(q["access_token"]) == 1 && len(q["dpop"]) == 1
		}
		if !ok {
			problem.Write(w, r, invalid("missing access token or DPoP proof"))
			return
		}
		p, err := h.M.Authenticate(r.Context(), tok, proof, r.Method, h.RequestHTU(r))
		if err != nil {
			problem.WriteError(w, r, err)
			return
		}
		if p.Scope != scope {
			problem.Write(w, r, problem.New(problem.OnboardingScope, "token scope %q not valid here", p.Scope))
			return
		}
		next.ServeHTTP(w, r.WithContext(WithPrincipal(r.Context(), p)))
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// Mount registers the session routes on mux:
//
//	POST   /v1/sessions/refresh   refresh rotation (DPoP proof, no access token)
//	GET    /v1/sessions           list own live sessions
//	DELETE /v1/sessions/{id}      remote sign-out
//	GET    /v1/sessions/current   the caller's principal
func (h *HTTP) Mount(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/sessions/refresh", h.refresh)
	mux.Handle("GET /v1/sessions", h.Require(ScopeSession, http.HandlerFunc(h.list)))
	mux.Handle("GET /v1/sessions/current", h.Require(ScopeSession, http.HandlerFunc(h.current)))
	mux.Handle("DELETE /v1/sessions/{id}", h.Require(ScopeSession, http.HandlerFunc(h.signOut)))
}

func (h *HTTP) refresh(w http.ResponseWriter, r *http.Request) {
	var body struct {
		RefreshToken string `json:"refresh_token"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil || body.RefreshToken == "" {
		problem.Write(w, r, problem.New(problem.BadRequest, "body must be {\"refresh_token\": ...}"))
		return
	}
	proofs := r.Header.Values("DPoP")
	if len(proofs) != 1 {
		problem.Write(w, r, invalid("exactly one DPoP proof required"))
		return
	}
	toks, err := h.M.Refresh(r.Context(), body.RefreshToken, proofs[0], h.RequestHTU(r))
	if err != nil {
		problem.WriteError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toks)
}

func (h *HTTP) list(w http.ResponseWriter, r *http.Request) {
	p, _ := FromContext(r.Context())
	out, err := h.M.List(r.Context(), p)
	if err != nil {
		problem.WriteError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": out})
}

func (h *HTTP) current(w http.ResponseWriter, r *http.Request) {
	p, _ := FromContext(r.Context())
	out := map[string]any{
		"session_id": ids.Wire(ids.Session, p.FamilyID), "scope": p.Scope,
		"user_id": ids.Wire(ids.User, p.UserID), "device_id": ids.Wire(ids.Device, p.DeviceID),
		"device_kind": p.DeviceKind,
	}
	if (p.CredentialID != ids.UUID{}) {
		out["credential_id"] = ids.Wire(ids.Credential, p.CredentialID)
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *HTTP) signOut(w http.ResponseWriter, r *http.Request) {
	p, _ := FromContext(r.Context())
	target, err := ids.ParseKind(r.PathValue("id"), ids.Session)
	if err != nil {
		problem.Write(w, r, problem.New(problem.NotFound, "no such live session"))
		return
	}
	if err := h.M.SignOut(r.Context(), p, target); err != nil {
		var pr *problem.Problem
		if errors.As(err, &pr) {
			problem.Write(w, r, pr)
			return
		}
		problem.WriteError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
