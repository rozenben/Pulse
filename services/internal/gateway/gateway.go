// Package gateway is the API and WebSocket edge (DESIGN §8.1, §8.4, §11):
//
//   - Edge: the assertion-presence pre-filter. Any gated route (GatedRoutes)
//     whose body lacks `action_assertion` is answered 428
//     ASSERTION_REQUIRED before a domain handler runs; on the WebSocket a
//     gated op without its assertion is dropped with an error frame.
//   - Session authentication for every non-onboarding route (reads are
//     session-only; INV-3).
//   - POST /v1/actions/challenge: 1-5 challenges per call, at most 5
//     outstanding per credential (enforced by the BAV) and 120 per minute
//     per credential (token bucket here and a counter in the BAV).
//   - GET /v1/ws: authenticated WebSocket with connection ids, a Redis
//     connection registry, and a challenge pool push (4 MESSAGE_SEND
//     challenges on connect and on chat.open).
//
// The gateway never says "yes" to a write: domain handlers mounted with
// HandleGated must still run gated.Executor, which calls the BAV.
package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"

	"github.com/redis/go-redis/v9"

	"pulse/services/internal/bavclient"
	"pulse/services/internal/clock"
	"pulse/services/internal/gated"
	"pulse/services/internal/ids"
	"pulse/services/internal/problem"
	"pulse/services/internal/ratelimit"
	"pulse/services/internal/session"
)

// ChallengeIssuer is the BAV challenge surface (bavclient.Client).
type ChallengeIssuer interface {
	IssueChallenges(ctx context.Context, r bavclient.ChallengeRequest) ([]bavclient.Challenge, error)
}

// PoolSize is the number of MESSAGE_SEND challenges pushed on the socket.
const PoolSize = 4

// Deps wires a Gateway.
type Deps struct {
	Sessions *session.Manager
	HTTP     *session.HTTP
	Issuer   ChallengeIssuer // nil: challenge issuance fails closed (503)
	Limiter  *ratelimit.Limiter
	Redis    *redis.Client // connection registry (best effort)
	Clock    clock.Clock
	// OriginPatterns are allowed WebSocket Origin host patterns.
	OriginPatterns []string
	// ExtraRoutes are appended to GatedRoutes (tests mount demo routes).
	ExtraRoutes []Route
}

// Gateway is the edge layer.
type Gateway struct {
	d      Deps
	clk    clock.Clock
	table  *http.ServeMux
	routes map[string]Route
	reg    *Registry

	mu  sync.RWMutex
	ops map[string]OpHandler
	// onClose hooks run when a socket ends (grace chains end, M14).
	onClose []func(*Conn)
	// onConnect hooks run after a socket is registered (inbox drain, M11).
	onConnect []func(*Conn)
}

// New builds a Gateway.
func New(d Deps) *Gateway {
	clk := d.Clock
	if clk == nil {
		clk = clock.Real{}
	}
	g := &Gateway{d: d, clk: clk, ops: map[string]OpHandler{}}
	g.table, g.routes = routeTable(append(append([]Route{}, GatedRoutes...), d.ExtraRoutes...))
	g.reg = newRegistry(d.Redis, clk)
	return g
}

// Registry returns the connection registry.
func (g *Gateway) Registry() *Registry { return g.reg }

// Mount registers the gateway's own routes.
//
//	POST /v1/actions/challenge   session
//	GET  /v1/ws                  session (WebSocket upgrade)
func (g *Gateway) Mount(mux *http.ServeMux) {
	mux.Handle("POST /v1/actions/challenge", g.d.HTTP.Require(session.ScopeSession, http.HandlerFunc(g.challenge)))
	mux.Handle("GET /v1/ws", g.d.HTTP.RequireWS(session.ScopeSession, http.HandlerFunc(g.serveWS)))
}

// GatedRequest is what a gated domain handler receives.
type GatedRequest struct {
	Principal session.Principal
	// Body is the full request body as received.
	Body []byte
	// Assertion is the raw action_assertion envelope.
	Assertion json.RawMessage
	Route     Route
}

// HandleRead mounts a session-authenticated read handler.
func (g *Gateway) HandleRead(mux *http.ServeMux, pattern string, h http.HandlerFunc) {
	mux.Handle(pattern, g.d.HTTP.Require(session.ScopeSession, h))
}

// HandleGated mounts a gated write handler. pattern must be listed in the
// gated route table; the handler always sees a request that passed the
// presence check (re-done here if the Edge middleware is not installed).
func (g *Gateway) HandleGated(mux *http.ServeMux, pattern string, h func(http.ResponseWriter, *http.Request, *GatedRequest)) {
	rt, ok := g.routes[pattern]
	if !ok {
		panic("gateway: " + pattern + " is not a gated route")
	}
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gb, _ := r.Context().Value(bodyKey{}).(*gatedBody)
		if gb == nil {
			var p *problem.Problem
			if gb, p = readGated(r, rt); p != nil {
				problem.Write(w, r, p)
				return
			}
		}
		pr, _ := session.FromContext(r.Context())
		h(w, r, &GatedRequest{Principal: pr, Body: gb.raw, Assertion: gb.assertion, Route: rt})
	})
	if rt.NoSession {
		mux.Handle(pattern, inner)
		return
	}
	mux.Handle(pattern, g.d.HTTP.Require(session.ScopeSession, inner))
}

// WriteJSON writes v with status.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// WriteResult writes a gated outcome: the response, or the problem.
func WriteResult(w http.ResponseWriter, r *http.Request, resp *gated.Response, err error) {
	if err != nil {
		problem.WriteError(w, r, err)
		return
	}
	WriteJSON(w, resp.Status, resp.Body)
}

// ---------------------------------------------------------------- challenges

type challengeRequest struct {
	ActionType   string `json:"action_type"`
	CredentialID string `json:"credential_id,omitempty"`
	Count        int    `json:"count,omitempty"`
}

// ChallengeResponse is the §11.4 response body.
type ChallengeResponse struct {
	Challenges []bavclient.Challenge `json:"challenges"`
	ServerTime int64                 `json:"server_time"`
}

// IssueFor issues count challenges of actionType for the principal's own
// credential, applying the per-credential issuance limit first.
func (g *Gateway) IssueFor(ctx context.Context, p session.Principal, actionType string, count int) ([]bavclient.Challenge, error) {
	if count < 1 || count > 5 {
		return nil, problem.New(problem.AssertionMalformed, "count must be 1..5")
	}
	if actionType == "" {
		return nil, problem.New(problem.AssertionMalformed, "action_type is required")
	}
	if p.CredentialID == (ids.UUID{}) {
		return nil, problem.New(problem.RoleNotPermitted, "this session has no signing credential")
	}
	if g.d.Issuer == nil {
		return nil, problem.New(problem.BAVUnavailable, "no verifier configured")
	}
	credID := ids.Wire(ids.Credential, p.CredentialID)
	if g.d.Limiter == nil {
		return nil, problem.New(problem.BAVUnavailable, "rate limiter unavailable")
	}
	if err := g.d.Limiter.Check(ctx, ratelimit.ChallengeIssuance, credID, count); err != nil {
		return nil, err
	}
	chs, err := g.d.Issuer.IssueChallenges(ctx, bavclient.ChallengeRequest{
		UserID: ids.Wire(ids.User, p.UserID), CredentialID: credID,
		DeviceID: ids.Wire(ids.Device, p.DeviceID), SessionID: ids.Wire(ids.Session, p.FamilyID),
		ActionType: actionType, Count: count,
	})
	if err != nil {
		return nil, bavError(err)
	}
	return chs, nil
}

func (g *Gateway) challenge(w http.ResponseWriter, r *http.Request) {
	p, _ := session.FromContext(r.Context())
	var req challengeRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		problem.Write(w, r, problem.New(problem.BadRequest, "invalid challenge request"))
		return
	}
	if req.Count == 0 {
		req.Count = 1
	}
	if req.CredentialID != "" {
		cid, err := ids.ParseKind(req.CredentialID, ids.Credential)
		if err != nil {
			problem.Write(w, r, problem.New(problem.AssertionMalformed, "credential_id is malformed"))
			return
		}
		// A session may only obtain challenges for its own credential.
		if cid != p.CredentialID {
			problem.Write(w, r, problem.New(problem.ForbiddenTarget, "credential is not bound to this session"))
			return
		}
	}
	chs, err := g.IssueFor(r.Context(), p, req.ActionType, req.Count)
	if err != nil {
		problem.WriteError(w, r, err)
		return
	}
	WriteJSON(w, http.StatusCreated, ChallengeResponse{Challenges: chs, ServerTime: g.clk.Now().UnixMilli()})
}

// bavError maps a BAV error to a problem (fail closed on anything else).
func bavError(err error) error {
	if be := bavclient.AsError(err); be != nil {
		p := problem.New(problem.Code(be.Code), "%s", be.Detail)
		if _, known := knownCode(be.Code); !known {
			p.Status = be.Status
		}
		return p
	}
	if p, ok := problem.As(err); ok {
		return p
	}
	return problem.New(problem.BAVUnavailable, "verifier unavailable")
}

func knownCode(c string) (problem.Code, bool) {
	for _, k := range problem.Codes() {
		if string(k) == c {
			return k, true
		}
	}
	return "", false
}
