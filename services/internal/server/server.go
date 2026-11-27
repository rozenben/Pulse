// Package server assembles the HTTP surface of cmd/pulsed. Later
// milestones mount their services here (gateway, auth, messaging, ...).
package server

import (
	"context"
	"encoding/json"
	"net/http"
	"pulse/services/internal/messaging/reaper"
	"time"

	"pulse/services/internal/auth"
	"pulse/services/internal/clock"
	"pulse/services/internal/config"
	"pulse/services/internal/devapi"
	"pulse/services/internal/gateway"
	"pulse/services/internal/keydir"
	"pulse/services/internal/outbox"
	"pulse/services/internal/problem"
	"pulse/services/internal/session"
)

// Deps are the components served by the process.
type Deps struct {
	Config   config.Config
	Clock    clock.Clock
	Sessions *session.Manager
	Outbox   *outbox.PG
	// Auth is the Auth/Device service (optional in narrow tests).
	Auth *auth.Service
	// Gateway is the API/WS edge (optional in narrow tests). When set,
	// its assertion-presence pre-filter runs in front of every handler.
	Gateway *gateway.Gateway
	// Keys is the E2EE Key Directory (optional in narrow tests).
	Keys *keydir.Service
	// Mounts register additional domain routes (gated handlers go through
	// Gateway.HandleGated).
	Mounts []func(mux *http.ServeMux, gw *gateway.Gateway)
	// Reaper runs the queue-lifecycle jobs (optional); dev/test expose
	// POST /v1/dev/jobs/queue-tick to run them once after a clock advance.
	Reaper *reaper.Jobs
	// Ready reports dependency health for /readyz (optional).
	Ready func(ctx context.Context) error
}

// New returns the root handler.
func New(d Deps) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok", "env": string(d.Config.Env)})
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if d.Ready != nil {
			ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
			defer cancel()
			if err := d.Ready(ctx); err != nil {
				problem.Write(w, r, problem.New(problem.BAVUnavailable, "dependency unavailable"))
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ready"})
	})
	if d.Sessions != nil {
		(&session.HTTP{M: d.Sessions, PublicURL: d.Config.PublicURL}).Mount(mux)
	}
	if d.Auth != nil {
		d.Auth.Mount(mux)
		if d.Config.DevEndpoints() {
			// Runs the credential state scheduler once (tests use this
			// after advancing the dev clock).
			mux.HandleFunc("POST /v1/dev/jobs/auth-tick", func(w http.ResponseWriter, r *http.Request) {
				res, err := d.Auth.Tick(r.Context())
				if err != nil {
					problem.WriteError(w, r, err)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(res)
			})
		}
	}
	if d.Gateway != nil {
		d.Gateway.Mount(mux)
	}
	if d.Keys != nil {
		d.Keys.Mount(mux)
	}
	for _, m := range d.Mounts {
		m(mux, d.Gateway)
	}
	if d.Reaper != nil && d.Config.DevEndpoints() {
		mux.HandleFunc("POST /v1/dev/jobs/queue-tick", func(w http.ResponseWriter, r *http.Request) {
			res, err := d.Reaper.Tick(r.Context())
			w.Header().Set("Content-Type", "application/json")
			if err != nil {
				// Reconciliation and canary findings are loud: 500 with
				// the partial result and the error text (dev only).
				w.WriteHeader(http.StatusInternalServerError)
				_ = json.NewEncoder(w).Encode(map[string]any{"result": res, "error": err.Error()})
				return
			}
			_ = json.NewEncoder(w).Encode(res)
		})
	}
	devapi.Mount(mux, devapi.Deps{Config: d.Config, Clock: d.Clock, Outbox: d.Outbox})
	// Everything unrouted (including /v1/dev/* in production) is a
	// problem+json 404.
	mux.Handle("/", problem.NotFoundHandler())
	var h http.Handler = mux
	if d.Gateway != nil {
		// §8.1 edge: gated routes without an assertion get 428 before any
		// domain handler (or session lookup) runs.
		h = d.Gateway.Edge(h)
	}
	if d.Sessions != nil {
		// INV-3: onboarding tokens are refused on every non-onboarding route.
		h = auth.ScopeGuard(d.Sessions, h)
	}
	return withRequestID(h)
}

func withRequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := problem.RequestID(r)
		r.Header.Set("X-Request-Id", id)
		w.Header().Set("X-Request-Id", id)
		next.ServeHTTP(w, r)
	})
}
