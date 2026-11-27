// Package server assembles the HTTP surface of cmd/pulsed. Later
// milestones mount their services here (gateway, auth, messaging, ...).
package server

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"pulse/services/internal/clock"
	"pulse/services/internal/config"
	"pulse/services/internal/devapi"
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
	devapi.Mount(mux, devapi.Deps{Config: d.Config, Clock: d.Clock, Outbox: d.Outbox})
	// Everything unrouted (including /v1/dev/* in production) is a
	// problem+json 404.
	mux.Handle("/", problem.NotFoundHandler())
	return withRequestID(mux)
}

func withRequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := problem.RequestID(r)
		r.Header.Set("X-Request-Id", id)
		w.Header().Set("X-Request-Id", id)
		next.ServeHTTP(w, r)
	})
}
