// Package devapi mounts the dev/test-only HTTP endpoints: the test clock
// and the dev outbox. Mount is a no-op unless config.DevEndpoints() is true,
// so production config serves 404 for every /v1/dev/ path.
package devapi

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"pulse/services/internal/clock"
	"pulse/services/internal/config"
	"pulse/services/internal/outbox"
	"pulse/services/internal/problem"
)

// MaxAdvance bounds a single clock advance.
const MaxAdvance = 400 * 24 * time.Hour

// Deps are the components the dev endpoints expose.
type Deps struct {
	Config config.Config
	Clock  clock.Clock
	Outbox *outbox.PG
}

// Mount registers /v1/dev/* routes when (and only when) the environment
// allows dev endpoints. It reports whether anything was mounted.
func Mount(mux *http.ServeMux, d Deps) bool {
	if !d.Config.DevEndpoints() {
		return false
	}
	mux.HandleFunc("GET /v1/dev/clock", func(w http.ResponseWriter, r *http.Request) {
		writeClock(w, d.Clock)
	})
	if adv, ok := d.Clock.(clock.Advancer); ok {
		mux.HandleFunc("POST /v1/dev/clock/advance", func(w http.ResponseWriter, r *http.Request) {
			var body struct {
				Seconds float64 `json:"seconds"`
			}
			dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&body); err != nil {
				problem.Write(w, r, problem.New(problem.BadRequest, "body must be {\"seconds\": n}"))
				return
			}
			d := time.Duration(body.Seconds * float64(time.Second))
			if d <= 0 || d > MaxAdvance {
				problem.Write(w, r, problem.New(problem.BadRequest, "seconds must be in (0, %d]", int(MaxAdvance/time.Second)))
				return
			}
			adv.Advance(d)
			writeClock(w, adv)
		})
	}
	if d.Outbox != nil {
		mux.HandleFunc("GET /v1/dev/outbox", func(w http.ResponseWriter, r *http.Request) {
			q := r.URL.Query()
			after, _ := strconv.ParseInt(q.Get("after"), 10, 64)
			limit, _ := strconv.Atoi(q.Get("limit"))
			var entries []outbox.Entry
			var err error
			if q.Get("order") == "desc" {
				entries, err = d.Outbox.ListNewest(r.Context(), q.Get("recipient"), limit)
			} else {
				entries, err = d.Outbox.List(r.Context(), q.Get("recipient"), after, limit)
			}
			if err != nil {
				problem.WriteError(w, r, err)
				return
			}
			writeJSON(w, map[string]any{"entries": entries})
		})
	}
	return true
}

func writeClock(w http.ResponseWriter, c clock.Clock) {
	out := map[string]any{"now_ms": c.Now().UnixMilli(), "now": c.Now().Format(time.RFC3339Nano)}
	if a, ok := c.(clock.Advancer); ok {
		out["offset_ms"] = a.Offset().Milliseconds()
	}
	writeJSON(w, out)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}
