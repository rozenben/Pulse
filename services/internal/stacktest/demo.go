package stacktest

import (
	"time"

	"context"
	"encoding/json"
	"errors"
	"net/http"
	"pulse/simdriver"
	"sync/atomic"

	"github.com/jackc/pgx/v5"

	"pulse/services/internal/bavclient"
	"pulse/services/internal/gated"
	"pulse/services/internal/gateway"
	"pulse/services/internal/ids"
	"pulse/services/internal/problem"
	"pulse/services/internal/ratelimit"
)

// DemoRoute is a demo gated endpoint (a CALL_PLACE-typed "note" on a
// conversation derived from the caller's id) used to exercise the §8.4 contract without a real domain.
var DemoRoute = gateway.Route{Pattern: "POST /v1/demo/notes", ActionTypes: []string{DemoActionType}}

// DemoActionType is the gated action type the demo route binds.
const DemoActionType = "CALL_PLACE"

// DemoLimit is the demo route's rate limit (applied when RateLimited).
var DemoLimit = ratelimit.Limit{Name: "DEMO_NOTE", Capacity: 30, Window: time.Hour}

// DemoSchema is the demo action table: assertion_id NOT NULL with a foreign
// key to the BAV's assertion row (INV-1).
const DemoSchema = `
CREATE TABLE IF NOT EXISTS demo_notes (
    id           UUID PRIMARY KEY,
    user_id      UUID NOT NULL REFERENCES users(id),
    text         TEXT NOT NULL,
    assertion_id UUID NOT NULL UNIQUE,
    batch_index  SMALLINT NOT NULL DEFAULT 0,
    FOREIGN KEY (assertion_id, batch_index) REFERENCES action_assertions (assertion_id, batch_index)
)`

// Demo is the demo domain handler and its observation hooks.
type Demo struct {
	S *Stack
	// HandlerRuns counts invocations of the domain handler.
	HandlerRuns atomic.Int64
	// FailPersist makes Persist fail after the BAV accepted.
	FailPersist atomic.Bool
	// RateLimited applies DemoLimit before the BAV.
	RateLimited atomic.Bool
	// LastVerified is the Verified seen by the last Persist call.
	LastVerified atomic.Pointer[gated.Verified]
}

// DemoBody is the demo request body.
type DemoBody struct {
	Text      string          `json:"text"`
	Assertion json.RawMessage `json:"action_assertion"`
}

// MountDemo installs the demo schema and handler; use as an Options.Mounts
// entry together with ExtraRoutes: []gateway.Route{DemoRoute}.
func (d *Demo) Mount(s *Stack, mux *http.ServeMux, gw *gateway.Gateway) {
	d.S = s
	if _, err := s.Pool.Exec(context.Background(), DemoSchema); err != nil {
		s.T.Fatal(err)
	}
	gw.HandleGated(mux, DemoRoute.Pattern, func(w http.ResponseWriter, r *http.Request, g *gateway.GatedRequest) {
		d.HandlerRuns.Add(1)
		var b DemoBody
		if err := json.Unmarshal(g.Body, &b); err != nil {
			problem.Write(w, r, problem.New(problem.BadRequest, "bad body"))
			return
		}
		resp, err := s.Exec.Run(r.Context(), d.Action(g, b))
		gateway.WriteResult(w, r, resp, err)
	})
}

// DemoHash is the demo content hash: JCS({"text": text}).
func DemoHash(s *Stack, text string) string { return ContentHash(s.T, map[string]any{"text": text}) }

// DemoTarget is a conversation id derived from the caller's user id.
func DemoTarget(userID string) bavclient.Target {
	t := DemoSimTarget(userID)
	return bavclient.Target{Type: t.Type, ID: t.ID}
}

// DemoSimTarget is DemoTarget in the simulator's target type.
func DemoSimTarget(userID string) simdriver.Target {
	_, u, err := ids.Parse(userID)
	if err != nil {
		return simdriver.Target{Type: "conversation", ID: userID}
	}
	return simdriver.Target{Type: "conversation", ID: ids.Wire(ids.Conversation, u)}
}

// Action builds the gated action for a demo request.
func (d *Demo) Action(g *gateway.GatedRequest, b DemoBody) gated.Action {
	s := d.S
	p := g.Principal
	uw := ids.Wire(ids.User, p.UserID)
	tgt := DemoTarget(uw)
	a := gated.Action{
		Principal: p, ActionType: DemoActionType, Envelope: g.Assertion,
		Target: &tgt, ContentHash: DemoHash(s, b.Text),
		Persist: func(ctx context.Context, tx pgx.Tx, v *gated.Verified) (*gated.Result, error) {
			cp := *v
			d.LastVerified.Store(&cp)
			if d.FailPersist.Load() {
				return nil, errors.New("demo: simulated persistence failure")
			}
			return d.Insert(ctx, tx, v, b.Text)
		},
		Lookup: func(ctx context.Context, q gated.Querier, v *gated.Verified) (*gated.Result, bool, error) {
			var id ids.UUID
			err := q.QueryRow(ctx, `SELECT id FROM demo_notes WHERE assertion_id = $1`, v.AssertionUUID).Scan(&id)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, false, nil
			}
			if err != nil {
				return nil, false, err
			}
			return &gated.Result{Status: 201, Body: map[string]any{"note_id": ids.Wire(ids.Message, id)}}, true, nil
		},
		Event: func(v *gated.Verified, r *gated.Result) *gated.Event {
			return &gated.Event{Stream: "demo", Type: "demo.note_created", Data: map[string]any{"note_id": r.ResourceID}}
		},
	}
	if d.RateLimited.Load() {
		a.RateLimits = []gated.RateRule{{Limit: DemoLimit, Subject: uw, Cost: 1}}
	}
	return a
}

// Insert writes a demo row for v.
func (d *Demo) Insert(ctx context.Context, tx pgx.Tx, v *gated.Verified, text string) (*gated.Result, error) {
	nid := ids.NewV7(d.S.Clk.Now())
	_, uid, err := ids.Parse(v.UserID)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO demo_notes (id, user_id, text, assertion_id) VALUES ($1,$2,$3,$4)`,
		nid, uid, text, v.AssertionUUID); err != nil {
		return nil, err
	}
	w := ids.Wire(ids.Message, nid)
	return &gated.Result{Status: 201, ResourceID: w, Body: map[string]any{"note_id": w}}, nil
}
