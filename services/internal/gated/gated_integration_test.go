package gated_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"pulse/services/internal/gated"
	"pulse/services/internal/gateway"
	"pulse/services/internal/problem"
	"pulse/services/internal/stacktest"
	"pulse/simdriver"
)

func newStack(t *testing.T) (*stacktest.Stack, *stacktest.Demo) {
	t.Helper()
	demo := &stacktest.Demo{}
	s := stacktest.New(t, stacktest.Options{
		ExtraRoutes: []gateway.Route{stacktest.DemoRoute},
		Mounts:      []func(*stacktest.Stack, *http.ServeMux, *gateway.Gateway){demo.Mount},
	})
	return s, demo
}

func post(s *stacktest.Stack, a *stacktest.Account, text string) stacktest.Resp {
	s.T.Helper()
	ch := s.MustChallenge(a, "POST_CREATE")
	env := s.Sign(a, ch, "POST_CREATE", simdriver.Target{Type: "timeline", ID: a.UserID}, stacktest.DemoHash(s, text))
	return s.Do(a.Dev, "POST", "/v1/demo/notes", map[string]any{"text": text, "action_assertion": env}, a.AT)
}

// verifiedButUncommitted runs a demo write whose Persist fails, returning
// the (genuine) Verified the executor handed to Persist.
func verifiedButUncommitted(t *testing.T, s *stacktest.Stack, demo *stacktest.Demo, a *stacktest.Account, text string) gated.Verified {
	t.Helper()
	demo.FailPersist.Store(true)
	defer demo.FailPersist.Store(false)
	s.Want(post(s, a, text), 500, "INTERNAL")
	v := demo.LastVerified.Load()
	if v == nil || gated.TokenOf(v) == "" {
		t.Fatal("no verified result captured")
	}
	return *v
}

func wantRefused(t *testing.T, s *stacktest.Stack, demo *stacktest.Demo, name string, v gated.Verified) {
	t.Helper()
	persist := func(ctx context.Context, tx pgx.Tx, vv *gated.Verified) (*gated.Result, error) {
		return demo.Insert(ctx, tx, vv, name)
	}
	_, err := s.Exec.Commit(context.Background(), &v, persist, nil)
	p, ok := problem.As(err)
	if !ok || p.Code != problem.BAVUnavailable {
		t.Fatalf("%s: commit not refused: %v", name, err)
	}
	if n := s.Count(`SELECT count(*) FROM demo_notes WHERE text = $1`, name); n != 0 {
		t.Fatalf("%s: row committed", name)
	}
}

// The demo handler cannot commit its row unless the 5-second verification
// token is present, unexpired and bound to this exact digest and assertion
// (INV-1, INV-42).
func TestCommitRequiresTokenBoundToDigest(t *testing.T) {
	s, demo := newStack(t)
	a := s.FirstDevice("android")
	v1 := verifiedButUncommitted(t, s, demo, a, "one")
	v2 := verifiedButUncommitted(t, s, demo, a, "two")

	missing := v1
	gated.SetToken(&missing, "")
	wantRefused(t, s, demo, "missing token", missing)

	garbage := v1
	gated.SetToken(&garbage, "eyJhbGciOiJFUzI1NiJ9.e30.AAAA")
	wantRefused(t, s, demo, "garbage token", garbage)

	foreign := v1
	gated.SetToken(&foreign, gated.TokenOf(&v2))
	wantRefused(t, s, demo, "token of another digest", foreign)

	otherDigest := v1
	otherDigest.Digest = v2.Digest
	wantRefused(t, s, demo, "digest swapped", otherDigest)

	otherAssertion := v1
	otherAssertion.AssertionID, otherAssertion.AssertionUUID = v2.AssertionID, v2.AssertionUUID
	wantRefused(t, s, demo, "assertion swapped", otherAssertion)

	otherType := v1
	otherType.ActionType = "POST_EDIT"
	wantRefused(t, s, demo, "action type swapped", otherType)

	// Control: the untampered verdict commits (inside its 5 s lifetime).
	persist := func(ctx context.Context, tx pgx.Tx, vv *gated.Verified) (*gated.Result, error) {
		return demo.Insert(ctx, tx, vv, "control")
	}
	if _, err := s.Exec.Commit(context.Background(), &v1, persist, nil); err != nil {
		t.Fatalf("genuine verdict refused: %v", err)
	}
	if n := s.Count(`SELECT count(*) FROM demo_notes WHERE text = 'control'`); n != 1 {
		t.Fatal("control row missing")
	}

	// An expired token (> 5 s) is refused.
	s.Clk.Advance(6 * time.Second)
	wantRefused(t, s, demo, "expired token", v2)
}

func TestOutboxRelayPublishesDeferredEvents(t *testing.T) {
	s, demo := newStack(t)
	a := s.FirstDevice("ios")
	// Commit with publishing disabled: the event stays in the outbox.
	bus := s.Exec.Bus
	s.Exec.Bus = nil
	s.Want(post(s, a, "deferred"), 201, "")
	s.Exec.Bus = bus
	if n := s.Count(`SELECT count(*) FROM event_outbox WHERE event_type = 'demo.note_created'`); n != 1 {
		t.Fatalf("outbox rows = %d", n)
	}
	n, err := s.Exec.RelayOnce(context.Background(), 0, 100)
	if err != nil || n != 1 {
		t.Fatalf("relay: %d %v", n, err)
	}
	if c := s.Count(`SELECT count(*) FROM event_outbox`); c != 0 {
		t.Fatalf("outbox not drained: %d", c)
	}
	if l, err := s.RDB.XLen(context.Background(), "demo").Result(); err != nil || l != 1 {
		t.Fatalf("stream length %d %v", l, err)
	}
	_ = demo
}

// A replay of a committed write returns the original result (INV-10).
func TestIdenticalRetryReturnsOriginalResult(t *testing.T) {
	s, _ := newStack(t)
	a := s.FirstDevice("android")
	ch := s.MustChallenge(a, "POST_CREATE")
	env := s.Sign(a, ch, "POST_CREATE", simdriver.Target{Type: "timeline", ID: a.UserID}, stacktest.DemoHash(s, "once"))
	body := map[string]any{"text": "once", "action_assertion": env}
	r1 := s.Do(a.Dev, "POST", "/v1/demo/notes", body, a.AT)
	s.Want(r1, 201, "")
	r2 := s.Do(a.Dev, "POST", "/v1/demo/notes", body, a.AT)
	s.Want(r2, 201, "")
	if r2.Body["note_id"] != r1.Body["note_id"] || r2.Body["assertion_id"] != r1.Body["assertion_id"] || r2.Body["replayed"] != true {
		t.Fatalf("retry did not return the original result: %s vs %s", r1.Raw, r2.Raw)
	}
	if n := s.Count(`SELECT count(*) FROM demo_notes`); n != 1 {
		t.Fatalf("retry wrote %d rows", n)
	}
	// Same challenge, different payload: refused, nothing written.
	env2 := s.Sign(a, ch, "POST_CREATE", simdriver.Target{Type: "timeline", ID: a.UserID}, stacktest.DemoHash(s, "twice"))
	r3 := s.Do(a.Dev, "POST", "/v1/demo/notes", map[string]any{"text": "twice", "action_assertion": env2}, a.AT)
	if r3.Status < 400 {
		t.Fatalf("replayed challenge with a new payload accepted: %s", r3.Raw)
	}
	// Payload mismatch: signed text differs from the body.
	ch2 := s.MustChallenge(a, "POST_CREATE")
	env3 := s.Sign(a, ch2, "POST_CREATE", simdriver.Target{Type: "timeline", ID: a.UserID}, stacktest.DemoHash(s, "signed"))
	r4 := s.Do(a.Dev, "POST", "/v1/demo/notes", map[string]any{"text": "tampered", "action_assertion": env3}, a.AT)
	s.Want(r4, 422, "ASSERTION_PAYLOAD_MISMATCH")
	if n := s.Count(`SELECT count(*) FROM demo_notes`); n != 1 {
		t.Fatal("rows written by rejected requests")
	}
}
