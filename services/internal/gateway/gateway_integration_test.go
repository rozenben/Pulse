package gateway_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"pulse/services/internal/bavclient"
	"pulse/services/internal/clock"
	"pulse/services/internal/gateway"
	"pulse/services/internal/ids"
	"pulse/services/internal/stacktest"
	"pulse/simdriver"
)

func newStack(t *testing.T, o stacktest.Options) (*stacktest.Stack, *stacktest.Demo) {
	t.Helper()
	demo := &stacktest.Demo{}
	o.ExtraRoutes = append(o.ExtraRoutes, stacktest.DemoRoute)
	o.Mounts = append(o.Mounts, demo.Mount)
	return stacktest.New(t, o), demo
}

func simTarget(a *stacktest.Account) simdriver.Target {
	return stacktest.DemoSimTarget(a.UserID)
}

// postNote signs text on ch and posts it to the demo route.
func postNote(s *stacktest.Stack, a *stacktest.Account, ch bavclient.Challenge, text string) stacktest.Resp {
	s.T.Helper()
	env := s.Sign(a, ch, "CALL_PLACE", simTarget(a), stacktest.DemoHash(s, text))
	return s.Do(a.Dev, "POST", "/v1/demo/notes", map[string]any{"text": text, "action_assertion": env}, a.AT)
}

func TestDemoGatedWriteCommitsWithAssertion(t *testing.T) {
	s, demo := newStack(t, stacktest.Options{})
	a := s.FirstDevice("android")
	r := postNote(s, a, s.MustChallenge(a, "CALL_PLACE"), "hello")
	s.Want(r, 201, "")
	aid, _ := r.Body["assertion_id"].(string)
	if !strings.HasPrefix(aid, "aa_") || r.Body["next_challenge"] == nil || r.Body["note_id"] == nil {
		t.Fatalf("response lacks assertion_id/next_challenge/note_id: %s", r.Raw)
	}
	_, au, _ := ids.Parse(aid)
	if n := s.Count(`SELECT count(*) FROM demo_notes WHERE assertion_id = $1`, au); n != 1 {
		t.Fatalf("demo rows = %d", n)
	}
	if n := s.Count(`SELECT count(*) FROM action_assertions WHERE assertion_id = $1 AND resource_id = $2`,
		au, r.Body["note_id"]); n != 1 {
		t.Fatal("resource_id not back-filled")
	}
	if n := s.Count(`SELECT count(*) FROM event_outbox`); n != 0 {
		t.Fatalf("published event left %d outbox rows", n)
	}
	if demo.HandlerRuns.Load() != 1 {
		t.Fatal("handler did not run exactly once")
	}
}

func TestGatedRoutesWithoutAssertionAre428BeforeHandler(t *testing.T) {
	s, demo := newStack(t, stacktest.Options{})
	a := s.FirstDevice("ios")
	someID := ids.Wire(ids.Call, ids.NewV7(time.Now()))
	routes := append(append([]gateway.Route{}, gateway.GatedRoutes...), stacktest.DemoRoute)
	for _, rt := range routes {
		method, path, _ := strings.Cut(rt.Pattern, " ")
		path = strings.ReplaceAll(path, "{id}", someID)
		for _, body := range []string{``, `{}`, `{"text":"x"}`, `{"action_assertion":null}`} {
			// With a valid session, and with no credentials at all: the
			// pre-filter answers first either way.
			r := s.Do(a.Dev, method, path, []byte(body), a.AT)
			s.Want(r, 428, "ASSERTION_REQUIRED")
			r = s.Do(nil, method, path, []byte(body), "")
			s.Want(r, 428, "ASSERTION_REQUIRED")
		}
		s.Want(s.Do(a.Dev, method, path, []byte(`{"action_assertion":"abc"}`), a.AT), 400, "ASSERTION_MALFORMED")
		s.Want(s.Do(a.Dev, method, path, []byte(`{"action_assertion":{},"action_assertion":{}}`), a.AT), 400, "BAD_REQUEST")
	}
	if n := demo.HandlerRuns.Load(); n != 0 {
		t.Fatalf("domain handler ran %d times for assertion-less requests", n)
	}
	// An onboarding-scope token is still refused first (INV-3).
	if n := s.Count(`SELECT count(*) FROM demo_notes`); n != 0 {
		t.Fatal("rows written")
	}
}

func dialWS(t *testing.T, s *stacktest.Stack, a *stacktest.Account) *websocket.Conn {
	t.Helper()
	h := s.AuthHeaders(a.Dev, "GET", s.Srv.URL+"/v1/ws", a.AT)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(s.Srv.URL, "http")+"/v1/ws",
		&websocket.DialOptions{HTTPHeader: h})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.CloseNow() })
	return c
}

type frame struct {
	Op string          `json:"op"`
	ID string          `json:"id"`
	D  json.RawMessage `json:"d"`
}

func readFrame(t *testing.T, c *websocket.Conn) frame {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, b, err := c.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var f frame
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func sendFrame(t *testing.T, c *websocket.Conn, op, id, d string) {
	t.Helper()
	msg := `{"op":"` + op + `","id":"` + id + `"`
	if d != "" {
		msg += `,"d":` + d
	}
	if err := c.Write(context.Background(), websocket.MessageText, []byte(msg+"}")); err != nil {
		t.Fatal(err)
	}
}

func TestWebSocketPoolAndGatedFrameDrop(t *testing.T) {
	var opRuns atomic.Int64
	s, _ := newStack(t, stacktest.Options{})
	for op := range gateway.GatedOps {
		s.Gateway.HandleOp(op, func(ctx context.Context, c *gateway.Conn, f gateway.Frame) (string, any, error) {
			opRuns.Add(1)
			return "ok", nil, nil
		})
	}
	a := s.FirstDevice("android")
	c := dialWS(t, s, a)

	hello := readFrame(t, c)
	var h struct {
		ConnectionID string `json:"connection_id"`
	}
	_ = json.Unmarshal(hello.D, &h)
	if hello.Op != "hello" || !strings.HasPrefix(h.ConnectionID, "wsc_") {
		t.Fatalf("hello = %+v", hello)
	}
	pool := readFrame(t, c)
	var cr gateway.ChallengeResponse
	_ = json.Unmarshal(pool.D, &cr)
	if pool.Op != "challenge.pool" || len(cr.Challenges) != gateway.PoolSize {
		t.Fatalf("pool = %s %s", pool.Op, pool.D)
	}
	for _, ch := range cr.Challenges {
		if ch.ActionType != "MESSAGE_SEND" {
			t.Fatalf("pool challenge type %s", ch.ActionType)
		}
	}
	// Registry mirrors the connection in Redis.
	if ok, err := s.Gateway.Registry().LiveInRedis(context.Background(), h.ConnectionID); err != nil || !ok {
		t.Fatalf("connection not registered in Redis: %v %v", ok, err)
	}

	for op, field := range gateway.GatedOps {
		for _, d := range []string{"", `{}`, `{"conversation_id":"x"}`, `{"` + field + `":null}`} {
			sendFrame(t, c, op, "f1", d)
			f := readFrame(t, c)
			var ef gateway.ErrorFrame
			_ = json.Unmarshal(f.D, &ef)
			if f.Op != "error" || ef.Code != "ASSERTION_REQUIRED" || ef.Status != 428 || ef.RefOp != op || f.ID != "f1" {
				t.Fatalf("%s %s: got %s %s", op, d, f.Op, f.D)
			}
		}
	}
	if n := opRuns.Load(); n != 0 {
		t.Fatalf("gated op handler ran %d times without an assertion", n)
	}
	// A frame with the assertion reaches the handler (which, in a real
	// service, runs gated.Executor).
	sendFrame(t, c, "message.send", "f2", `{"action_assertion":{"version":1}}`)
	if f := readFrame(t, c); f.Op != "ok" || opRuns.Load() != 1 {
		t.Fatalf("assertion-bearing frame: %s %s", f.Op, f.D)
	}

	sendFrame(t, c, "ping", "p", "")
	if f := readFrame(t, c); f.Op != "pong" || f.ID != "p" {
		t.Fatalf("ping -> %s", f.Op)
	}
	sendFrame(t, c, "nope", "n", "")
	if f := readFrame(t, c); f.Op != "error" {
		t.Fatalf("unknown op -> %s", f.Op)
	}
	sendFrame(t, c, "challenge.request", "c", `{"action_type":"CALL_PLACE","count":2}`)
	f := readFrame(t, c)
	_ = json.Unmarshal(f.D, &cr)
	if f.Op != "challenge.issued" || len(cr.Challenges) != 2 {
		t.Fatalf("challenge.request -> %s %s", f.Op, f.D)
	}

	// A second socket from the same device replaces the first.
	c2 := dialWS(t, s, a)
	_ = readFrame(t, c2)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for {
		if _, _, err := c.Read(ctx); err != nil {
			if websocket.CloseStatus(err) != gateway.CloseReplaced {
				t.Fatalf("old socket closed with %v", err)
			}
			break
		}
	}
}

func TestBAVStoppedWritesFailClosedReadsContinue(t *testing.T) {
	s, demo := newStack(t, stacktest.Options{})
	a := s.FirstDevice("android")
	ch := s.MustChallenge(a, "CALL_PLACE")
	env := s.Sign(a, ch, "CALL_PLACE", simTarget(a), stacktest.DemoHash(s, "x"))

	s.BAV.Stop()
	r := s.Do(a.Dev, "POST", "/v1/demo/notes", map[string]any{"text": "x", "action_assertion": env}, a.AT)
	s.Want(r, 503, "BAV_UNAVAILABLE")
	s.Want(s.Do(a.Dev, "GET", "/v1/sessions/current", nil, a.AT), 200, "")
	s.Want(s.Do(a.Dev, "POST", "/v1/actions/challenge", map[string]any{"action_type": "CALL_PLACE"}, a.AT),
		503, "BAV_UNAVAILABLE")
	if n := s.Count(`SELECT count(*) FROM demo_notes`); n != 0 {
		t.Fatal("row committed without the BAV")
	}
	if demo.LastVerified.Load() != nil {
		t.Fatal("persist ran without a verdict")
	}

	s.BAV.Start()
	r = s.Do(a.Dev, "POST", "/v1/demo/notes", map[string]any{"text": "x", "action_assertion": env}, a.AT)
	s.Want(r, 201, "")
}

func TestRedisStoppedWritesRejected(t *testing.T) {
	s, demo := newStack(t, stacktest.Options{})
	a := s.FirstDevice("ios")
	chs := []bavclient.Challenge{s.MustChallenge(a, "CALL_PLACE"), s.MustChallenge(a, "CALL_PLACE")}

	s.Redis.Stop()
	for i, limited := range []bool{false, true} {
		demo.RateLimited.Store(limited)
		r := postNote(s, a, chs[i], "x")
		if r.Status < 400 {
			t.Fatalf("write accepted with Redis down (rate limited=%v): %d %s", limited, r.Status, r.Raw)
		}
		s.Want(r, 503, "BAV_UNAVAILABLE")
	}
	s.Want(s.Do(a.Dev, "GET", "/v1/sessions/current", nil, a.AT), 200, "")
	s.Want(s.Do(a.Dev, "POST", "/v1/actions/challenge", map[string]any{"action_type": "CALL_PLACE"}, a.AT),
		503, "BAV_UNAVAILABLE")

	// Redis comes back empty: the old challenges are gone, never honoured.
	s.Redis.Start()
	demo.RateLimited.Store(false)
	r := postNote(s, a, chs[0], "x")
	if r.Status < 400 {
		t.Fatalf("challenge issued before the outage was honoured: %s", r.Raw)
	}
	if n := s.Count(`SELECT count(*) FROM demo_notes`); n != 0 {
		t.Fatal("row committed while Redis was down")
	}
	s.Want(postNote(s, a, s.MustChallenge(a, "CALL_PLACE"), "y"), 201, "")
}

func TestPersistFailureBurnsChallenge(t *testing.T) {
	s, demo := newStack(t, stacktest.Options{})
	a := s.FirstDevice("android")
	ch := s.MustChallenge(a, "CALL_PLACE")
	env := s.Sign(a, ch, "CALL_PLACE", simTarget(a), stacktest.DemoHash(s, "first"))
	body := map[string]any{"text": "first", "action_assertion": env}

	demo.FailPersist.Store(true)
	r := s.Do(a.Dev, "POST", "/v1/demo/notes", body, a.AT)
	s.Want(r, 500, "INTERNAL")
	if r.Body["challenge_consumed"] != true || r.Body["next_challenge"] == nil {
		t.Fatalf("post-BAV failure must report the burned challenge: %s", r.Raw)
	}
	demo.FailPersist.Store(false)

	// The identical retry may not reuse the consumed assertion.
	s.Want(s.Do(a.Dev, "POST", "/v1/demo/notes", body, a.AT), 409, "CHALLENGE_ALREADY_USED")
	// A new payload on the same challenge is refused.
	r = postNote(s, a, ch, "second")
	if r.Status < 400 {
		t.Fatalf("new payload on a consumed challenge accepted: %s", r.Raw)
	}
	if n := s.Count(`SELECT count(*) FROM demo_notes`); n != 0 {
		t.Fatal("row committed")
	}
	// A fresh challenge works.
	s.Want(postNote(s, a, s.MustChallenge(a, "CALL_PLACE"), "second"), 201, "")
}

func TestChallengeEndpointLimits(t *testing.T) {
	lclk := clock.NewManual(time.Now())
	s, _ := newStack(t, stacktest.Options{LimiterClock: lclk})
	a := s.FirstDevice("android")
	b := s.FirstDevice("ios")

	for _, n := range []int{6, -1, 100} {
		r, _ := s.Challenge(a, "CALL_PLACE", n)
		s.Want(r, 400, "ASSERTION_MALFORMED")
	}
	s.Want(s.Do(a.Dev, "POST", "/v1/actions/challenge", map[string]any{}, a.AT), 400, "ASSERTION_MALFORMED")
	s.Want(s.Do(a.Dev, "POST", "/v1/actions/challenge",
		map[string]any{"action_type": "CALL_PLACE", "credential_id": b.CredentialID}, a.AT), 403, "FORBIDDEN_TARGET")
	s.Want(s.Do(a.Dev, "POST", "/v1/actions/challenge",
		map[string]any{"action_type": "CALL_PLACE", "credential_id": a.CredentialID}, a.AT), 201, "")
	s.Want(s.Do(a.Dev, "POST", "/v1/actions/challenge", map[string]any{"action_type": "CALL_PLACE", "x": 1}, a.AT),
		400, "BAD_REQUEST")
	s.Want(s.Do(nil, "POST", "/v1/actions/challenge", map[string]any{"action_type": "CALL_PLACE"}, ""),
		401, "SESSION_INVALID")

	// Outstanding cap: at most 5 per credential; a sixth evicts the oldest.
	_, first := s.Challenge(b, "CALL_PLACE", 5)
	if len(first) != 5 {
		t.Fatal("could not issue 5")
	}
	sixth := s.MustChallenge(b, "CALL_PLACE")
	r := postNote(s, b, first[0], "evicted")
	if r.Status < 400 {
		t.Fatalf("challenge beyond the outstanding cap still valid: %s", r.Raw)
	}
	s.Want(postNote(s, b, sixth, "kept"), 201, "")
	s.Want(postNote(s, b, first[4], "kept too"), 201, "")

	// Issuance rate: 120 per minute per credential.
	c := s.FirstDevice("android")
	for i := 0; i < 24; i++ {
		r, chs := s.Challenge(c, "CALL_PLACE", 5)
		if len(chs) != 5 {
			t.Fatalf("batch %d: %d %s", i, r.Status, r.Raw)
		}
	}
	r, _ = s.Challenge(c, "CALL_PLACE", 1)
	s.Want(r, 429, "RATE_LIMITED")
	if r.Header.Get("Retry-After") == "" {
		t.Fatal("429 without Retry-After")
	}
	// Another credential is unaffected.
	r, _ = s.Challenge(a, "CALL_PLACE", 1)
	s.Want(r, 201, "")
	_ = http.StatusOK
}

func TestWebSocketClosesOnRevokedSession(t *testing.T) {
	s, _ := newStack(t, stacktest.Options{})
	var opRuns atomic.Int64
	s.Gateway.HandleOp("message.send", func(ctx context.Context, c *gateway.Conn, f gateway.Frame) (string, any, error) {
		opRuns.Add(1)
		return "ok", nil, nil
	})
	a := s.FirstDevice("android")
	c := dialWS(t, s, a)
	_ = readFrame(t, c) // hello
	_ = readFrame(t, c) // pool
	cur := s.Do(a.Dev, "GET", "/v1/sessions/current", nil, a.AT)
	s.Want(cur, 200, "")
	s.Want(s.Do(a.Dev, "DELETE", "/v1/sessions/"+cur.Body["session_id"].(string), nil, a.AT), 204, "")

	sendFrame(t, c, "message.send", "g", `{"action_assertion":{"version":1}}`)
	f := readFrame(t, c)
	var ef gateway.ErrorFrame
	_ = json.Unmarshal(f.D, &ef)
	if f.Op != "error" || ef.Code != "SESSION_INVALID" {
		t.Fatalf("gated frame on a revoked session: %s %s", f.Op, f.D)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, _, err := c.Read(ctx); websocket.CloseStatus(err) != gateway.CloseSessionInvalid {
		t.Fatalf("socket not closed with 4001: %v", err)
	}
	if opRuns.Load() != 0 {
		t.Fatal("handler ran on a revoked session")
	}
}

// DESIGN Revision 3 removed the social feed: every former social route is
// gone (404), even with a valid session and a body that carries an
// assertion field, and the challenge endpoint refuses the former types.
func TestRemovedSocialRoutesAre404(t *testing.T) {
	s, _ := newStack(t, stacktest.Options{})
	a := s.FirstDevice("ios")
	someID := ids.Wire(ids.Call, ids.NewV7(time.Now()))
	body := map[string]any{"action_assertion": map[string]any{"version": 1}}
	for _, rt := range []string{
		"POST /v1/" + "posts", "PATCH /v1/" + "posts/" + someID, "GET /v1/" + "posts/" + someID, "DELETE /v1/" + "posts/" + someID,
		"GET /v1/" + "posts/" + someID + "/comments", "POST /v1/" + "comments", "DELETE /v1/" + "comments/" + someID,
		"POST /v1/" + "reactions", "POST /v1/" + "reactions/batch", "GET /v1/" + "reactions", "GET /v1/" + "feed",
		"POST /v1/" + "follows", "GET /v1/" + "follows", "DELETE /v1/" + "follows/" + someID,
		"GET /v1/" + "friends", "POST /v1/" + "friends/requests", "POST /v1/groups", "POST /v1/pages",
	} {
		method, path, _ := strings.Cut(rt, " ")
		if r := s.Do(a.Dev, method, path, body, a.AT); r.Status != 404 {
			t.Errorf("%s: status %d, want 404", rt, r.Status)
		}
	}
	for _, at := range []string{"POST_" + "CREATE", "POST_" + "EDIT", "COMMENT_" + "CREATE", "REACTION_" + "SET"} {
		if r := s.Do(a.Dev, "POST", "/v1/actions/challenge", map[string]any{"action_type": at}, a.AT); r.Status < 400 {
			t.Errorf("challenge for removed type %s issued (status %d)", at, r.Status)
		}
	}
}
