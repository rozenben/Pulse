package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"

	"pulse/services/internal/ids"
	"pulse/services/internal/problem"
	"pulse/services/internal/session"
)

// Frame is one WebSocket message: {"op", "id", "d"}. `id` is an optional
// client correlation id echoed in the reply.
type Frame struct {
	Op string          `json:"op"`
	ID string          `json:"id,omitempty"`
	D  json.RawMessage `json:"d,omitempty"`
}

// OpHandler serves one WebSocket op. A non-nil err is sent as an error
// frame; otherwise (replyOp, reply) is sent if replyOp is non-empty.
type OpHandler func(ctx context.Context, c *Conn, f Frame) (replyOp string, reply any, err error)

// Conn is one authenticated WebSocket connection.
type Conn struct {
	ID          string
	Principal   session.Principal
	ConnectedAt time.Time

	ws     *websocket.Conn
	ctx    context.Context
	cancel context.CancelFunc
	wmu    sync.Mutex
}

// Context is cancelled when the socket ends.
func (c *Conn) Context() context.Context { return c.ctx }

// Send writes one frame.
func (c *Conn) Send(ctx context.Context, op, id string, d any) error {
	raw, err := json.Marshal(d)
	if err != nil {
		return err
	}
	b, err := json.Marshal(Frame{Op: op, ID: id, D: raw})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c.wmu.Lock()
	defer c.wmu.Unlock()
	return c.ws.Write(ctx, websocket.MessageText, b)
}

// Close ends the socket with code and reason.
func (c *Conn) Close(code websocket.StatusCode, reason string) {
	_ = c.ws.Close(code, reason)
	c.cancel()
}

// ErrorFrame is the body of an "error" frame.
type ErrorFrame struct {
	Code   problem.Code   `json:"code"`
	Status int            `json:"status"`
	Detail string         `json:"detail,omitempty"`
	RefOp  string         `json:"ref_op,omitempty"`
	Extra  map[string]any `json:"extra,omitempty"`
}

func errorFrame(err error, refOp string) ErrorFrame {
	p, ok := problem.As(err)
	if !ok {
		p = problem.New(problem.Internal, "internal error")
	}
	return ErrorFrame{Code: p.Code, Status: p.Status, Detail: p.Detail, RefOp: refOp, Extra: p.Extra}
}

// SendError writes an error frame.
func (c *Conn) SendError(ctx context.Context, id, refOp string, err error) error {
	return c.Send(ctx, "error", id, errorFrame(err, refOp))
}

// HandleOp registers a WebSocket op handler. Gated ops (GatedOps) only
// reach h after the assertion-presence check.
func (g *Gateway) HandleOp(op string, h OpHandler) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.ops[op] = h
}

// OnClose registers a hook run when any socket ends.
func (g *Gateway) OnClose(f func(*Conn)) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.onClose = append(g.onClose, f)
}

// OnConnect registers a hook run (in its own goroutine) after a socket is
// registered and has received its hello frame.
func (g *Gateway) OnConnect(f func(*Conn)) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.onConnect = append(g.onConnect, f)
}

// liveCheckInterval is how often an open socket re-checks its session.
var liveCheckInterval = 30 * time.Second

func (g *Gateway) serveWS(w http.ResponseWriter, r *http.Request) {
	p, _ := session.FromContext(r.Context())
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{OriginPatterns: g.d.OriginPatterns})
	if err != nil {
		return // Accept already wrote the HTTP error
	}
	ws.SetReadLimit(MaxGatedBody)
	connID, _ := ids.New(ids.Kind("wsc"), g.clk.Now())
	// The socket outlives the HTTP request context.
	ctx, cancel := context.WithCancel(context.WithoutCancel(r.Context()))
	c := &Conn{ID: connID, Principal: p, ConnectedAt: g.clk.Now(), ws: ws, ctx: ctx, cancel: cancel}
	if old := g.reg.register(ctx, c); old != nil {
		// The close handshake waits for the peer; never block this socket.
		go old.Close(CloseReplaced, "replaced")
	}
	defer g.endConn(c)

	_ = c.Send(ctx, "hello", "", map[string]any{"connection_id": c.ID, "server_time": g.clk.Now().UnixMilli()})
	g.pushPool(ctx, c, "")
	g.mu.RLock()
	connHooks := append([]func(*Conn){}, g.onConnect...)
	g.mu.RUnlock()
	for _, h := range connHooks {
		go h(c)
	}

	go g.upkeep(c)
	for {
		_, data, err := ws.Read(ctx)
		if err != nil {
			return
		}
		var f Frame
		if err := json.Unmarshal(data, &f); err != nil || f.Op == "" {
			_ = c.SendError(ctx, "", "", problem.New(problem.BadRequest, "frame must be {op,id,d}"))
			continue
		}
		g.dispatch(ctx, c, f)
	}
}

func (g *Gateway) endConn(c *Conn) {
	c.cancel()
	_ = c.ws.CloseNow()
	g.reg.unregister(context.Background(), c)
	g.mu.RLock()
	hooks := append([]func(*Conn){}, g.onClose...)
	g.mu.RUnlock()
	for _, h := range hooks {
		h(c)
	}
}

// upkeep refreshes the registry and re-checks the session periodically.
func (g *Gateway) upkeep(c *Conn) {
	hb := time.NewTicker(registryHeartbeat)
	lc := time.NewTicker(liveCheckInterval)
	defer hb.Stop()
	defer lc.Stop()
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-hb.C:
			g.reg.mirror(c.ctx, c)
		case <-lc.C:
			if !g.sessionLive(c) {
				return
			}
		}
	}
}

// sessionLive closes the socket (4001) if the session is no longer valid.
// A transient database error keeps the socket (reads continue); gated
// frames still fail closed in the BAV.
func (g *Gateway) sessionLive(c *Conn) bool {
	if g.d.Sessions == nil {
		return true
	}
	err := g.d.Sessions.CheckLive(c.ctx, c.Principal.FamilyID)
	if err == nil {
		return true
	}
	if p, ok := problem.As(err); ok && p.Code == problem.SessionInvalid {
		_ = c.SendError(c.ctx, "", "", p)
		c.Close(CloseSessionInvalid, "session invalid")
		return false
	}
	return true
}

func (g *Gateway) dispatch(ctx context.Context, c *Conn, f Frame) {
	if field, gated := GatedOps[f.Op]; gated {
		// Edge pre-filter: drop the frame before any handler runs.
		if _, p := ExtractAssertion(f.D, field); p != nil {
			_ = c.SendError(ctx, f.ID, f.Op, p)
			return
		}
		if g.d.Sessions != nil {
			if err := g.d.Sessions.CheckLive(ctx, c.Principal.FamilyID); err != nil {
				if p, ok := problem.As(err); ok && p.Code == problem.SessionInvalid {
					_ = c.SendError(ctx, f.ID, f.Op, p)
					c.Close(CloseSessionInvalid, "session invalid")
					return
				}
				_ = c.SendError(ctx, f.ID, f.Op, problem.New(problem.BAVUnavailable, "session check unavailable"))
				return
			}
		}
	}
	var (
		op    string
		reply any
		err   error
	)
	switch f.Op {
	case "ping":
		op, reply = "pong", map[string]any{"server_time": g.clk.Now().UnixMilli()}
	case "challenge.request":
		op, reply, err = g.wsChallenge(ctx, c, f)
	case "chat.open":
		g.pushPool(ctx, c, f.ID)
		return
	default:
		g.mu.RLock()
		h, ok := g.ops[f.Op]
		g.mu.RUnlock()
		if !ok {
			err = problem.New(problem.BadRequest, "unknown op %q", f.Op)
			break
		}
		op, reply, err = h(ctx, c, f)
	}
	if err != nil {
		_ = c.SendError(ctx, f.ID, f.Op, err)
		return
	}
	if op != "" {
		_ = c.Send(ctx, op, f.ID, reply)
	}
}

func (g *Gateway) wsChallenge(ctx context.Context, c *Conn, f Frame) (string, any, error) {
	var req challengeRequest
	if len(f.D) > 0 {
		if err := json.Unmarshal(f.D, &req); err != nil {
			return "", nil, problem.New(problem.BadRequest, "invalid challenge request")
		}
	}
	if req.Count == 0 {
		req.Count = 1
	}
	if req.CredentialID != "" {
		cid, err := ids.ParseKind(req.CredentialID, ids.Credential)
		if err != nil || cid != c.Principal.CredentialID {
			return "", nil, problem.New(problem.ForbiddenTarget, "credential is not bound to this session")
		}
	}
	chs, err := g.IssueFor(ctx, c.Principal, req.ActionType, req.Count)
	if err != nil {
		return "", nil, err
	}
	return "challenge.issued", ChallengeResponse{Challenges: chs, ServerTime: g.clk.Now().UnixMilli()}, nil
}

// pushPool sends PoolSize MESSAGE_SEND challenges (§11.4 pool). Failure is
// reported as an error frame; the socket stays open for reads.
func (g *Gateway) pushPool(ctx context.Context, c *Conn, id string) {
	if c.Principal.CredentialID == (ids.UUID{}) {
		return // companions have no signing credential
	}
	chs, err := g.IssueFor(ctx, c.Principal, "MESSAGE_SEND", PoolSize)
	if err != nil {
		_ = c.SendError(ctx, id, "challenge.pool", err)
		return
	}
	_ = c.Send(ctx, "challenge.pool", id, ChallengeResponse{Challenges: chs, ServerTime: g.clk.Now().UnixMilli()})
}
