package gateway

import (
	"context"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/redis/go-redis/v9"

	"pulse/services/internal/clock"
	"pulse/services/internal/ids"
)

// Registry tracks live WebSocket connections. The authoritative copy is
// local (one process in this build); Redis mirrors it (`ws:conn:{id}`,
// `ws:dev:{device}`) so other components can find a device's socket and so
// a connection id can be checked for liveness (grace chains, M14). Redis is
// best effort here: a Redis outage never blocks reads or socket upkeep,
// while every write path still fails closed through the BAV and limiter.
type Registry struct {
	rdb *redis.Client
	clk clock.Clock

	mu    sync.RWMutex
	conns map[string]*Conn
	byDev map[ids.UUID]string
}

const (
	registryTTL       = 120 * time.Second
	registryHeartbeat = 30 * time.Second
	// CloseReplaced is sent to a socket superseded by a newer one from the
	// same device.
	CloseReplaced websocket.StatusCode = 4000
	// CloseSessionInvalid is sent when the session was revoked or expired.
	CloseSessionInvalid websocket.StatusCode = 4001
)

func newRegistry(rdb *redis.Client, clk clock.Clock) *Registry {
	return &Registry{rdb: rdb, clk: clk, conns: map[string]*Conn{}, byDev: map[ids.UUID]string{}}
}

// Get returns a live connection by id.
func (r *Registry) Get(id string) (*Conn, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	c, ok := r.conns[id]
	return c, ok
}

// ForDevice returns the device's live connection.
func (r *Registry) ForDevice(dev ids.UUID) (*Conn, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	id, ok := r.byDev[dev]
	if !ok {
		return nil, false
	}
	c, ok := r.conns[id]
	return c, ok
}

// Count returns the number of live connections.
func (r *Registry) Count() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.conns)
}

// register adds c and returns the connection it replaces (same device).
func (r *Registry) register(ctx context.Context, c *Conn) *Conn {
	r.mu.Lock()
	var old *Conn
	if prev, ok := r.byDev[c.Principal.DeviceID]; ok {
		old = r.conns[prev]
		delete(r.conns, prev)
	}
	r.conns[c.ID] = c
	r.byDev[c.Principal.DeviceID] = c.ID
	r.mu.Unlock()
	r.mirror(ctx, c)
	return old
}

// unregister removes c if it is still the registered connection.
func (r *Registry) unregister(ctx context.Context, c *Conn) {
	r.mu.Lock()
	if cur, ok := r.conns[c.ID]; ok && cur == c {
		delete(r.conns, c.ID)
	}
	if r.byDev[c.Principal.DeviceID] == c.ID {
		delete(r.byDev, c.Principal.DeviceID)
	}
	r.mu.Unlock()
	if r.rdb == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	defer cancel()
	// Compare-and-delete: a newer socket may already own the device key.
	_ = unregisterScript.Run(ctx, r.rdb, []string{devKey(c.Principal.DeviceID), connKey(c.ID)}, c.ID).Err()
}

var unregisterScript = redis.NewScript(`
if redis.call('GET', KEYS[1]) == ARGV[1] then redis.call('DEL', KEYS[1]) end
redis.call('DEL', KEYS[2])
return 1`)

func connKey(id string) string   { return "ws:conn:" + id }
func devKey(dev ids.UUID) string { return "ws:dev:" + dev.String() }

// mirror writes (or refreshes) the Redis entries for c.
func (r *Registry) mirror(ctx context.Context, c *Conn) {
	if r.rdb == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	p := c.Principal
	pipe := r.rdb.TxPipeline()
	pipe.HSet(ctx, connKey(c.ID), map[string]any{
		"user_id":       p.UserID.String(),
		"device_id":     p.DeviceID.String(),
		"credential_id": p.CredentialID.String(),
		"session_id":    p.FamilyID.String(),
		"connected_at":  c.ConnectedAt.UnixMilli(),
	})
	pipe.Expire(ctx, connKey(c.ID), registryTTL)
	pipe.Set(ctx, devKey(p.DeviceID), c.ID, registryTTL)
	_, _ = pipe.Exec(ctx)
}

// LiveInRedis reports whether the connection id is registered in Redis.
func (r *Registry) LiveInRedis(ctx context.Context, id string) (bool, error) {
	if r.rdb == nil {
		_, ok := r.Get(id)
		return ok, nil
	}
	n, err := r.rdb.Exists(ctx, connKey(id)).Result()
	return n == 1, err
}
