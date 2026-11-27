// Package clock provides the injectable time source used by every service.
// Services must take time from a Clock, never from time.Now directly, so that
// tests (and the dev-only advance endpoint) can move time deterministically.
package clock

import (
	"sync"
	"time"
)

// Clock is the time source.
type Clock interface {
	Now() time.Time
}

// Advancer is a Clock whose time can be moved forward (dev/test only).
type Advancer interface {
	Clock
	Advance(d time.Duration)
	// Offset is the total amount the clock has been advanced.
	Offset() time.Duration
}

// Real is the wall clock. It cannot be advanced; production always uses it.
type Real struct{}

// Now returns time.Now in UTC.
func (Real) Now() time.Time { return time.Now().UTC() }

// Offset is the wall clock plus an adjustable forward offset. The dev
// process tree uses it so the advance endpoint can skip holds and TTLs
// while time keeps flowing.
type Offset struct {
	mu  sync.RWMutex
	off time.Duration
	// OnAdvance, if set, is called with the new total offset (used to share
	// the offset with out-of-process components such as the Rust BAV).
	OnAdvance func(total time.Duration)
}

// NewOffset returns an Offset clock starting at real time.
func NewOffset() *Offset { return &Offset{} }

// Now returns wall time plus the offset.
func (o *Offset) Now() time.Time {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return time.Now().UTC().Add(o.off)
}

// Advance moves the clock forward; negative durations are ignored because
// time never runs backwards for single-use and expiry logic.
func (o *Offset) Advance(d time.Duration) {
	if d <= 0 {
		return
	}
	o.mu.Lock()
	o.off += d
	total := o.off
	cb := o.OnAdvance
	o.mu.Unlock()
	if cb != nil {
		cb(total)
	}
}

// Offset returns the accumulated offset.
func (o *Offset) Offset() time.Duration {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return o.off
}

// Manual is a fully frozen clock for unit tests.
type Manual struct {
	mu    sync.RWMutex
	t     time.Time
	start time.Time
}

// NewManual returns a Manual clock at t.
func NewManual(t time.Time) *Manual { return &Manual{t: t.UTC(), start: t.UTC()} }

// Now returns the current manual time.
func (m *Manual) Now() time.Time {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.t
}

// Advance moves the manual clock forward (negative durations ignored).
func (m *Manual) Advance(d time.Duration) {
	if d <= 0 {
		return
	}
	m.mu.Lock()
	m.t = m.t.Add(d)
	m.mu.Unlock()
}

// Set moves the clock to t if t is not earlier than the current time.
func (m *Manual) Set(t time.Time) {
	m.mu.Lock()
	if t.After(m.t) {
		m.t = t.UTC()
	}
	m.mu.Unlock()
}

// Offset returns how far the clock has moved since creation.
func (m *Manual) Offset() time.Duration {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.t.Sub(m.start)
}
