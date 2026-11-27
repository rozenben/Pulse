package clock

import (
	"testing"
	"time"
)

func TestManualAdvanceNeverBackwards(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	m := NewManual(t0)
	m.Advance(-time.Hour)
	m.Set(t0.Add(-time.Minute))
	if !m.Now().Equal(t0) {
		t.Fatalf("clock moved backwards: %v", m.Now())
	}
	m.Advance(90 * time.Second)
	if m.Offset() != 90*time.Second || !m.Now().Equal(t0.Add(90*time.Second)) {
		t.Fatalf("advance: %v", m.Now())
	}
}

func TestOffsetAdvanceAndCallback(t *testing.T) {
	o := NewOffset()
	var got time.Duration
	o.OnAdvance = func(total time.Duration) { got = total }
	before := o.Now()
	o.Advance(24 * time.Hour)
	o.Advance(-time.Hour)
	if o.Offset() != 24*time.Hour || got != 24*time.Hour {
		t.Fatalf("offset=%v callback=%v", o.Offset(), got)
	}
	if d := o.Now().Sub(before); d < 24*time.Hour || d > 24*time.Hour+time.Minute {
		t.Fatalf("now moved by %v", d)
	}
	var _ Advancer = o
	var _ Advancer = NewManual(time.Now())
	if _, ok := any(Real{}).(Advancer); ok {
		t.Fatal("the real clock must not be advanceable")
	}
}
