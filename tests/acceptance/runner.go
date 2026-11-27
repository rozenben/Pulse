// Package acceptance holds the end-to-end scenario suite run by
// `make acceptance`. Scenarios are registered with Register and executed by
// Run in registration order; each one gets a fresh Env.
package acceptance

import (
	"context"
	"fmt"
	"io"
	"sort"
	"time"
)

// Env is passed to every scenario. Later milestones add service clients,
// simulated devices and a controllable clock here.
type Env struct {
	Ctx context.Context
	Log io.Writer
}

// Logf writes a line to the scenario log.
func (e *Env) Logf(format string, args ...any) {
	fmt.Fprintf(e.Log, "    "+format+"\n", args...)
}

// Scenario is one end-to-end check. Name should be "<area>/<behaviour>".
type Scenario struct {
	Name string
	// Invariants lists the INV-n identifiers this scenario exercises.
	Invariants []string
	Run        func(*Env) error
}

var registry []Scenario

// Register adds a scenario; duplicate names panic so the suite stays unambiguous.
func Register(s Scenario) {
	for _, r := range registry {
		if r.Name == s.Name {
			panic("duplicate scenario " + s.Name)
		}
	}
	registry = append(registry, s)
}

// Scenarios returns registered scenarios sorted by name.
func Scenarios() []Scenario {
	out := append([]Scenario(nil), registry...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Result is the outcome of one scenario.
type Result struct {
	Name     string
	Err      error
	Duration time.Duration
}

// Run executes the given scenarios with a per-scenario timeout.
func Run(ctx context.Context, log io.Writer, list []Scenario, timeout time.Duration) []Result {
	results := make([]Result, 0, len(list))
	for _, s := range list {
		sctx, cancel := context.WithTimeout(ctx, timeout)
		start := time.Now()
		fmt.Fprintf(log, "=== SCENARIO %s %v\n", s.Name, s.Invariants)
		err := runOne(&Env{Ctx: sctx, Log: log}, s)
		cancel()
		r := Result{Name: s.Name, Err: err, Duration: time.Since(start)}
		status := "PASS"
		if err != nil {
			status = "FAIL: " + err.Error()
		}
		fmt.Fprintf(log, "--- %s (%s) %s\n", s.Name, r.Duration.Round(time.Millisecond), status)
		results = append(results, r)
	}
	return results
}

func runOne(env *Env, s Scenario) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("panic: %v", p)
		}
	}()
	return s.Run(env)
}
