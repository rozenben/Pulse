package acceptance

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func init() {
	Register(Scenario{
		Name: "harness/smoke",
		Run: func(e *Env) error {
			e.Logf("acceptance harness alive")
			return nil
		},
	})
}

// TestAcceptance runs every registered scenario. Filter with
// PULSE_SCENARIO=<substring>.
func TestAcceptance(t *testing.T) {
	filter := os.Getenv("PULSE_SCENARIO")
	var list []Scenario
	for _, s := range Scenarios() {
		if filter == "" || strings.Contains(s.Name, filter) {
			list = append(list, s)
		}
	}
	if len(list) == 0 {
		t.Fatalf("no scenarios match %q", filter)
	}
	var log strings.Builder
	results := Run(context.Background(), &log, list, 2*time.Minute)
	t.Log("\n" + log.String())
	for _, r := range results {
		if r.Err != nil {
			t.Errorf("scenario %s failed: %v", r.Name, r.Err)
		}
	}
}

// The runner itself must report failures and panics, not swallow them.
func TestRunnerReportsFailuresAndPanics(t *testing.T) {
	var log strings.Builder
	res := Run(context.Background(), &log, []Scenario{
		{Name: "x/fail", Run: func(*Env) error { return errors.New("boom") }},
		{Name: "x/panic", Run: func(*Env) error { panic("kaboom") }},
		{Name: "x/ok", Run: func(*Env) error { return nil }},
	}, time.Second)
	if res[0].Err == nil || res[1].Err == nil || res[2].Err != nil {
		t.Fatalf("unexpected results: %+v", res)
	}
	if !strings.Contains(log.String(), "FAIL: boom") {
		t.Fatalf("log missing failure: %s", log.String())
	}
}
