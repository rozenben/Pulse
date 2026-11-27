package problem

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"testing"
	"time"
)

func TestStatusCatalog(t *testing.T) {
	want := map[Code]int{
		SessionInvalid: 401, AssertionRequired: 428, ChallengeExpired: 410,
		AssertionPayloadMismatch: 422, AccountFrozen: 423, BAVUnavailable: 503,
		OnboardingScope: 403, RateLimited: 429, GraceExpired: 410,
	}
	for c, s := range want {
		if c.Status() != s {
			t.Errorf("%s: status %d want %d", c, c.Status(), s)
		}
	}
	if len(Codes()) < 40 {
		t.Fatalf("catalog too small: %d", len(Codes()))
	}
}

func TestWriteProblemJSON(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/v1/x", nil)
	req.Header.Set("X-Request-Id", "req_test")
	p := New(RateLimited, "slow down %d", 3)
	p.RetryAfter = 1500 * time.Millisecond
	p.Extra = map[string]any{"next_challenge": "abc"}
	Write(rec, req, p)
	if rec.Code != 429 || rec.Header().Get("Content-Type") != ContentType || rec.Header().Get("Retry-After") != "2" {
		t.Fatalf("headers: %d %v", rec.Code, rec.Header())
	}
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if m["code"] != "RATE_LIMITED" || m["status"].(float64) != 429 || m["request_id"] != "req_test" ||
		m["detail"] != "slow down 3" || m["next_challenge"] != "abc" ||
		m["type"] != TypeBase+"rate-limited" {
		t.Fatalf("body: %v", m)
	}
}

func TestWriteErrorHidesInternalText(t *testing.T) {
	rec := httptest.NewRecorder()
	WriteError(rec, httptest.NewRequest("GET", "/", nil), errors.New("pq: secret dsn"))
	if rec.Code != 500 || json.Valid(rec.Body.Bytes()) == false {
		t.Fatal(rec.Code)
	}
	if s := rec.Body.String(); contains(s, "secret") {
		t.Fatalf("leaked: %s", s)
	}
	rec = httptest.NewRecorder()
	WriteError(rec, nil, fmt.Errorf("wrap: %w", New(SessionInvalid, "")))
	if rec.Code != 401 || rec.Header().Get("WWW-Authenticate") == "" {
		t.Fatal(rec.Code)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
