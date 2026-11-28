package media_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"pulse/services/internal/ids"
	"pulse/services/internal/media"
	"pulse/services/internal/problem"
	"pulse/services/internal/stacktest"
)

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func TestE2EEBlobLifecycle(t *testing.T) {
	s := stacktest.New(t, stacktest.Options{})
	a := s.FirstDevice("android")
	ctx := context.Background()

	data := make([]byte, 4096)
	_, _ = rand.Read(data)
	sum := sha256.Sum256(data)
	want := "sha256:" + hex.EncodeToString(sum[:])

	// Round trip with the server-computed sha256.
	up := s.Do(a.Dev, "POST", "/v1/media/uploads", map[string]any{"kind": "E2EE", "data": b64(data)}, a.AT)
	s.Want(up, 201, "")
	if up.Body["sha256"] != want || up.Body["kind"] != "E2EE" || up.Body["expires_at"] == nil {
		t.Fatalf("upload response: %s", up.Raw)
	}
	mid := up.Body["media_id"].(string)
	got := s.Do(a.Dev, "GET", "/v1/media/"+mid, nil, a.AT)
	s.Want(got, 200, "")
	if string(got.Raw) != string(data) || got.Header.Get("X-Content-SHA256") != want {
		t.Fatalf("download mismatch")
	}
	// Default kind is E2EE.
	s.Want(s.Do(a.Dev, "POST", "/v1/media/uploads", map[string]any{"data": b64([]byte("x"))}, a.AT), 201, "")
	rows := s.Count(`SELECT count(*) FROM media_blobs`)

	// PUBLIC media no longer exists.
	s.Want(s.Do(a.Dev, "POST", "/v1/media/uploads", map[string]any{"kind": "PUBLIC", "data": b64(data)}, a.AT), 400, "")
	if n := s.Count(`SELECT count(*) FROM media_blobs`); n != rows {
		t.Fatalf("PUBLIC upload wrote a row")
	}
	if _, err := s.Media.Put(ctx, ids.UUID{}, "PUBLIC", data); err == nil {
		t.Fatal("Put accepted PUBLIC")
	}

	// Empty and oversize blobs.
	if r := s.Do(a.Dev, "POST", "/v1/media/uploads", map[string]any{"kind": "E2EE", "data": ""}, a.AT); r.Status < 400 {
		t.Fatalf("empty blob accepted: %s", r.Raw)
	}
	big := make([]byte, media.MaxBlobBytes+1)
	if r := s.Do(a.Dev, "POST", "/v1/media/uploads", map[string]any{"kind": "E2EE", "data": b64(big)}, a.AT); r.Status < 400 {
		t.Fatalf("oversize blob accepted: %d", r.Status)
	}
	var pe *problem.Problem
	if _, err := s.Media.Put(ctx, ids.UUID{}, "E2EE", big); !errors.As(err, &pe) {
		t.Fatalf("Put oversize: %v", err)
	}
	if n := s.Count(`SELECT count(*) FROM media_blobs`); n != rows {
		t.Fatalf("rejected uploads wrote rows")
	}

	// Auth: no session 401; onboarding scope 403.
	s.Want(s.Do(nil, "POST", "/v1/media/uploads", map[string]any{"data": b64(data)}, ""), 401, "SESSION_INVALID")
	s.Want(s.Do(nil, "GET", "/v1/media/"+mid, nil, ""), 401, "SESSION_INVALID")
	p := s.StartOnboarding(a.Phone, s.Device("ios"))
	s.Want(s.Do(p.Dev, "POST", "/v1/media/uploads", map[string]any{"data": b64(data)}, p.AT), 403, "ONBOARDING_SCOPE")
	s.Want(s.Do(p.Dev, "GET", "/v1/media/"+mid, nil, p.AT), 403, "ONBOARDING_SCOPE")

	// Expiry after 30 days; Reap deletes bytes and row.
	id, err := ids.ParseKind(mid, ids.Media)
	if err != nil {
		t.Fatal(err)
	}
	s.Clk.Advance(media.E2EETTL + time.Minute)
	if _, _, err := s.Media.Get(ctx, id); !errors.As(err, &pe) || pe.Code != problem.NotFound {
		t.Fatalf("expired blob readable: %v", err)
	}
	if !s.Media.HasFile(id) {
		t.Fatal("bytes gone before reap")
	}
	n, err := s.Media.Reap(ctx)
	if err != nil || n < 2 {
		t.Fatalf("reap: %d %v", n, err)
	}
	if s.Media.HasFile(id) {
		t.Fatal("reap left bytes")
	}
	if c := s.Count(`SELECT count(*) FROM media_blobs WHERE id = $1`, id); c != 0 {
		t.Fatal("reap left row")
	}
}
