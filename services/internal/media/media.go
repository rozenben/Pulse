// Package media is the blob store (DESIGN §8.3, §17.7): a local
// filesystem directory standing in for S3/CDN (docs/DEVIATIONS.md). Media
// upload is session-only (digest §2.3). E2EE blobs are opaque ciphertext
// that the client encrypted; they expire 30 days after upload and the
// reaper deletes both the bytes and the metadata row. Only E2EE message
// blobs exist (DESIGN Revision 3 removed public post media).
//
// Blobs are content-addressed by their server-computed SHA-256, which the
// client then signs inside MESSAGE_SEND sealed content.
package media

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"pulse/services/internal/clock"
	"pulse/services/internal/gateway"
	"pulse/services/internal/ids"
	"pulse/services/internal/problem"
	"pulse/services/internal/ratelimit"
	"pulse/services/internal/session"
)

// Parameters.
const (
	E2EETTL      = 30 * 24 * time.Hour
	MaxBlobBytes = 8 << 20
	KindE2EE     = "E2EE"
)

// Upload is the per-user upload limit.
var Upload = ratelimit.Limit{Name: "MEDIA_UPLOAD", Capacity: 60, Window: time.Hour}

// Deps wires a Service.
type Deps struct {
	Pool    *pgxpool.Pool
	Clock   clock.Clock
	Dir     string
	Limiter *ratelimit.Limiter
}

// Service is the media service.
type Service struct{ d Deps }

// New returns a Service, creating Dir.
func New(d Deps) (*Service, error) {
	if d.Pool == nil || d.Dir == "" {
		return nil, errors.New("media: Pool and Dir are required")
	}
	if d.Clock == nil {
		d.Clock = clock.Real{}
	}
	if err := os.MkdirAll(d.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("media: blob dir: %w", err)
	}
	return &Service{d: d}, nil
}

// Blob is stored blob metadata.
type Blob struct {
	ID        string     `json:"media_id"`
	Kind      string     `json:"kind"`
	SHA256    string     `json:"sha256"`
	Size      int64      `json:"size_bytes"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt *time.Time `json:"expires_at"`
}

func (s *Service) path(id ids.UUID) string { return filepath.Join(s.d.Dir, id.String()) }

// HasFile reports whether the blob's bytes are still on disk (tests and
// the retention canary use it; it ignores the metadata row).
func (s *Service) HasFile(id ids.UUID) bool {
	_, err := os.Stat(s.path(id))
	return err == nil
}

// Put stores data for owner and returns its metadata.
func (s *Service) Put(ctx context.Context, owner ids.UUID, kind string, data []byte) (*Blob, error) {
	if kind == "" {
		kind = KindE2EE
	}
	if kind != KindE2EE {
		return nil, problem.New(problem.BadRequest, "kind must be E2EE")
	}
	if len(data) == 0 || len(data) > MaxBlobBytes {
		return nil, problem.New(problem.PayloadTooLarge, "blob must be 1..%d bytes", MaxBlobBytes)
	}
	now := s.d.Clock.Now().UTC().Truncate(time.Microsecond)
	wire, id := ids.New(ids.Media, now)
	sum := sha256.Sum256(data)
	tmp := s.path(id) + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return nil, fmt.Errorf("media: write: %w", err)
	}
	if err := os.Rename(tmp, s.path(id)); err != nil {
		_ = os.Remove(tmp)
		return nil, fmt.Errorf("media: rename: %w", err)
	}
	b := &Blob{ID: wire, Kind: kind, SHA256: "sha256:" + hex.EncodeToString(sum[:]), Size: int64(len(data)), CreatedAt: now}
	if kind == KindE2EE {
		exp := now.Add(E2EETTL)
		b.ExpiresAt = &exp
	}
	if _, err := s.d.Pool.Exec(ctx, `INSERT INTO media_blobs (id, owner_id, kind, sha256, size_bytes, created_at, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7)`, id, owner, kind, sum[:], b.Size, now, b.ExpiresAt); err != nil {
		_ = os.Remove(s.path(id))
		return nil, fmt.Errorf("media: insert: %w", err)
	}
	return b, nil
}

// Get returns a live blob's metadata and bytes; expired or unknown is 404.
func (s *Service) Get(ctx context.Context, id ids.UUID) (*Blob, []byte, error) {
	var b Blob
	var sum []byte
	err := s.d.Pool.QueryRow(ctx, `SELECT kind, sha256, size_bytes, created_at, expires_at FROM media_blobs
		WHERE id = $1 AND (expires_at IS NULL OR expires_at > $2)`, id, s.d.Clock.Now()).
		Scan(&b.Kind, &sum, &b.Size, &b.CreatedAt, &b.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, problem.New(problem.NotFound, "no such media")
	}
	if err != nil {
		return nil, nil, err
	}
	data, err := os.ReadFile(s.path(id))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, problem.New(problem.NotFound, "no such media")
	}
	if err != nil {
		return nil, nil, err
	}
	b.ID, b.SHA256 = ids.Wire(ids.Media, id), "sha256:"+hex.EncodeToString(sum)
	return &b, data, nil
}

// Reap deletes E2EE blobs past expiry (bytes, then the row) and returns
// how many were removed.
func (s *Service) Reap(ctx context.Context) (int, error) {
	rows, err := s.d.Pool.Query(ctx, `SELECT id FROM media_blobs WHERE expires_at IS NOT NULL AND expires_at <= $1
		ORDER BY expires_at LIMIT 1000`, s.d.Clock.Now())
	if err != nil {
		return 0, fmt.Errorf("media: reap query: %w", err)
	}
	var expired []ids.UUID
	for rows.Next() {
		var id ids.UUID
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		expired = append(expired, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	n := 0
	for _, id := range expired {
		if err := os.Remove(s.path(id)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return n, fmt.Errorf("media: remove blob: %w", err)
		}
		if _, err := s.d.Pool.Exec(ctx, `DELETE FROM media_blobs WHERE id = $1`, id); err != nil {
			return n, fmt.Errorf("media: delete row: %w", err)
		}
		n++
	}
	return n, nil
}

// ------------------------------------------------------------------ HTTP

// Mount registers the media routes (session-only).
func (s *Service) Mount(mux *http.ServeMux, gw *gateway.Gateway) {
	gw.HandleRead(mux, "POST /v1/media/uploads", s.httpUpload)
	gw.HandleRead(mux, "GET /v1/media/{id}", s.httpGet)
}

type uploadBody struct {
	Kind string `json:"kind"`
	Data string `json:"data"` // base64url, no padding
}

func (s *Service) httpUpload(w http.ResponseWriter, r *http.Request) {
	p, ok := session.FromContext(r.Context())
	if !ok || p.Scope != session.ScopeSession || !p.HasUser() {
		problem.Write(w, r, problem.New(problem.SessionInvalid, "a session is required"))
		return
	}
	var b uploadBody
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, MaxBlobBytes*2))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		problem.Write(w, r, problem.New(problem.BadRequest, "malformed JSON body"))
		return
	}
	data, err := base64.RawURLEncoding.DecodeString(b.Data)
	if err != nil {
		problem.Write(w, r, problem.New(problem.BadRequest, "data must be base64url without padding"))
		return
	}
	if s.d.Limiter != nil {
		if err := s.d.Limiter.Check(r.Context(), Upload, ids.Wire(ids.User, p.UserID), 1); err != nil {
			problem.WriteError(w, r, err)
			return
		}
	}
	blob, err := s.Put(r.Context(), p.UserID, b.Kind, data)
	if err != nil {
		problem.WriteError(w, r, err)
		return
	}
	gateway.WriteJSON(w, http.StatusCreated, blob)
}

func (s *Service) httpGet(w http.ResponseWriter, r *http.Request) {
	id, err := ids.ParseKind(r.PathValue("id"), ids.Media)
	if err != nil {
		problem.Write(w, r, problem.New(problem.BadRequest, "media id is malformed"))
		return
	}
	b, data, err := s.Get(r.Context(), id)
	if err != nil {
		problem.WriteError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-SHA256", b.SHA256)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}
