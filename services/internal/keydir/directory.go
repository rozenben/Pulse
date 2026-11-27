// Package keydir is the E2EE Key Directory (DESIGN §7.1, §7.4): devices
// upload signed and one-time X3DH prekeys; peers fetch prekey bundles to
// open Double Ratchet sessions that carry Key Capsules.
//
// Every route is session-only (no assertion): prekey upload is listed in
// §2.3 of the digest as a session-only operation. Invariants enforced here:
//   - keys of PENDING/HOLD credentials are never served (§6.8 step 3: E2EE
//     keys are published only on leaving PENDING/HOLD); neither are keys of
//     revoked, lost, dormant or FROZEN devices;
//   - a one-time prekey is served at most once (claimed by DELETE … SKIP
//     LOCKED in the fetching transaction);
//   - a signed prekey is accepted only if it verifies under the device's
//     enrolled identity key.
//
// The directory is not trusted for authenticity: clients verify bundles
// against the owner's device ledger (pulse-core::ratchet::bundle).
package keydir

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"pulse/services/internal/clock"
	"pulse/services/internal/ids"
	"pulse/services/internal/problem"
	"pulse/services/internal/session"
)

// Directory limits.
const (
	MaxOneTimeBatch  = 100 // per upload
	MaxOneTimeStored = 200 // per device
	SignedRetained   = 3   // signed prekeys kept per device
	maxBody          = 64 << 10
)

// Domain separator of the signed-prekey signature (pulse-core enrollment).
var domainSignedPrekey = []byte("PULSE-SPK-v1\x00")

var b64 = base64.RawURLEncoding

// Deps wires a Service.
type Deps struct {
	Pool     *pgxpool.Pool
	Clock    clock.Clock
	Sessions *session.Manager
	// PublicURL overrides the request-derived DPoP htu origin.
	PublicURL string
}

// Service implements the Key Directory HTTP API.
type Service struct {
	d    Deps
	http *session.HTTP
}

// New returns a Service.
func New(d Deps) (*Service, error) {
	if d.Pool == nil || d.Clock == nil || d.Sessions == nil {
		return nil, errors.New("keydir: Pool, Clock and Sessions are required")
	}
	return &Service{d: d, http: &session.HTTP{M: d.Sessions, PublicURL: d.PublicURL}}, nil
}

// Mount registers the routes.
func (s *Service) Mount(mux *http.ServeMux) {
	sess := func(h http.HandlerFunc) http.Handler { return s.http.Require(session.ScopeSession, h) }
	mux.Handle("PUT /v1/keys/signed-prekey", sess(s.putSignedPrekey))
	mux.Handle("POST /v1/keys/one-time-prekeys", sess(s.postOneTimePrekeys))
	mux.Handle("GET /v1/keys/count", sess(s.getCount))
	mux.Handle("GET /v1/users/{id}/prekey-bundles", sess(s.getBundles))
}

func (s *Service) now() time.Time { return s.d.Clock.Now().Truncate(time.Microsecond) }

// SignedPrekey is the wire form shared with pulse-core.
type SignedPrekey struct {
	KeyID     uint32 `json:"key_id"`
	Public    string `json:"public"`
	Signature string `json:"signature"`
}

// OneTimePrekey is the wire form shared with pulse-core.
type OneTimePrekey struct {
	KeyID  uint32 `json:"key_id"`
	Public string `json:"public"`
}

// Bundle is one device's prekey bundle (pulse-core PrekeyBundle).
type Bundle struct {
	UserID        string         `json:"user_id"`
	DeviceID      string         `json:"device_id"`
	CredentialID  string         `json:"credential_id"`
	IdentityKey   string         `json:"identity_key"`
	IdentityXsig  string         `json:"identity_xsig"`
	SignedPrekey  SignedPrekey   `json:"signed_prekey"`
	OneTimePrekey *OneTimePrekey `json:"one_time_prekey,omitempty"`
}

// parseTagged decodes "<alg>:" + b64url(32 B).
func parseTagged(s, alg string) ([]byte, bool) {
	rest, ok := strings.CutPrefix(s, alg+":")
	if !ok {
		return nil, false
	}
	b, err := b64.DecodeString(rest)
	if err != nil || len(b) != 32 {
		return nil, false
	}
	return b, true
}

func tagged(alg string, b []byte) string { return alg + ":" + b64.EncodeToString(b) }

// signedPrekeyMessage is what the identity key signs over a signed prekey.
func signedPrekeyMessage(keyID uint32, pub []byte) []byte {
	m := make([]byte, 0, len(domainSignedPrekey)+4+32)
	m = append(m, domainSignedPrekey...)
	m = binary.BigEndian.AppendUint32(m, keyID)
	return append(m, pub...)
}

// principal returns the caller's device; companions and devices without a
// credential may also hold E2EE keys, so only a device is required.
func principal(w http.ResponseWriter, r *http.Request) (session.Principal, bool) {
	p, ok := session.FromContext(r.Context())
	if !ok || !p.HasUser() || p.DeviceID == (ids.UUID{}) {
		problem.Write(w, r, problem.New(problem.SessionInvalid, "session has no device"))
		return p, false
	}
	return p, true
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		problem.Write(w, r, problem.New(problem.BadRequest, "malformed JSON body: %v", err))
		return false
	}
	if _, err := dec.Token(); err != io.EOF {
		problem.Write(w, r, problem.New(problem.BadRequest, "trailing data after JSON body"))
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Service) fail(w http.ResponseWriter, r *http.Request, err error) {
	if p, ok := problem.As(err); ok {
		problem.Write(w, r, p)
		return
	}
	log.Printf("keydir: %s %s: %v", r.Method, r.URL.Path, err)
	problem.Write(w, r, problem.New(problem.Internal, "internal error"))
}

func isUnique(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "23505"
}

// liveDevice loads the caller device's identity key, refusing revoked or
// lost devices (the session layer also kills their sessions).
func liveDevice(ctx context.Context, q pgx.Tx, dev ids.UUID) ([]byte, error) {
	var ik []byte
	err := q.QueryRow(ctx, `SELECT e2ee_identity_key FROM devices
		WHERE id = $1 AND revoked_at IS NULL AND lost_at IS NULL FOR UPDATE`, dev).Scan(&ik)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, problem.New(problem.CredentialRevoked, "device is revoked or lost")
	}
	return ik, err
}
