package keydir

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5"

	"pulse/services/internal/ids"
	"pulse/services/internal/problem"
)

func badRequest(f string, a ...any) error { return problem.New(problem.BadRequest, f, a...) }

// parseSignedPrekey checks encodings and the identity-key signature.
func parseSignedPrekey(sp SignedPrekey, identityKey []byte) (pub, sig []byte, err error) {
	pub, ok := parseTagged(sp.Public, "x25519")
	if !ok || bytes.Equal(pub, make([]byte, 32)) {
		return nil, nil, badRequest("signed_prekey.public must be x25519:<b64url 32 bytes>")
	}
	sig, err = b64.DecodeString(sp.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, nil, badRequest("signed_prekey.signature must be a b64url Ed25519 signature")
	}
	if len(identityKey) != ed25519.PublicKeySize ||
		!ed25519.Verify(ed25519.PublicKey(identityKey), signedPrekeyMessage(sp.KeyID, pub), sig) {
		return nil, nil, badRequest("signed prekey is not signed by the device identity key")
	}
	return pub, sig, nil
}

// enrollmentSPK is the signed prekey stored at enrollment.
func enrollmentSPK(raw []byte) (*SignedPrekey, error) {
	if raw == nil {
		return nil, nil
	}
	var e struct {
		SignedPrekey *SignedPrekey `json:"signed_prekey"`
	}
	if err := json.Unmarshal(raw, &e); err != nil {
		return nil, err
	}
	return e.SignedPrekey, nil
}

// putSignedPrekey: PUT /v1/keys/signed-prekey (session only).
func (s *Service) putSignedPrekey(w http.ResponseWriter, r *http.Request) {
	p, ok := principal(w, r)
	if !ok {
		return
	}
	var body SignedPrekey
	if !decode(w, r, &body) {
		return
	}
	ctx := r.Context()
	err := s.tx(ctx, func(tx pgx.Tx) error {
		ik, err := liveDevice(ctx, tx, p.DeviceID)
		if err != nil {
			return err
		}
		pub, sig, err := parseSignedPrekey(body, ik)
		if err != nil {
			return err
		}
		var raw []byte
		if err := tx.QueryRow(ctx, `SELECT e2ee_keys FROM devices WHERE id = $1`, p.DeviceID).Scan(&raw); err != nil {
			return err
		}
		if enr, err := enrollmentSPK(raw); err == nil && enr != nil && enr.KeyID == body.KeyID && enr.Public != body.Public {
			return problem.New(problem.Conflict, "signed prekey id %d is already in use", body.KeyID)
		}
		tag, err := tx.Exec(ctx, `INSERT INTO e2ee_signed_prekeys (device_id, key_id, public_key, signature, created_at)
			VALUES ($1,$2,$3,$4,$5) ON CONFLICT (device_id, key_id) DO NOTHING`,
			p.DeviceID, int64(body.KeyID), pub, sig, s.now())
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			var have []byte
			if err := tx.QueryRow(ctx, `SELECT public_key FROM e2ee_signed_prekeys WHERE device_id = $1 AND key_id = $2`,
				p.DeviceID, int64(body.KeyID)).Scan(&have); err != nil {
				return err
			}
			if !bytes.Equal(have, pub) {
				return problem.New(problem.Conflict, "signed prekey id %d is already in use", body.KeyID)
			}
			return nil // idempotent re-upload
		}
		_, err = tx.Exec(ctx, `DELETE FROM e2ee_signed_prekeys WHERE device_id = $1 AND key_id NOT IN (
			SELECT key_id FROM e2ee_signed_prekeys WHERE device_id = $1
			ORDER BY created_at DESC, key_id DESC LIMIT $2)`, p.DeviceID, SignedRetained)
		return err
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"signed_prekey": body})
}

// postOneTimePrekeys: POST /v1/keys/one-time-prekeys (session only).
func (s *Service) postOneTimePrekeys(w http.ResponseWriter, r *http.Request) {
	p, ok := principal(w, r)
	if !ok {
		return
	}
	var body struct {
		OneTimePrekeys []OneTimePrekey `json:"one_time_prekeys"`
	}
	if !decode(w, r, &body) {
		return
	}
	n := len(body.OneTimePrekeys)
	if n == 0 || n > MaxOneTimeBatch {
		problem.Write(w, r, problem.New(problem.BadRequest, "one_time_prekeys must hold 1-%d keys", MaxOneTimeBatch))
		return
	}
	pubs := make([][]byte, n)
	seen := map[uint32]bool{}
	for i, k := range body.OneTimePrekeys {
		pub, ok := parseTagged(k.Public, "x25519")
		if !ok || bytes.Equal(pub, make([]byte, 32)) {
			problem.Write(w, r, problem.New(problem.BadRequest, "one_time_prekeys[%d].public must be x25519:<b64url 32 bytes>", i))
			return
		}
		if seen[k.KeyID] {
			problem.Write(w, r, problem.New(problem.BadRequest, "duplicate key_id %d", k.KeyID))
			return
		}
		seen[k.KeyID] = true
		pubs[i] = pub
	}
	ctx := r.Context()
	var stored int
	err := s.tx(ctx, func(tx pgx.Tx) error {
		if _, err := liveDevice(ctx, tx, p.DeviceID); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM e2ee_one_time_prekeys WHERE device_id = $1`, p.DeviceID).Scan(&stored); err != nil {
			return err
		}
		if stored+n > MaxOneTimeStored {
			return problem.New(problem.Conflict, "at most %d one-time prekeys may be stored (have %d)", MaxOneTimeStored, stored)
		}
		now := s.now()
		for i, k := range body.OneTimePrekeys {
			if _, err := tx.Exec(ctx, `INSERT INTO e2ee_one_time_prekey_ids (device_id, key_id) VALUES ($1,$2)`,
				p.DeviceID, int64(k.KeyID)); err != nil {
				if isUnique(err) {
					return problem.New(problem.Conflict, "one-time prekey id %d was already uploaded", k.KeyID)
				}
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO e2ee_one_time_prekeys (device_id, key_id, public_key, created_at)
				VALUES ($1,$2,$3,$4)`, p.DeviceID, int64(k.KeyID), pubs[i], now); err != nil {
				return err
			}
		}
		stored += n
		return nil
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"accepted": n, "one_time_prekeys": stored})
}

// getCount: GET /v1/keys/count — remaining one-time prekeys and the
// current signed prekey id of the caller's device.
func (s *Service) getCount(w http.ResponseWriter, r *http.Request) {
	p, ok := principal(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	var n int
	if err := s.d.Pool.QueryRow(ctx, `SELECT count(*) FROM e2ee_one_time_prekeys WHERE device_id = $1`, p.DeviceID).Scan(&n); err != nil {
		s.fail(w, r, err)
		return
	}
	spk, err := currentSPK(ctx, s.d.Pool, p.DeviceID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var id any
	if spk != nil {
		id = spk.KeyID
	}
	writeJSON(w, http.StatusOK, map[string]any{"one_time_prekeys": n, "signed_prekey_id": id})
}

type querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// currentSPK returns the newest uploaded signed prekey, else the one from
// enrollment.
func currentSPK(ctx context.Context, q querier, dev ids.UUID) (*SignedPrekey, error) {
	var (
		keyID    int64
		pub, sig []byte
	)
	err := q.QueryRow(ctx, `SELECT key_id, public_key, signature FROM e2ee_signed_prekeys
		WHERE device_id = $1 ORDER BY created_at DESC, key_id DESC LIMIT 1`, dev).Scan(&keyID, &pub, &sig)
	if err == nil {
		return &SignedPrekey{KeyID: uint32(keyID), Public: tagged("x25519", pub), Signature: b64.EncodeToString(sig)}, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	var raw []byte
	if err := q.QueryRow(ctx, `SELECT e2ee_keys FROM devices WHERE id = $1`, dev).Scan(&raw); err != nil {
		return nil, err
	}
	return enrollmentSPK(raw)
}

func (s *Service) tx(ctx context.Context, f func(pgx.Tx) error) error {
	tx, err := s.d.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := f(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
