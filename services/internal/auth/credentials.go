package auth

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"pulse/services/internal/ids"
	"pulse/services/internal/problem"
)

// userCredentials: GET /v1/users/{id}/credentials (§6.7). Returns the
// ledgered credentials (never PENDING/HOLD ones, whose keys are not
// published), their published E2EE keys, and the full ledger including old
// chain segments, so any client can verify it end to end with pulse-core.
func (s *Service) userCredentials(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	uid, err := ids.ParseKind(r.PathValue("id"), ids.User)
	if err != nil {
		problem.Write(w, r, problem.New(problem.NotFound, "no such user"))
		return
	}
	var exists bool
	if err := s.d.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE id = $1 AND deleted_at IS NULL)`, uid).Scan(&exists); err != nil {
		s.fail(w, r, err)
		return
	}
	if !exists {
		problem.Write(w, r, problem.New(problem.NotFound, "no such user"))
		return
	}
	// One snapshot for credentials and ledger so they agree.
	tx, err := s.d.Pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	defer tx.Rollback(ctx)
	rows, err := tx.Query(ctx, `SELECT c.id, c.device_id, c.kind, c.role, c.status, c.public_key_spki,
		c.attestation_strength, c.created_at, c.probation_until, c.revoked_at,
		d.platform, d.kind, d.e2ee_keys, d.e2ee_key_cross_sig, d.e2ee_published_at
		FROM credentials c JOIN devices d ON d.id = c.device_id
		WHERE c.user_id = $1 AND c.status NOT IN ('PENDING','HOLD')
		  AND EXISTS (SELECT 1 FROM device_ledger l WHERE l.user_id = c.user_id AND l.credential_id = c.id)
		ORDER BY c.created_at, c.id`, uid)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	creds := []map[string]any{}
	for rows.Next() {
		var (
			id, dev                      ids.UUID
			kind, role, status, platform string
			devKind                      string
			spki, xsig                   []byte
			strength                     *string
			created                      time.Time
			probation, revoked, pub      *time.Time
			e2ee                         []byte
		)
		if err := rows.Scan(&id, &dev, &kind, &role, &status, &spki, &strength, &created, &probation, &revoked,
			&platform, &devKind, &e2ee, &xsig, &pub); err != nil {
			rows.Close()
			s.fail(w, r, err)
			return
		}
		c := map[string]any{
			"credential_id": ids.Wire(ids.Credential, id), "device_id": ids.Wire(ids.Device, dev),
			"kind": kind, "role": role, "status": status, "public_key": b64.EncodeToString(spki),
			"attestation_strength": strength, "platform": platform, "device_kind": devKind,
			"created_at": created.UTC().Format(time.RFC3339), "probation_until": fmtTime(probation),
			"revoked_at": fmtTime(revoked), "e2ee": nil,
		}
		live := status == "PROBATION" || status == "ACTIVE" || status == "FROZEN"
		if pub != nil && live && e2ee != nil {
			c["e2ee"] = map[string]any{"keys": json.RawMessage(e2ee), "identity_xsig": b64.EncodeToString(xsig)}
		}
		creds = append(creds, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		s.fail(w, r, err)
		return
	}
	items, segs, err := LoadLedger(ctx, tx, uid)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if len(items) == 0 {
		s.fail(w, r, errors.New("user has no ledger"))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user_id": ids.Wire(ids.User, uid), "credentials": creds, "ledger": items,
		"segments": segs, "head": items[len(items)-1].EntryHash,
	})
}

func fmtTime(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.UTC().Format(time.RFC3339)
}
