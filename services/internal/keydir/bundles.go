package keydir

import (
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5"

	"pulse/services/internal/ids"
	"pulse/services/internal/problem"
)

// eligibleDevices selects the devices whose keys may be served: the
// credential is PROBATION or ACTIVE (never PENDING, HOLD, FROZEN,
// INVALIDATED or REVOKED) and ledgered; the device is not revoked, lost or
// dormant and its keys were published; the caller's own device is skipped.
const eligibleDevices = `SELECT d.id, c.id, d.e2ee_identity_key, d.e2ee_key_cross_sig
	FROM devices d JOIN credentials c ON c.device_id = d.id AND c.user_id = d.user_id
	WHERE d.user_id = $1
	  AND c.status IN ('PROBATION','ACTIVE')
	  AND d.revoked_at IS NULL AND d.lost_at IS NULL AND d.dormant_since IS NULL
	  AND d.e2ee_published_at IS NOT NULL
	  AND d.id <> $2
	  AND ($3::uuid IS NULL OR d.id = $3)
	  AND EXISTS (SELECT 1 FROM device_ledger l WHERE l.user_id = c.user_id AND l.credential_id = c.id)
	ORDER BY d.created_at, d.id`

// claimOneTime deletes and returns one one-time prekey; concurrent fetches
// skip each other's locked rows, so a key is never handed out twice.
const claimOneTime = `DELETE FROM e2ee_one_time_prekeys
	WHERE (device_id, key_id) = (
		SELECT device_id, key_id FROM e2ee_one_time_prekeys WHERE device_id = $1
		ORDER BY key_id LIMIT 1 FOR UPDATE SKIP LOCKED)
	RETURNING key_id, public_key`

// getBundles: GET /v1/users/{id}/prekey-bundles[?device_id=] (session only).
// Each returned bundle consumes at most one one-time prekey of its device.
func (s *Service) getBundles(w http.ResponseWriter, r *http.Request) {
	p, ok := principal(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	uid, err := ids.ParseKind(r.PathValue("id"), ids.User)
	if err != nil {
		problem.Write(w, r, problem.New(problem.NotFound, "no such user"))
		return
	}
	var only *ids.UUID
	if v := r.URL.Query().Get("device_id"); v != "" {
		d, err := ids.ParseKind(v, ids.Device)
		if err != nil {
			problem.Write(w, r, problem.New(problem.BadRequest, "device_id is not a device id"))
			return
		}
		only = &d
	}
	bundles := []Bundle{}
	err = s.tx(ctx, func(tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE id = $1 AND deleted_at IS NULL)`, uid).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return problem.New(problem.NotFound, "no such user")
		}
		var onlyArg any
		if only != nil {
			onlyArg = *only
		}
		rows, err := tx.Query(ctx, eligibleDevices, uid, p.DeviceID, onlyArg)
		if err != nil {
			return err
		}
		type dev struct {
			id, cred ids.UUID
			ik, xsig []byte
		}
		var devs []dev
		for rows.Next() {
			var d dev
			if err := rows.Scan(&d.id, &d.cred, &d.ik, &d.xsig); err != nil {
				rows.Close()
				return err
			}
			devs = append(devs, d)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, d := range devs {
			spk, err := currentSPK(ctx, tx, d.id)
			if err != nil {
				return err
			}
			if spk == nil {
				continue // nothing to serve (never happens for enrolled devices)
			}
			b := Bundle{
				UserID: ids.Wire(ids.User, uid), DeviceID: ids.Wire(ids.Device, d.id),
				CredentialID: ids.Wire(ids.Credential, d.cred), IdentityKey: tagged("ed25519", d.ik),
				IdentityXsig: b64.EncodeToString(d.xsig), SignedPrekey: *spk,
			}
			var (
				keyID int64
				pub   []byte
			)
			switch err := tx.QueryRow(ctx, claimOneTime, d.id).Scan(&keyID, &pub); {
			case err == nil:
				b.OneTimePrekey = &OneTimePrekey{KeyID: uint32(keyID), Public: tagged("x25519", pub)}
			case errors.Is(err, pgx.ErrNoRows):
				// Exhausted: the bundle falls back to the signed prekey only.
			default:
				return err
			}
			bundles = append(bundles, b)
		}
		return nil
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user_id": ids.Wire(ids.User, uid), "bundles": bundles})
}
