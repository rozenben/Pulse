package auth

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"pulse/services/internal/bavclient"
	"pulse/services/internal/gated"
	"pulse/services/internal/gateway"
	"pulse/services/internal/ids"
	"pulse/services/internal/outbox"
	"pulse/services/internal/problem"
	"pulse/services/internal/session"
)

// RevokeContent is the JCS object hashed into a DEVICE_REVOKE content_hash.
func RevokeContent(deviceWire string) map[string]any { return map[string]any{"device_id": deviceWire} }

// revokeInTx revokes a credential (if any) and its device, records the
// authorizing assertion and clears the device's inbox and pending rows
// (DESIGN §6.10, §17.6). The caller holds users FOR UPDATE.
func (s *Service) revokeInTx(ctx context.Context, tx pgx.Tx, now time.Time, cred ids.UUID, dev ids.UUID,
	mgmt string, assertion ids.UUID, revoker ids.UUID) error {
	if cred != (ids.UUID{}) {
		if _, err := tx.Exec(ctx, `UPDATE credentials SET status = 'REVOKED', revoked_at = $2, revoke_reason = $3
			WHERE id = $1 AND status <> 'REVOKED'`, cred, now, mgmt); err != nil {
			return fmt.Errorf("revoke credential: %w", err)
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE devices SET revoked_at = $2 WHERE id = $1 AND revoked_at IS NULL`, dev, now); err != nil {
		return fmt.Errorf("revoke device: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE session_families SET revoked_at = $2, revoke_reason = 'DEVICE_REVOKED'
		WHERE device_id = $1 AND revoked_at IS NULL`, dev, now); err != nil {
		return fmt.Errorf("revoke sessions: %w", err)
	}
	var credArg any
	if cred != (ids.UUID{}) {
		credArg = cred
	}
	if _, err := tx.Exec(ctx, `INSERT INTO device_revocations (device_id, credential_id, assertion_id, mgmt_type,
		revoker_credential_id, created_at) VALUES ($1,$2,$3,$4,$5,$6)`, dev, credArg, assertion, mgmt, revoker, now); err != nil {
		return fmt.Errorf("revocation record: %w", err)
	}
	return clearDeviceQueue(ctx, tx, dev)
}

// clearDeviceQueue deletes a device's inbox and pending rows and drops
// messages whose delivery set is now empty.
func clearDeviceQueue(ctx context.Context, tx pgx.Tx, dev ids.UUID) error {
	if _, err := tx.Exec(ctx, `DELETE FROM device_inbox WHERE device_id = $1`, dev); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `WITH p AS (DELETE FROM message_pending WHERE device_id = $1 RETURNING message_id)
		DELETE FROM queued_messages q WHERE q.message_id IN (SELECT message_id FROM p)
		AND NOT EXISTS (SELECT 1 FROM message_pending mp WHERE mp.message_id = q.message_id AND mp.device_id <> $1)`, dev)
	return err
}

// afterRevoke kills sessions and pushes the status change to the BAV cache.
func (s *Service) afterRevoke(ctx context.Context, cred ids.UUID, dev ids.UUID) {
	if _, err := s.d.Sessions.RevokeDevice(ctx, dev, "DEVICE_REVOKED"); err != nil {
		log.Printf("auth: revoke sessions %s: %v", dev, err)
	}
	if s.d.Invalidator != nil && cred != (ids.UUID{}) {
		if err := s.d.Invalidator.InvalidateCredential(ctx, ids.Wire(ids.Credential, cred)); err != nil {
			log.Printf("auth: invalidate %s: %v", cred, err)
		}
	}
}

// revokeDevice is DELETE /v1/devices/{id} (DEVICE_REVOKE).
func (s *Service) revokeDevice(w http.ResponseWriter, r *http.Request, g *gateway.GatedRequest) {
	resp, err := s.doRevoke(r.Context(), r.PathValue("id"), g)
	gateway.WriteResult(w, r, resp, err)
}

func (s *Service) doRevoke(ctx context.Context, idWire string, g *gateway.GatedRequest) (*gated.Response, error) {
	if s.d.Exec == nil {
		return nil, problem.New(problem.BAVUnavailable, "write path unavailable")
	}
	p := g.Principal
	dev, err := ids.ParseKind(idWire, ids.Device)
	if err != nil {
		return nil, problem.New(problem.NotFound, "no such device")
	}
	dw := ids.Wire(ids.Device, dev)
	ch, err := contentHash(RevokeContent(dw))
	if err != nil {
		return nil, err
	}
	auth, err := parseNativeEnvelope(g.Assertion)
	if err != nil {
		return nil, err
	}
	tgt := bavclient.Target{Type: "device", ID: dw}
	var revokedCred ids.UUID
	lookupDev := func(ctx context.Context, q gated.Querier, lock bool) (cred ids.UUID, status string, err error) {
		var owner ids.UUID
		var revoked *time.Time
		var c *ids.UUID
		var st *string
		sql := `SELECT d.user_id, d.revoked_at, c.id, c.status FROM devices d
			LEFT JOIN credentials c ON c.device_id = d.id AND c.status <> 'REVOKED' WHERE d.id = $1`
		if lock {
			sql += ` FOR UPDATE OF d`
		}
		err = q.QueryRow(ctx, sql, dev).Scan(&owner, &revoked, &c, &st)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && owner != p.UserID) {
			return cred, "", problem.New(problem.NotFound, "no such device")
		}
		if err != nil {
			return cred, "", err
		}
		if revoked != nil {
			return cred, "", problem.New(problem.Conflict, "device already revoked")
		}
		if c != nil {
			cred, status = *c, *st
		}
		return cred, status, nil
	}
	resp, err := s.d.Exec.Run(ctx, gated.Action{
		Principal: p, ActionType: "DEVICE_REVOKE", Envelope: g.Assertion, Target: &tgt, ContentHash: ch,
		Authorize: func(ctx context.Context) error {
			_, _, err := lookupDev(ctx, s.d.Pool, false)
			return err
		},
		Persist: func(ctx context.Context, tx pgx.Tx, v *gated.Verified) (*gated.Result, error) {
			now := s.now()
			signer, err := ids.ParseKind(v.CredentialID, ids.Credential)
			if err != nil {
				return nil, err
			}
			digest, err := rawDigest(v.Digest)
			if err != nil {
				return nil, err
			}
			// Any ACTIVE credential may revoke (§6.6); re-checked under the lock.
			if err := lockAccountAndSigner(ctx, tx, p.UserID, signer, false, false); err != nil {
				return nil, err
			}
			cred, status, err := lookupDev(ctx, tx, true)
			if err != nil {
				return nil, err
			}
			if cred == signer {
				return nil, problem.New(problem.Conflict, "a credential cannot revoke itself here")
			}
			if err := s.revokeInTx(ctx, tx, now, cred, dev, "DEVICE_REVOKE", v.AssertionUUID, signer); err != nil {
				return nil, err
			}
			body := map[string]any{"device_id": dw, "status": "REVOKED"}
			if status == "PROBATION" || status == "ACTIVE" || status == "FROZEN" {
				seq, _, err := AppendLedger(ctx, tx, now, Append{UserID: p.UserID, CredentialID: cred, DeviceID: dev,
					Event: EventRevoke, Signer: &signer, AuthType: AuthMgmtAssertion, AuthDigest: digest,
					Signature: auth.Signature, AuthDoc: auth.Doc})
				if err != nil {
					return nil, fmt.Errorf("ledger: %w", err)
				}
				body["ledger_seq"] = seq
			}
			if cred != (ids.UUID{}) {
				body["credential_id"] = ids.Wire(ids.Credential, cred)
				revokedCred = cred
			}
			return &gated.Result{Status: http.StatusOK, ResourceID: dw, Body: body}, nil
		},
		Lookup: func(ctx context.Context, q gated.Querier, v *gated.Verified) (*gated.Result, bool, error) {
			var n int
			if err := q.QueryRow(ctx, `SELECT count(*) FROM device_revocations WHERE assertion_id = $1`, v.AssertionUUID).Scan(&n); err != nil {
				return nil, false, err
			}
			if n == 0 {
				return nil, false, nil
			}
			return &gated.Result{Status: http.StatusOK, Body: map[string]any{"device_id": dw, "status": "REVOKED", "replayed": true}}, true, nil
		},
		Event: func(v *gated.Verified, r *gated.Result) *gated.Event {
			return &gated.Event{Stream: "devices", Type: "device.revoked", Data: map[string]any{
				"user_id": ids.Wire(ids.User, p.UserID), "device_id": dw}}
		},
	})
	if err != nil {
		return nil, err
	}
	if _, replayed := resp.Body["replayed"]; !replayed {
		nctx := notifyCtx(ctx)
		s.afterRevoke(nctx, revokedCred, dev)
		s.notifyAccount(nctx, p.UserID, "ledger.change", map[string]any{"event": "DEVICE_REVOKE", "device_id": dw,
			"text": "A device was removed from your Pulse account."}, dev)
	}
	return resp, nil
}

// listDevices is GET /v1/devices.
func (s *Service) listDevices(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, _ := session.FromContext(ctx)
	rows, err := s.d.Pool.Query(ctx, `SELECT d.id, d.kind, d.platform, d.name, d.last_seen_at, d.revoked_at,
		c.id, c.role, c.status, c.probation_until FROM devices d
		LEFT JOIN LATERAL (SELECT id, role, status, probation_until FROM credentials
			WHERE device_id = d.id ORDER BY created_at DESC LIMIT 1) c ON true
		WHERE d.user_id = $1 ORDER BY d.created_at`, p.UserID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var (
			id             ids.UUID
			kind, platform string
			name           *string
			seen, revoked  *time.Time
			cred           *ids.UUID
			role, status   *string
			probation      *time.Time
		)
		if err := rows.Scan(&id, &kind, &platform, &name, &seen, &revoked, &cred, &role, &status, &probation); err != nil {
			s.fail(w, r, err)
			return
		}
		d := map[string]any{"id": ids.Wire(ids.Device, id), "kind": kind, "platform": platform, "name": name,
			"revoked": revoked != nil, "current": id == p.DeviceID}
		if seen != nil {
			d["last_seen_at"] = seen.UTC().Format(time.RFC3339)
		}
		if cred != nil {
			d["credential_id"] = ids.Wire(ids.Credential, *cred)
			d["role"], d["status"] = *role, *status
			if probation != nil {
				d["probation_until"] = probation.UTC().Format(time.RFC3339)
			}
		} else {
			d["role"] = RoleCompanion
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": out})
}

// notifyAccount tells every verified handle and live device of a change
// (DESIGN §6.9: every ledger change notifies all devices and handles).
// also lists devices to push to even though they are no longer live (the
// device a change just revoked is told too).
func (s *Service) notifyAccount(ctx context.Context, user ids.UUID, kind string, body map[string]any, also ...ids.UUID) {
	ctx = notifyCtx(ctx)
	var phone, email *string
	if err := s.d.Pool.QueryRow(ctx, `SELECT phone_e164, email FROM users WHERE id = $1`, user).Scan(&phone, &email); err != nil {
		log.Printf("auth: notifyAccount %s: %v", user, err)
		return
	}
	if phone != nil {
		s.notify(ctx, outbox.Message{Channel: outbox.SMS, Recipient: *phone, Kind: kind, Body: body})
	}
	if email != nil {
		s.notify(ctx, outbox.Message{Channel: outbox.Email, Recipient: *email, Kind: kind, Body: body})
	}
	rows, err := s.d.Pool.Query(ctx, `SELECT id FROM devices WHERE user_id = $1 AND revoked_at IS NULL`, user)
	if err != nil {
		return
	}
	var devs []ids.UUID
	for rows.Next() {
		var d ids.UUID
		if rows.Scan(&d) == nil {
			devs = append(devs, d)
		}
	}
	rows.Close()
	for _, a := range also {
		if !slices.Contains(devs, a) {
			devs = append(devs, a)
		}
	}
	for _, d := range devs {
		s.notify(ctx, outbox.Message{Channel: outbox.Push, Recipient: ids.Wire(ids.Device, d), Kind: kind, Body: body})
	}
}
