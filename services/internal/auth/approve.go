package auth

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"pulse/services/internal/bavclient"
	"pulse/services/internal/gated"
	"pulse/services/internal/gateway"
	"pulse/services/internal/ids"
	"pulse/services/internal/jcs"
	"pulse/services/internal/problem"
)

// Caps (DESIGN §6.5, INV-17).
const (
	MaxSigning    = 4
	MaxLinked     = 3
	MaxCompanions = 4
)

// mgmtAuth is the part of a management envelope the ledger records.
type mgmtAuth struct {
	Doc       []byte // JCS(signed_payload)
	Signature []byte // DER
}

// parseNativeEnvelope extracts the ledger authorization. Ledger-writing
// approvals must be native (the ledger verifier checks a plain ECDSA
// signature over the digest; see DEVIATIONS).
func parseNativeEnvelope(env json.RawMessage) (*mgmtAuth, error) {
	var e struct {
		Format        string          `json:"format"`
		SignedPayload json.RawMessage `json:"signed_payload"`
		Signature     string          `json:"signature"`
	}
	if err := json.Unmarshal(env, &e); err != nil || len(e.SignedPayload) == 0 {
		return nil, problem.New(problem.AssertionMalformed, "malformed action_assertion")
	}
	if e.Format != "pulse-native-v1" {
		return nil, problem.New(problem.RoleNotPermitted, "device-ledger approvals must be signed by a native ASK")
	}
	doc, err := jcs.Transform(e.SignedPayload)
	if err != nil {
		return nil, problem.New(problem.AssertionMalformed, "signed_payload not canonicalizable")
	}
	sig, err := b64.DecodeString(e.Signature)
	if err != nil {
		return nil, problem.New(problem.AssertionMalformed, "signature encoding")
	}
	return &mgmtAuth{Doc: doc, Signature: sig}, nil
}

func rawDigest(d string) ([]byte, error) {
	h, ok := strings.CutPrefix(d, "sha256:")
	b, err := hex.DecodeString(h)
	if !ok || err != nil || len(b) != 32 {
		return nil, fmt.Errorf("bad digest %q", d)
	}
	return b, nil
}

// checkCaps enforces INV-17 for adding a device of the given kind/role.
// excludeCred is a credential leaving the signing set in the same step.
func checkCaps(ctx context.Context, q gated.Querier, user ids.UUID, kind, role string, excludeCred *ids.UUID) error {
	var signing, linked, companions int
	var strict bool
	if err := q.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM credentials WHERE user_id = $1 AND status IN ('HOLD','PROBATION','ACTIVE','FROZEN') AND id IS DISTINCT FROM $2),
		(SELECT count(*) FROM credentials WHERE user_id = $1 AND role = 'LINKED' AND status IN ('HOLD','PROBATION','ACTIVE','FROZEN') AND id IS DISTINCT FROM $2),
		(SELECT count(*) FROM devices WHERE user_id = $1 AND kind = 'COMPANION' AND revoked_at IS NULL),
		(SELECT coalesce(strict_single_device, false) FROM users WHERE id = $1)`, user, excludeCred).
		Scan(&signing, &linked, &companions, &strict); err != nil {
		return err
	}
	switch {
	case kind == KindCompanionDv:
		if companions >= MaxCompanions {
			return problem.New(problem.DeviceLimit, "at most %d companion devices", MaxCompanions)
		}
	case role == "LINKED":
		if strict {
			return problem.New(problem.DeviceLimit, "strict single-device mode is on")
		}
		if linked >= MaxLinked {
			return problem.New(problem.DeviceLimit, "at most %d linked devices", MaxLinked)
		}
		fallthrough
	default:
		if signing >= MaxSigning {
			return problem.New(problem.DeviceLimit, "at most %d signing credentials", MaxSigning)
		}
	}
	return nil
}

func loadLink(ctx context.Context, q gated.Querier, id ids.UUID, lock bool) (*linkSession, error) {
	sql := `SELECT ` + linkCols + ` FROM link_sessions WHERE id = $1`
	if lock {
		sql += ` FOR UPDATE`
	}
	return scanLink(q.QueryRow(ctx, sql, id))
}

func (s *Service) linkOpen(l *linkSession) error {
	if l.State != "OPEN" || !s.now().Before(l.Expires) {
		return problem.New(problem.LinkSessionExpired, "link session is no longer open")
	}
	return nil
}

// approveLink is POST /v1/devices/link-sessions/{id}/approve (flow A).
func (s *Service) approveLink(w http.ResponseWriter, r *http.Request, g *gateway.GatedRequest) {
	resp, err := s.doApprove(r.Context(), r.PathValue("id"), g)
	gateway.WriteResult(w, r, resp, err)
}

func (s *Service) doApprove(ctx context.Context, idWire string, g *gateway.GatedRequest) (*gated.Response, error) {
	if s.d.Exec == nil {
		return nil, problem.New(problem.BAVUnavailable, "write path unavailable")
	}
	p := g.Principal
	lid, err := ids.ParseKind(idWire, ids.LinkSession)
	if err != nil {
		return nil, problem.New(problem.NotFound, "no such link session")
	}
	l, err := loadLink(ctx, s.d.Pool, lid, false)
	if err != nil {
		return nil, err
	}
	if l.UserID != p.UserID {
		return nil, problem.New(problem.NotFound, "no such link session")
	}
	lw := ids.Wire(ids.LinkSession, l.ID)
	mt := l.mgmtType()
	ch, err := contentHash(ApprovalContent(lw, l.Kind, l.roleLabel(), l.KeyHash))
	if err != nil {
		return nil, err
	}
	auth, err := parseNativeEnvelope(g.Assertion)
	if err != nil {
		return nil, err
	}
	tgt := bavclient.Target{Type: "link_session", ID: lw}
	var oldCred *ids.UUID
	var oldDev ids.UUID
	body := func(cred, dev ids.UUID, role, status string, prob *time.Time, seq int64) map[string]any {
		b := map[string]any{"link_session_id": lw, "kind": l.Kind, "role": role, "status": status,
			"device_id": ids.Wire(ids.Device, dev)}
		if l.CredentialID != nil {
			b["credential_id"] = ids.Wire(ids.Credential, cred)
		}
		if prob != nil {
			b["probation_ends_at"] = prob.UTC().Format(time.RFC3339)
		}
		if seq > 0 {
			b["ledger_seq"] = seq
		}
		return b
	}
	resp, err := s.d.Exec.Run(ctx, gated.Action{
		Principal: p, ActionType: mt, Envelope: g.Assertion, Target: &tgt, ContentHash: ch,
		Authorize: func(ctx context.Context) error {
			if err := s.linkOpen(l); err != nil {
				return err
			}
			var exclude *ids.UUID
			if mt == "PRIMARY_TRANSFER" {
				c := p.CredentialID
				exclude = &c
			}
			return checkCaps(ctx, s.d.Pool, p.UserID, l.Kind, l.roleLabel(), exclude)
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
			// DEVICE_LINK and PRIMARY_TRANSFER are primary-only and blocked
			// by an account freeze (§6.5, §6.10); re-checked under the lock.
			if err := lockAccountAndSigner(ctx, tx, p.UserID, signer, true, true); err != nil {
				return nil, err
			}
			// Lock order: users, signer, onboarding session, link session,
			// pending credential (the same order as link creation and the
			// onboarding expiry job, so they cannot deadlock with approval).
			if _, err := tx.Exec(ctx, `SELECT 1 FROM onboarding_sessions WHERE id = $1 FOR UPDATE`, l.OnboardingID); err != nil {
				return nil, err
			}
			l2, err := loadLink(ctx, tx, l.ID, true)
			if err != nil {
				return nil, err
			}
			if err := s.linkOpen(l2); err != nil {
				return nil, err
			}
			var exclude *ids.UUID
			if mt == "PRIMARY_TRANSFER" {
				exclude = &signer
			}
			if err := checkCaps(ctx, tx, p.UserID, l2.Kind, l2.roleLabel(), exclude); err != nil {
				return nil, err
			}
			app := Append{UserID: p.UserID, Signer: &signer, AuthType: AuthMgmtAssertion,
				AuthDigest: digest, Signature: auth.Signature, AuthDoc: auth.Doc}
			var res map[string]any
			var devID ids.UUID
			var credID *ids.UUID
			switch {
			case l2.Kind == KindCompanionDv:
				devID = ids.NewV7(now)
				var keys any
				if l2.Keys != nil {
					keys = l2.Keys
				}
				if _, err := tx.Exec(ctx, `INSERT INTO devices (id, user_id, platform, kind, e2ee_identity_key,
					e2ee_key_cross_sig, e2ee_keys, e2ee_published_at, name, created_at, last_seen_at)
					VALUES ($1,$2,$3,'COMPANION',$4,$5,$6,$7,$8,$7,$7)`,
					devID, p.UserID, *l2.Platform, l2.IdentityKey, l2.IdentitySig, keys, now, l2.Name); err != nil {
					return nil, fmt.Errorf("companion insert: %w", err)
				}
				res = body(ids.UUID{}, devID, RoleCompanion, "LINKED", nil, 0)
			default:
				c := *l2.CredentialID
				credID = &c
				var status, kind string
				var spki, ik []byte
				if err := tx.QueryRow(ctx, `SELECT c.status, c.kind, c.device_id, c.public_key_spki, d.e2ee_identity_key
					FROM credentials c JOIN devices d ON d.id = c.device_id WHERE c.id = $1 FOR UPDATE OF c`, c).
					Scan(&status, &kind, &devID, &spki, &ik); err != nil {
					return nil, err
				}
				if status != "PENDING" {
					return nil, problem.New(problem.LinkSessionExpired, "credential is %s, not PENDING", status)
				}
				role := *l2.Role
				if mt == "PRIMARY_TRANSFER" {
					if err := tx.QueryRow(ctx, `SELECT device_id FROM credentials WHERE id = $1`, signer).Scan(&oldDev); err != nil {
						return nil, err
					}
					oldCred = &signer
					if err := s.revokeInTx(ctx, tx, now, signer, oldDev, "PRIMARY_TRANSFER", v.AssertionUUID, signer); err != nil {
						return nil, err
					}
				}
				prob := now.Add(FlowAProbation)
				if _, err := tx.Exec(ctx, `UPDATE credentials SET status = 'PROBATION', role = $2, probation_until = $3,
					approved_by_credential_id = $4, onboarding_flow = 'A' WHERE id = $1`, c, role, prob, signer); err != nil {
					return nil, fmt.Errorf("activate: %w", err)
				}
				if _, err := tx.Exec(ctx, `UPDATE devices SET e2ee_published_at = $2 WHERE id = $1`, devID, now); err != nil {
					return nil, err
				}
				a := app
				a.CredentialID, a.DeviceID, a.Role, a.PublicKey = c, devID, role, spki
				a.IdentityKey = "ed25519:" + b64.EncodeToString(ik)
				a.Event = EventAdd
				if mt == "PRIMARY_TRANSFER" {
					a.Event = EventPromote
				}
				seq, _, err := AppendLedger(ctx, tx, now, a)
				if err != nil {
					return nil, fmt.Errorf("ledger: %w", err)
				}
				if mt == "PRIMARY_TRANSFER" {
					rv := app
					rv.CredentialID, rv.DeviceID, rv.Event = signer, oldDev, EventRevoke
					if seq, _, err = AppendLedger(ctx, tx, now, rv); err != nil {
						return nil, fmt.Errorf("ledger revoke: %w", err)
					}
				}
				res = body(c, devID, role, "PROBATION", &prob, seq)
			}
			if _, err := tx.Exec(ctx, `INSERT INTO device_approvals (assertion_id, mgmt_type, user_id,
				approver_credential_id, link_session_id, credential_id, device_id, created_at)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, v.AssertionUUID, mt, p.UserID, signer, l2.ID, credID, devID, now); err != nil {
				return nil, fmt.Errorf("approval: %w", err)
			}
			if _, err := tx.Exec(ctx, `UPDATE link_sessions SET state = 'APPROVED', approval_assertion_id = $2,
				device_id = $3 WHERE id = $1`, l2.ID, v.AssertionUUID, devID); err != nil {
				return nil, err
			}
			if _, err := tx.Exec(ctx, `UPDATE onboarding_sessions SET state = 'COMPLETED', flow = 'A', device_id = $2
				WHERE id = $1`, l2.OnboardingID, devID); err != nil {
				return nil, err
			}
			return &gated.Result{Status: http.StatusOK, ResourceID: ids.Wire(ids.Device, devID), Body: res}, nil
		},
		Lookup: func(ctx context.Context, q gated.Querier, v *gated.Verified) (*gated.Result, bool, error) {
			var dev ids.UUID
			err := q.QueryRow(ctx, `SELECT device_id FROM device_approvals WHERE assertion_id = $1`, v.AssertionUUID).Scan(&dev)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, false, nil
			}
			if err != nil {
				return nil, false, err
			}
			return &gated.Result{Status: http.StatusOK, Body: map[string]any{"link_session_id": lw,
				"device_id": ids.Wire(ids.Device, dev), "replayed": true}}, true, nil
		},
		Event: func(v *gated.Verified, r *gated.Result) *gated.Event {
			return &gated.Event{Stream: "devices", Type: "device.linked", Data: map[string]any{
				"user_id": ids.Wire(ids.User, p.UserID), "mgmt_type": mt, "link_session_id": lw}}
		},
	})
	if err != nil {
		return nil, err
	}
	if _, replayed := resp.Body["replayed"]; !replayed {
		nctx := notifyCtx(ctx)
		if oldCred != nil {
			s.afterRevoke(nctx, *oldCred, oldDev)
		}
		// §6.9: every ledger change notifies all verified handles and all
		// devices, including the old primary a transfer just retired.
		nb := map[string]any{"event": mt, "link_session_id": lw, "device_id": resp.Body["device_id"],
			"text": "A device was added to your Pulse account."}
		var also []ids.UUID
		if oldCred != nil {
			nb["revoked_device_id"] = ids.Wire(ids.Device, oldDev)
			nb["text"] = "Your Pulse account's primary device was changed."
			also = append(also, oldDev)
		}
		s.notifyAccount(nctx, p.UserID, "ledger.change", nb, also...)
	}
	return resp, nil
}
