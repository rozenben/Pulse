package auth

import (
	"net/http"
	"time"

	"pulse/services/internal/ids"
	"pulse/services/internal/outbox"
	"pulse/services/internal/problem"
	"pulse/services/internal/session"
)

// completeFirst runs the FIRST flow (§6.9): in one transaction the account,
// device and credential are created, the credential leaves PENDING for
// PROBATION (7 days), the genesis ADD is appended (self-signed by the
// enrollment binding, INV-20) and the E2EE keys are published. Only after
// commit is a full session issued and the onboarding token ended.
func (s *Service) completeFirst(w http.ResponseWriter, r *http.Request, p session.Principal, o *onboardingRow,
	m *material, username, display string) {
	ctx := r.Context()
	now := s.now()
	var channel string
	if err := s.d.Pool.QueryRow(ctx, `SELECT otp_channel FROM onboarding_sessions WHERE id = $1`, o.ID).Scan(&channel); err != nil {
		s.fail(w, r, err)
		return
	}
	tx, err := s.d.Pool.Begin(ctx)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	defer tx.Rollback(ctx)
	// Re-check the onboarding state under lock (concurrent verify / cancel).
	if _, err := s.principalOnboarding(ctx, tx.QueryRow(ctx,
		`SELECT `+onboardingCols+` FROM onboarding_sessions WHERE id = $1 FOR UPDATE`, o.ID)); err != nil {
		s.fail(w, r, err)
		return
	}
	user := ids.NewV7(now)
	var phone, email any
	if channel == outbox.SMS {
		phone = *o.Handle
	} else {
		email = *o.Handle
	}
	if _, err := tx.Exec(ctx, `INSERT INTO users (id, handle, display_name, phone_e164, email, created_at)
		VALUES ($1,$2,$3,$4,$5,$6)`, user, username, display, phone, email, now); err != nil {
		if isUnique(err) {
			problem.Write(w, r, problem.New(problem.HandleTaken, "username or handle already belongs to an account"))
			return
		}
		s.fail(w, r, err)
		return
	}
	dev, cred, err := insertDeviceCredential(ctx, tx, now, user, m, "PRIMARY", "FIRST", true)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	probationUntil := now.Add(FirstProbation)
	if _, err := tx.Exec(ctx, `UPDATE credentials SET status = 'PROBATION', probation_until = $2
		WHERE id = $1 AND status = 'PENDING'`, cred, probationUntil); err != nil {
		s.fail(w, r, err)
		return
	}
	signer := cred
	seq, head, err := AppendLedger(ctx, tx, now, Append{
		UserID: user, CredentialID: cred, DeviceID: dev, Event: EventAdd, Role: "PRIMARY",
		PublicKey: m.spki, IdentityKey: m.v.IdentityKey, Signer: &signer,
		AuthType: AuthEnrollBinding, AuthDigest: domainHash(DomainEnrollBind, m.bindingJCS),
		Signature: m.bindingSig, AuthDoc: m.bindingJCS,
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if _, err := tx.Exec(ctx, `UPDATE onboarding_sessions SET state = $2, user_id = $3, credential_id = $4,
		requested_role = 'PRIMARY', completed_at = $5 WHERE id = $1`, o.ID, StateCompleted, user, cred, now); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		if isUnique(err) {
			problem.Write(w, r, problem.New(problem.HandleTaken, "username or handle already belongs to an account"))
			return
		}
		s.fail(w, r, err)
		return
	}
	// The onboarding token is single-purpose: end it, then issue the
	// device session bound to the same DPoP key.
	if err := s.d.Sessions.RevokeOnboarding(ctx, o.ID, "ONBOARDING_COMPLETED"); err != nil {
		s.fail(w, r, err)
		return
	}
	toks, err := s.d.Sessions.IssueSession(ctx, session.SessionParams{
		UserID: user, DeviceID: dev, CredentialID: cred, DeviceKind: session.KindSigning, JKT: p.JKT,
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	uw, cw, dw := ids.Wire(ids.User, user), ids.Wire(ids.Credential, cred), ids.Wire(ids.Device, dev)
	s.notify(ctx, outbox.Message{Channel: channel, Recipient: *o.Handle, Kind: "ledger.change", Body: map[string]any{
		"user_id": uw, "event": EventAdd, "credential_id": cw, "ledger_seq": seq,
		"text": "A new Pulse account was created on " + deviceLabel(m) + ".",
	}})
	writeJSON(w, http.StatusCreated, map[string]any{
		"user_id": uw, "device_id": dw, "credential_id": cw, "status": "PROBATION", "role": "PRIMARY",
		"flow": "FIRST", "probation_until": probationUntil.UTC().Format(time.RFC3339),
		"ledger_seq": seq, "ledger_head": hashWire(head), "tokens": toks,
	})
}

func deviceLabel(m *material) string {
	if m.bv.Device.Name != "" {
		return m.bv.Device.Name
	}
	if m.bv.Device.Model != "" {
		return m.bv.Device.Model
	}
	return "a new device"
}

// pendingExisting enrolls a device for an existing account: the credential
// is PENDING (not in the ledger, keys unpublished, no session) until a flow
// A/B/C approval moves it on (M18/M19).
func (s *Service) pendingExisting(w http.ResponseWriter, r *http.Request, o *onboardingRow, m *material, role string) {
	ctx := r.Context()
	now := s.now()
	tx, err := s.d.Pool.Begin(ctx)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	defer tx.Rollback(ctx)
	if _, err := s.principalOnboarding(ctx, tx.QueryRow(ctx,
		`SELECT `+onboardingCols+` FROM onboarding_sessions WHERE id = $1 FOR UPDATE`, o.ID)); err != nil {
		s.fail(w, r, err)
		return
	}
	user := ids.UUID(o.UserID.Bytes)
	dev, cred, err := insertDeviceCredential(ctx, tx, now, user, m, role, "", false)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if _, err := tx.Exec(ctx, `UPDATE onboarding_sessions SET state = $2, credential_id = $3, requested_role = $4
		WHERE id = $1`, o.ID, StateAwaitingApproval, cred, role); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"user_id": ids.Wire(ids.User, user), "device_id": ids.Wire(ids.Device, dev),
		"credential_id": ids.Wire(ids.Credential, cred), "status": "PENDING", "role": role,
		"onboarding_state": StateAwaitingApproval,
	})
}
