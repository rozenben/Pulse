package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"pulse/services/internal/profile"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"pulse/services/internal/ids"
	"pulse/services/internal/outbox"
	"pulse/services/internal/problem"
	"pulse/services/internal/session"
)

// Onboarding states (onboarding_sessions.state).
const (
	StateOTPPending       = "OTP_PENDING"
	StateEnrolling        = "ENROLLING"
	StateAwaitingApproval = "AWAITING_APPROVAL"
	StateHold             = "HOLD"
	StateCompleted        = "COMPLETED"
	StateVetoed           = "VETOED"
	StateCancelled        = "CANCELLED"
	StateExpired          = "EXPIRED"
)

func terminalState(s string) bool {
	return s == StateCompleted || s == StateVetoed || s == StateCancelled || s == StateExpired
}

// proofJKT verifies the request's token-less DPoP proof (§6.14: "None
// (DPoP key)") and returns its key thumbprint.
func (s *Service) proofJKT(r *http.Request) (string, error) {
	proofs := r.Header.Values("DPoP")
	if len(proofs) != 1 || proofs[0] == "" {
		return "", problem.New(problem.SessionInvalid, "exactly one DPoP proof required")
	}
	jkt, err := s.d.Sessions.VerifyProof(r.Context(), proofs[0], r.Method, s.http.RequestHTU(r))
	if err != nil {
		return "", problem.New(problem.SessionInvalid, "DPoP proof invalid")
	}
	return jkt, nil
}

type startRequest struct {
	Handle string `json:"handle"`
	Device *struct {
		Model    string `json:"model"`
		Platform string `json:"platform"`
	} `json:"device,omitempty"`
}

// startOnboarding: POST /v1/onboarding/sessions. The response is identical
// for known and unknown handles (§6.14); whether an account exists is
// recorded server-side only and revealed after the OTP succeeds.
func (s *Service) startOnboarding(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	jkt, err := s.proofJKT(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var req startRequest
	if !decode(w, r, &req) {
		return
	}
	handle, channel, ok := normalizeHandle(req.Handle)
	if !ok {
		problem.Write(w, r, problem.New(problem.BadRequest, "handle must be an E.164 phone number or an email address"))
		return
	}
	model := ""
	if req.Device != nil && len(req.Device.Model) <= 80 {
		model = req.Device.Model
	}
	now := s.now()
	retry, err := s.d.OTP.ReserveSend(ctx, handle, now)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if retry > 0 {
		p := problem.New(problem.OTPRateLimited, "too many codes sent to this handle")
		p.RetryAfter = retry
		problem.Write(w, r, p)
		return
	}
	userID, err := s.lookupHandle(ctx, handle, channel)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	id := ids.NewV7(now)
	thumb, _ := b64.DecodeString(jkt)
	expires := now.Add(OnboardingTTL)
	if _, err := s.d.Pool.Exec(ctx, `INSERT INTO onboarding_sessions
		(id, user_id, dpop_key_thumb, otp_channel, otp_handle, device_model, created_at, expires_at)
		VALUES ($1,$2,$3,$4,$5,NULLIF($6,''),$7,$8)`,
		id, userID, thumb, channel, handle, model, now, expires); err != nil {
		s.fail(w, r, err)
		return
	}
	code, err := NewCode()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	wid := ids.Wire(ids.Onboarding, id)
	if err := s.d.OTP.Put(ctx, wid, handle, jkt, code, now); err != nil {
		s.fail(w, r, err)
		return
	}
	device := model
	if device == "" {
		device = "a new device"
	}
	s.notify(ctx, outbox.Message{Channel: channel, Recipient: handle, Kind: "otp", Body: map[string]any{
		"code": code, "onboarding_id": wid,
		"text": "Pulse code to set up a NEW DEVICE (" + device + "). Never share it. Pulse will never ask for it.",
	}})
	writeJSON(w, http.StatusCreated, map[string]any{
		"onboarding_id": wid,
		"state":         StateOTPPending,
		"otp": map[string]any{
			"channel": channel, "sent_to": maskHandle(handle, channel),
			"expires_in": int(OTPTTL / time.Second),
		},
		"expires_at": expires.UTC().Format(time.RFC3339),
	})
}

// lookupHandle returns the account owning a handle (NULL if none).
func (s *Service) lookupHandle(ctx context.Context, handle, channel string) (pgtype.UUID, error) {
	col := "email"
	if channel == outbox.SMS {
		col = "phone_e164"
	}
	var u pgtype.UUID
	err := s.d.Pool.QueryRow(ctx, `SELECT id FROM users WHERE `+col+` = $1 AND deleted_at IS NULL`, handle).Scan(&u)
	if errors.Is(err, pgx.ErrNoRows) {
		return pgtype.UUID{}, nil
	}
	return u, err
}

type onboardingRow struct {
	ID         ids.UUID
	UserID     pgtype.UUID
	Thumb      []byte
	Flow       *string
	State      string
	Handle     *string
	Credential pgtype.UUID
	HoldUntil  *time.Time
	Expires    time.Time
	Verified   []byte
}

const onboardingCols = `id, user_id, dpop_key_thumb, flow, state, otp_handle, credential_id, hold_until, expires_at, handles_verified`

func (o *onboardingRow) scan(row pgx.Row) error {
	return row.Scan(&o.ID, &o.UserID, &o.Thumb, &o.Flow, &o.State, &o.Handle, &o.Credential, &o.HoldUntil, &o.Expires, &o.Verified)
}

func (s *Service) loadOnboarding(ctx context.Context, q pgx.Row) (*onboardingRow, error) {
	var o onboardingRow
	if err := o.scan(q); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, problem.New(problem.NotFound, "no such onboarding session")
		}
		return nil, err
	}
	return &o, nil
}

// verifyOTP: POST /v1/onboarding/{id}/otp/verify. Success yields only an
// onboarding-scope token (INV-3, INV-14).
func (s *Service) verifyOTP(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	jkt, err := s.proofJKT(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var req struct {
		Code   string `json:"code"`
		Handle string `json:"handle,omitempty"`
	}
	if !decode(w, r, &req) {
		return
	}
	id, err := ids.ParseKind(r.PathValue("id"), ids.Onboarding)
	if err != nil {
		problem.Write(w, r, problem.New(problem.NotFound, "no such onboarding session"))
		return
	}
	o, err := s.loadOnboarding(ctx, s.d.Pool.QueryRow(ctx, `SELECT `+onboardingCols+` FROM onboarding_sessions WHERE id = $1`, id))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// The code is bound to the requesting DPoP key (§6.3 item 3); a proof
	// from another key is refused before any attempt is counted.
	if b64.EncodeToString(o.Thumb) != jkt {
		problem.Write(w, r, problem.New(problem.SessionInvalid, "DPoP key does not match this onboarding session"))
		return
	}
	now := s.now()
	if o.State != StateOTPPending || !now.Before(o.Expires) {
		problem.Write(w, r, problem.New(problem.Conflict, "onboarding session is not awaiting a code"))
		return
	}
	handle := *o.Handle
	if req.Handle != "" {
		if h, _, ok := normalizeHandle(req.Handle); !ok || h != handle {
			problem.Write(w, r, problem.New(problem.BadRequest, "no code was sent to that handle"))
			return
		}
	}
	if len(req.Code) != OTPDigits {
		problem.Write(w, r, problem.New(problem.OTPInvalid, "code must have %d digits", OTPDigits))
		return
	}
	wid := ids.Wire(ids.Onboarding, id)
	res, err := s.d.OTP.Check(ctx, wid, handle, jkt, req.Code, now)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	switch res {
	case OTPOk:
	case OTPLocked:
		problem.Write(w, r, problem.New(problem.OTPRateLimited, "too many wrong attempts; the code is locked"))
		return
	case OTPExpired:
		problem.Write(w, r, problem.New(problem.OTPInvalid, "code expired"))
		return
	case OTPMissing:
		problem.Write(w, r, problem.New(problem.OTPInvalid, "no live code for this session"))
		return
	default:
		problem.Write(w, r, problem.New(problem.OTPInvalid, "wrong code"))
		return
	}
	var flow any
	if !o.UserID.Valid {
		flow = "FIRST"
	}
	verified, _ := json.Marshal([]string{handle})
	tag, err := s.d.Pool.Exec(ctx, `UPDATE onboarding_sessions SET state = $2, flow = COALESCE($3, flow),
		handles_verified = $4 WHERE id = $1 AND state = $5`, id, StateEnrolling, flow, verified, StateOTPPending)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if tag.RowsAffected() != 1 {
		problem.Write(w, r, problem.New(problem.Conflict, "onboarding session changed concurrently"))
		return
	}
	var uid ids.UUID
	if o.UserID.Valid {
		uid = o.UserID.Bytes
	}
	toks, err := s.d.Sessions.IssueOnboarding(ctx, id, uid, jkt, o.Expires)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"onboarding_id": wid, "state": StateEnrolling, "flow": flow,
		"account_exists": o.UserID.Valid, "tokens": toks,
	})
}

// ownOnboardingID returns the onboarding id of the path if it is the
// principal's own session; any other id is reported as not found.
func ownOnboardingID(r *http.Request) (ids.UUID, error) {
	p, _ := session.FromContext(r.Context())
	id, err := ids.ParseKind(r.PathValue("id"), ids.Onboarding)
	if err != nil || id != p.OnboardingID {
		return ids.UUID{}, problem.New(problem.NotFound, "no such onboarding session")
	}
	return id, nil
}

// getOnboarding: GET /v1/onboarding/{id}.
func (s *Service) getOnboarding(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, err := ownOnboardingID(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	o, err := s.loadOnboarding(ctx, s.d.Pool.QueryRow(ctx, `SELECT `+onboardingCols+` FROM onboarding_sessions WHERE id = $1`, id))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := map[string]any{
		"onboarding_id": ids.Wire(ids.Onboarding, o.ID), "state": o.State, "flow": o.Flow,
		"hold_until": nil, "approvals": []any{}, "credential_id": nil, "credential_status": nil,
		"handles_verified": json.RawMessage(o.Verified),
		"expires_at":       o.Expires.UTC().Format(time.RFC3339),
	}
	if o.HoldUntil != nil {
		out["hold_until"] = o.HoldUntil.UTC().Format(time.RFC3339)
	}
	// The holder of an onboarding token has proved control of the handle by
	// OTP; the account's current display name is returned so sign-up can
	// prefill it (placeholder dev/review names are not).
	out["display_name"] = nil
	if o.UserID.Valid {
		var handle, display string
		if err := s.d.Pool.QueryRow(ctx, `SELECT handle, display_name FROM users WHERE id = $1`, o.UserID).
			Scan(&handle, &display); err == nil && !profile.IsPlaceholder(handle) && !profile.IsPlaceholder(display) {
			out["display_name"] = display
		}
	}
	if o.Credential.Valid {
		var st string
		if err := s.d.Pool.QueryRow(ctx, `SELECT status FROM credentials WHERE id = $1`, o.Credential).Scan(&st); err != nil {
			s.fail(w, r, err)
			return
		}
		out["credential_id"] = ids.Wire(ids.Credential, o.Credential.Bytes)
		out["credential_status"] = st
	}
	writeJSON(w, http.StatusOK, out)
}

// cancelOnboarding: DELETE /v1/onboarding/{id}. Revokes the pending
// credential (PENDING or HOLD) and ends the onboarding token.
func (s *Service) cancelOnboarding(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, err := ownOnboardingID(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	now := s.now()
	tx, err := s.d.Pool.Begin(ctx)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	defer tx.Rollback(ctx)
	o, err := s.loadOnboarding(ctx, tx.QueryRow(ctx, `SELECT `+onboardingCols+` FROM onboarding_sessions WHERE id = $1 FOR UPDATE`, id))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if terminalState(o.State) {
		problem.Write(w, r, problem.New(problem.Conflict, "onboarding session already %s", o.State))
		return
	}
	if _, err := tx.Exec(ctx, `UPDATE onboarding_sessions SET state = $2 WHERE id = $1`, o.ID, StateCancelled); err != nil {
		s.fail(w, r, err)
		return
	}
	if o.Credential.Valid {
		if err := revokeUnlisted(ctx, tx, o.Credential.Bytes, now, ReasonCancelled); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	if err := tx.Commit(ctx); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.d.Sessions.RevokeOnboarding(ctx, o.ID, ReasonCancelled); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// revokeUnlisted revokes a credential that never entered the ledger
// (PENDING or HOLD) together with its device. Such credentials were never
// published, so no ledger entry is written.
func revokeUnlisted(ctx context.Context, tx pgx.Tx, cred ids.UUID, now time.Time, reason string) error {
	var dev ids.UUID
	err := tx.QueryRow(ctx, `UPDATE credentials SET status = 'REVOKED', revoked_at = $2, revoke_reason = $3
		WHERE id = $1 AND status IN ('PENDING','HOLD') RETURNING device_id`, cred, now, reason).Scan(&dev)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE devices SET revoked_at = $2 WHERE id = $1 AND revoked_at IS NULL`, dev, now)
	return err
}
