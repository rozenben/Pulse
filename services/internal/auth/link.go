package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"pulse/services/internal/ids"
	"pulse/services/internal/jcs"
	"pulse/services/internal/problem"
	"pulse/services/internal/session"
)

// Flow A parameters (DESIGN §6.9, digest §12).
const (
	LinkSessionTTL  = 5 * time.Minute
	FlowAProbation  = 24 * time.Hour
	DomainCompanion = "PULSE-COMPANION-v1"
	KindSigningDev  = "SIGNING"
	KindCompanionDv = "COMPANION"
	RoleCompanion   = "COMPANION" // role label in the approval content
)

// linkSession is a link_sessions row.
type linkSession struct {
	ID, UserID, OnboardingID ids.UUID
	Kind                     string
	CredentialID             *ids.UUID
	Role                     *string
	KeyHash                  []byte
	Platform                 *string
	IdentityKey, IdentitySig []byte
	Keys                     []byte
	Name                     *string
	State                    string
	Expires                  time.Time
}

const linkCols = `id, user_id, onboarding_id, device_kind, credential_id, requested_role, key_hash,
	companion_platform, companion_identity_key, companion_identity_sig, companion_keys, companion_name, state, expires_at`

func scanLink(row pgx.Row) (*linkSession, error) {
	var l linkSession
	err := row.Scan(&l.ID, &l.UserID, &l.OnboardingID, &l.Kind, &l.CredentialID, &l.Role, &l.KeyHash,
		&l.Platform, &l.IdentityKey, &l.IdentitySig, &l.Keys, &l.Name, &l.State, &l.Expires)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, problem.New(problem.NotFound, "no such link session")
	}
	return &l, err
}

// roleLabel is the role named in the approval content.
func (l *linkSession) roleLabel() string {
	if l.Kind == KindCompanionDv {
		return RoleCompanion
	}
	return *l.Role
}

// mgmtType is server-derived from the link session (never the client's
// claim): a PRIMARY request is a transfer, anything else a link.
func (l *linkSession) mgmtType() string {
	if l.Kind == KindSigningDev && *l.Role == "PRIMARY" {
		return "PRIMARY_TRANSFER"
	}
	return "DEVICE_LINK"
}

// ApprovalContent is the JCS object whose SHA-256 is the approval's
// content_hash: it binds the primary's signature to this link session, the
// device kind, the requested role and the new key shown in the QR code.
func ApprovalContent(linkWire, kind, role string, keyHash []byte) map[string]any {
	return map[string]any{"link_session_id": linkWire, "kind": kind, "role": role, "key_hash": hashWire(keyHash)}
}

func contentHash(v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	c, err := jcs.Transform(raw)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(c)
	return hashWire(h[:]), nil
}

type companionRequest struct {
	Kind        string          `json:"kind"`
	Platform    string          `json:"platform"`
	IdentityKey string          `json:"identity_key"`
	IdentitySig string          `json:"identity_sig"`
	E2EE        json.RawMessage `json:"e2ee,omitempty"`
	Name        string          `json:"name,omitempty"`
}

// CompanionStatement is what a companion's E2EE identity key signs: it
// binds the key to the account, the onboarding attempt and the DPoP key.
func CompanionStatement(userWire, onboardingWire, identityKey, jkt string) ([]byte, error) {
	raw, err := json.Marshal(map[string]any{"user_id": userWire, "onboarding_id": onboardingWire,
		"identity_key": identityKey, "dpop_jkt": jkt})
	if err != nil {
		return nil, err
	}
	body, err := jcs.Transform(raw)
	if err != nil {
		return nil, err
	}
	return append(append([]byte(DomainCompanion), 0), body...), nil
}

// createLinkSession is POST /v1/devices/link-sessions (onboarding token):
// the QR payload of flow A step 2. A SIGNING session needs the onboarding's
// PENDING credential; a COMPANION session carries the companion's signed
// E2EE identity key. Opening a new session cancels the previous one.
func (s *Service) createLinkSession(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, _ := session.FromContext(ctx)
	var req companionRequest
	if !decode(w, r, &req) {
		return
	}
	now := s.now()
	tx, err := s.d.Pool.Begin(ctx)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	defer tx.Rollback(ctx)
	o, err := s.loadOnboarding(ctx, tx.QueryRow(ctx,
		`SELECT `+onboardingCols+` FROM onboarding_sessions WHERE id = $1 FOR UPDATE`, p.OnboardingID))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !o.UserID.Valid || !now.Before(o.Expires) {
		problem.Write(w, r, problem.New(problem.Conflict, "linking needs a live onboarding for an existing account"))
		return
	}
	user := ids.UUID(o.UserID.Bytes)
	l := linkSession{ID: ids.NewV7(now), UserID: user, OnboardingID: o.ID, State: "OPEN", Expires: now.Add(LinkSessionTTL)}
	body := map[string]any{}
	switch req.Kind {
	case "", KindSigningDev:
		if req.Platform != "" || req.IdentityKey != "" || req.IdentitySig != "" || len(req.E2EE) > 0 || req.Name != "" {
			problem.Write(w, r, problem.New(problem.BadRequest, "companion fields on a SIGNING link session"))
			return
		}
		if o.State != StateAwaitingApproval || !o.Credential.Valid {
			problem.Write(w, r, problem.New(problem.Conflict, "enroll the device (credential PENDING) before linking"))
			return
		}
		oc := ids.UUID(o.Credential.Bytes)
		var (
			status, role string
			spki         []byte
			model, name  *string
		)
		if err := tx.QueryRow(ctx, `SELECT c.status, c.role, c.public_key_spki, d.model, d.name
			FROM credentials c JOIN devices d ON d.id = c.device_id WHERE c.id = $1`, oc).
			Scan(&status, &role, &spki, &model, &name); err != nil {
			s.fail(w, r, err)
			return
		}
		if status != "PENDING" {
			problem.Write(w, r, problem.New(problem.CredentialOnHold, "credential is %s, not PENDING", status))
			return
		}
		kh := sha256.Sum256(spki)
		l.Kind, l.CredentialID, l.Role, l.KeyHash = KindSigningDev, &oc, &role, kh[:]
		body["credential_id"] = ids.Wire(ids.Credential, oc)
		body["device"] = map[string]any{"model": model, "name": name}
	case KindCompanionDv:
		if o.State != StateEnrolling {
			problem.Write(w, r, problem.New(problem.Conflict, "a companion links straight after the OTP"))
			return
		}
		if req.Platform != "WEB" && req.Platform != "DESKTOP" {
			problem.Write(w, r, problem.New(problem.BadRequest, "companion platform must be WEB or DESKTOP"))
			return
		}
		ikB64, ok := strings.CutPrefix(req.IdentityKey, "ed25519:")
		ik, err1 := b64.DecodeString(ikB64)
		sig, err2 := b64.DecodeString(req.IdentitySig)
		if !ok || err1 != nil || err2 != nil || len(ik) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
			problem.Write(w, r, problem.New(problem.BadRequest, "identity_key (ed25519:b64url) and identity_sig required"))
			return
		}
		stmt, err := CompanionStatement(ids.Wire(ids.User, user), ids.Wire(ids.Onboarding, o.ID), req.IdentityKey, p.JKT)
		if err != nil || !ed25519.Verify(ik, stmt, sig) {
			problem.Write(w, r, problem.New(problem.AttestationRejected, "identity_sig does not verify"))
			return
		}
		if len(req.E2EE) > 0 && !json.Valid(req.E2EE) {
			problem.Write(w, r, problem.New(problem.BadRequest, "e2ee must be JSON"))
			return
		}
		kh := sha256.Sum256(ik)
		l.Kind, l.KeyHash, l.Platform, l.IdentityKey, l.IdentitySig = KindCompanionDv, kh[:], &req.Platform, ik, sig
		if len(req.E2EE) > 0 {
			l.Keys = req.E2EE
		}
		if req.Name != "" {
			if len(req.Name) > 80 {
				problem.Write(w, r, problem.New(problem.BadRequest, "name too long"))
				return
			}
			l.Name = &req.Name
		}
		body["device"] = map[string]any{"platform": req.Platform, "name": req.Name}
	default:
		problem.Write(w, r, problem.New(problem.BadRequest, "kind must be SIGNING or COMPANION"))
		return
	}
	if _, err := tx.Exec(ctx, `UPDATE link_sessions SET state = 'CANCELLED' WHERE onboarding_id = $1 AND state = 'OPEN'`, o.ID); err != nil {
		s.fail(w, r, err)
		return
	}
	var keys any
	if l.Keys != nil {
		keys = l.Keys
	}
	if _, err := tx.Exec(ctx, `INSERT INTO link_sessions (id, user_id, onboarding_id, device_kind, credential_id,
		requested_role, key_hash, companion_platform, companion_identity_key, companion_identity_sig, companion_keys,
		companion_name, state, created_at, expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,'OPEN',$13,$14)`,
		l.ID, l.UserID, l.OnboardingID, l.Kind, l.CredentialID, l.Role, l.KeyHash, l.Platform, l.IdentityKey,
		l.IdentitySig, keys, l.Name, now, l.Expires); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		s.fail(w, r, err)
		return
	}
	lw := ids.Wire(ids.LinkSession, l.ID)
	body["link_session_id"] = lw
	body["kind"] = l.Kind
	body["role"] = l.roleLabel()
	body["mgmt_type"] = l.mgmtType()
	body["key_hash"] = hashWire(l.KeyHash)
	body["expires_at"] = l.Expires.UTC().Format(time.RFC3339)
	body["qr"] = "pulse-link:v1:" + lw + ":" + hashWire(l.KeyHash)
	// Alert the account's devices and handles that a device is being set up.
	s.notifyAccount(ctx, user, "device.link_requested", map[string]any{
		"link_session_id": lw, "kind": l.Kind, "role": l.roleLabel(),
		"text": "A new device is being set up on your Pulse account.",
	})
	writeJSON(w, http.StatusCreated, body)
}

// completeOnboarding is POST /v1/onboarding/{id}/complete: after a flow A
// approval the new device exchanges its onboarding token for a full device
// session bound to the same DPoP key. It works exactly once, and only when
// the approved credential (or companion device) is live.
func (s *Service) completeOnboarding(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, _ := session.FromContext(ctx)
	id, err := ownOnboardingID(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	tx, err := s.d.Pool.Begin(ctx)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	defer tx.Rollback(ctx)
	var (
		state   string
		user    *ids.UUID
		cred    *ids.UUID
		dev     *ids.UUID
		issued  *time.Time
		expires time.Time
	)
	if err := tx.QueryRow(ctx, `SELECT state, user_id, credential_id, device_id, session_issued_at, expires_at
		FROM onboarding_sessions WHERE id = $1 FOR UPDATE`, id).Scan(&state, &user, &cred, &dev, &issued, &expires); err != nil {
		s.fail(w, r, err)
		return
	}
	if state != StateCompleted || issued != nil || user == nil {
		problem.Write(w, r, problem.New(problem.CredentialOnHold, "not approved (onboarding state %s)", state))
		return
	}
	params := session.SessionParams{UserID: *user, JKT: p.JKT}
	if cred != nil {
		var status, role string
		var devID ids.UUID
		if err := tx.QueryRow(ctx, `SELECT c.status, c.role, c.device_id FROM credentials c JOIN devices d ON d.id = c.device_id
			WHERE c.id = $1 AND d.revoked_at IS NULL`, *cred).Scan(&status, &role, &devID); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				problem.Write(w, r, problem.New(problem.CredentialRevoked, "device revoked"))
				return
			}
			s.fail(w, r, err)
			return
		}
		if status != "PROBATION" && status != "ACTIVE" {
			problem.Write(w, r, problem.New(problem.CredentialOnHold, "credential is %s", status))
			return
		}
		params.DeviceID, params.CredentialID, params.DeviceKind = devID, *cred, session.KindSigning
	} else if dev != nil {
		var revoked *time.Time
		if err := tx.QueryRow(ctx, `SELECT revoked_at FROM devices WHERE id = $1 AND kind = 'COMPANION'`, *dev).Scan(&revoked); err != nil || revoked != nil {
			problem.Write(w, r, problem.New(problem.CredentialRevoked, "companion not linked"))
			return
		}
		params.DeviceID, params.DeviceKind = *dev, session.KindCompanion
	} else {
		problem.Write(w, r, problem.New(problem.CredentialOnHold, "nothing was approved"))
		return
	}
	if _, err := tx.Exec(ctx, `UPDATE onboarding_sessions SET session_issued_at = $2 WHERE id = $1`, id, s.now()); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.d.Sessions.RevokeOnboarding(ctx, id, "ONBOARDING_COMPLETED"); err != nil {
		s.fail(w, r, err)
		return
	}
	toks, err := s.d.Sessions.IssueSession(ctx, params)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user_id": ids.Wire(ids.User, params.UserID), "device_id": ids.Wire(ids.Device, params.DeviceID),
		"device_kind": params.DeviceKind, "tokens": toks,
	})
	_ = expires
}

// notifyCtx detaches notification sends from a cancelled request.
func notifyCtx(ctx context.Context) context.Context { return context.WithoutCancel(ctx) }
