package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"pulse/services/internal/profile"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"pulse/services/internal/bavclient"
	"pulse/services/internal/ids"
	"pulse/services/internal/jcs"
	"pulse/services/internal/problem"
	"pulse/services/internal/session"
)

// bindingView is the subset of the §6.8 enrollment binding the service reads.
// The BAV parses and verifies the binding strictly; this view only extracts
// fields after the BAV has accepted it (plus a pre-check of dpop_jkt).
type bindingView struct {
	Platform            string          `json:"platform"`
	CredentialPublicKey string          `json:"credential_public_key"`
	E2EE                json.RawMessage `json:"e2ee"`
	Device              struct {
		Model      string `json:"model"`
		OSVersion  string `json:"os_version"`
		AppVersion string `json:"app_version"`
		Name       string `json:"name"`
	} `json:"device"`
	DPoPJKT string `json:"dpop_jkt"`
}

var platformDevice = map[string]string{"android_keystore": "ANDROID", "ios_se": "IOS"}

// principalOnboarding loads the caller's own onboarding session (FOR UPDATE
// inside tx when tx is non-nil).
func (s *Service) principalOnboarding(ctx context.Context, q pgx.Row) (*onboardingRow, error) {
	o, err := s.loadOnboarding(ctx, q)
	if err != nil {
		return nil, err
	}
	if o.State != StateEnrolling || !s.now().Before(o.Expires) {
		return nil, problem.New(problem.Conflict, "onboarding session is not enrolling (state %s)", o.State)
	}
	return o, nil
}

// enrollmentOptions: POST /v1/devices/enrollment/options.
func (s *Service) enrollmentOptions(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, _ := session.FromContext(ctx)
	var req struct {
		Platform string `json:"platform"`
	}
	if !decode(w, r, &req) {
		return
	}
	if _, ok := platformDevice[req.Platform]; !ok && req.Platform != "webauthn" {
		problem.Write(w, r, problem.New(problem.BadRequest, "platform must be android_keystore, ios_se or webauthn"))
		return
	}
	if _, err := s.principalOnboarding(ctx, s.d.Pool.QueryRow(ctx,
		`SELECT `+onboardingCols+` FROM onboarding_sessions WHERE id = $1`, p.OnboardingID)); err != nil {
		s.fail(w, r, err)
		return
	}
	if s.d.BAV == nil {
		problem.Write(w, r, problem.New(problem.BAVUnavailable, "verifier unavailable"))
		return
	}
	ch, err := s.d.BAV.IssueEnrollmentChallenge(ctx, bavclient.EnrollmentChallengeRequest{
		DPoPJKT: p.JKT, Platform: req.Platform, OnboardingID: ids.Wire(ids.Onboarding, p.OnboardingID),
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, ch)
}

type enrollVerifyRequest struct {
	ChallengeID      string          `json:"challenge_id"`
	Binding          json.RawMessage `json:"binding"`
	BindingSignature string          `json:"binding_signature"`
	IdentityXsig     string          `json:"identity_xsig"`
	Attestation      json.RawMessage `json:"attestation"`
	Account          *struct {
		Handle      string `json:"handle"`
		DisplayName string `json:"display_name"`
	} `json:"account,omitempty"`
	Role string `json:"role,omitempty"`
}

// enrollmentVerify: POST /v1/devices/enrollment/verify. The BAV verifies the
// platform attestation, binding and cross-signature; only its receipted
// verdict creates rows (INV-13). FIRST flow: the account, device and
// credential are created and the credential goes straight to PROBATION with
// a genesis ADD (§6.9). Existing accounts: a PENDING credential only.
func (s *Service) enrollmentVerify(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, _ := session.FromContext(ctx)
	var req enrollVerifyRequest
	if !decode(w, r, &req) {
		return
	}
	var bv bindingView
	if len(req.Binding) == 0 || json.Unmarshal(req.Binding, &bv) != nil {
		problem.Write(w, r, problem.New(problem.BadRequest, "binding missing or malformed"))
		return
	}
	// The binding must commit to this onboarding session's DPoP key, so a
	// stolen onboarding token cannot enroll an attacker-held device key.
	if bv.DPoPJKT != p.JKT {
		problem.Write(w, r, problem.New(problem.AttestationRejected, "binding is for another DPoP key"))
		return
	}
	devPlatform, ok := platformDevice[bv.Platform]
	if !ok {
		problem.Write(w, r, problem.New(problem.BadRequest, "unsupported platform"))
		return
	}
	o, err := s.principalOnboarding(ctx, s.d.Pool.QueryRow(ctx,
		`SELECT `+onboardingCols+` FROM onboarding_sessions WHERE id = $1`, p.OnboardingID))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	first := !o.UserID.Valid
	var username, display string
	if first {
		if req.Account == nil {
			problem.Write(w, r, problem.New(problem.BadRequest, "account {handle, display_name} is required for a new account"))
			return
		}
		var derr error
		display, derr = profile.DisplayName(req.Account.DisplayName)
		if derr != nil {
			problem.Write(w, r, problem.New(problem.BadRequest, "invalid display name: %v", derr))
			return
		}
		if h := strings.TrimSpace(req.Account.Handle); h != "" {
			// An explicit (ASCII) username, e.g. from dev tooling and tests.
			username = strings.ToLower(h)
			if !usernameRe.MatchString(username) {
				problem.Write(w, r, problem.New(problem.BadRequest, "invalid username"))
				return
			}
			var taken bool
			if err := s.d.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE handle = $1)`, username).Scan(&taken); err != nil {
				s.fail(w, r, err)
				return
			}
			if taken {
				problem.Write(w, r, problem.New(problem.HandleTaken, "username is taken"))
				return
			}
		} else {
			// The normal path: the @username is generated from the display
			// name plus a random suffix (any script).
			u, err := profile.Generate(ctx, display, s.usernameTaken)
			if err != nil {
				s.fail(w, r, err)
				return
			}
			username = u
		}
	}
	role := "LINKED"
	if req.Role == "PRIMARY" {
		role = "PRIMARY"
	} else if req.Role != "" && req.Role != "LINKED" {
		problem.Write(w, r, problem.New(problem.BadRequest, "role must be PRIMARY or LINKED"))
		return
	}
	if s.d.BAV == nil {
		problem.Write(w, r, problem.New(problem.BAVUnavailable, "verifier unavailable"))
		return
	}
	wid := ids.Wire(ids.Onboarding, o.ID)
	v, err := s.d.BAV.VerifyNativeEnrollment(ctx, bavclient.NativeEnrollmentRequest{
		ChallengeID: req.ChallengeID, OnboardingID: wid, Binding: req.Binding,
		BindingSignature: req.BindingSignature, IdentityXsig: req.IdentityXsig, Attestation: req.Attestation,
	})
	if err != nil {
		s.fail(w, r, err) // nothing has been written (INV-13)
		return
	}
	if v.DPoPJKT != p.JKT || v.OnboardingID == nil || *v.OnboardingID != wid || v.PublicKeySPKI != bv.CredentialPublicKey {
		problem.Write(w, r, problem.New(problem.AttestationRejected, "verdict does not match this enrollment"))
		return
	}
	m, err := s.material(req, v)
	if err != nil {
		problem.Write(w, r, problem.New(problem.AttestationRejected, "%v", err))
		return
	}
	m.platform, m.bv = devPlatform, bv
	if first {
		s.completeFirst(w, r, p, o, m, username, display)
		return
	}
	if done := s.relogin(w, r, p, o, m); done {
		return
	}
	s.pendingExisting(w, r, o, m, role)
}

// material is the decoded, BAV-verified enrollment.
type material struct {
	v           *bavclient.EnrollmentVerified
	bv          bindingView
	platform    string
	bindingJCS  []byte
	bindingSig  []byte
	spki, cose  []byte
	identityKey []byte
	xsig        []byte
	attestation []byte
	webauthnID  []byte // raw WebAuthn credential id (WEBAUTHN only)
}

func (s *Service) material(req enrollVerifyRequest, v *bavclient.EnrollmentVerified) (*material, error) {
	m := &material{v: v, attestation: req.Attestation}
	var err error
	if m.bindingJCS, err = jcs.Transform(req.Binding); err != nil {
		return nil, errors.New("binding not canonicalizable")
	}
	if m.bindingSig, err = b64.DecodeString(req.BindingSignature); err != nil {
		return nil, errors.New("binding signature encoding")
	}
	if m.spki, err = b64.DecodeString(v.PublicKeySPKI); err != nil {
		return nil, errors.New("public key encoding")
	}
	if m.cose, err = b64.DecodeString(v.PublicKeyCOSE); err != nil {
		return nil, errors.New("COSE key encoding")
	}
	ik, ok := strings.CutPrefix(v.IdentityKey, "ed25519:")
	if !ok {
		return nil, errors.New("identity key must be ed25519")
	}
	if m.identityKey, err = b64.DecodeString(ik); err != nil || len(m.identityKey) != 32 {
		return nil, errors.New("identity key encoding")
	}
	if m.xsig, err = b64.DecodeString(v.IdentityXsig); err != nil || len(m.xsig) == 0 {
		return nil, errors.New("identity cross-signature encoding")
	}
	return m, nil
}

// insertDeviceCredential writes the device and a PENDING credential.
func insertDeviceCredential(ctx context.Context, tx pgx.Tx, now time.Time, user ids.UUID, m *material,
	role, flow string, publish bool) (ids.UUID, ids.UUID, error) {
	dev, cred := ids.NewV7(now), ids.NewV7(now)
	var published any
	if publish {
		published = now
	}
	d := m.bv.Device
	if _, err := tx.Exec(ctx, `INSERT INTO devices (id, user_id, platform, kind, model, os_version, app_version,
		app_attest_status, e2ee_identity_key, e2ee_key_cross_sig, e2ee_keys, e2ee_published_at, name, created_at, last_seen_at)
		VALUES ($1,$2,$3,'SIGNING',NULLIF($4,''),NULLIF($5,''),NULLIF($6,''),'VERIFIED',$7,$8,$9,$10,NULLIF($11,''),$12,$12)`,
		dev, user, m.platform, d.Model, d.OSVersion, d.AppVersion, m.identityKey, m.xsig, []byte(m.bv.E2EE),
		published, d.Name, now); err != nil {
		return dev, cred, err
	}
	v := m.v
	if _, err := tx.Exec(ctx, `INSERT INTO credentials (id, user_id, device_id, kind, public_key_cose, key_security_level,
		biometric_bound, uv_biometric_assured, attestation_format, attestation_verified, attestation_strength,
		attestation_blob, attested_at, backup_eligible, sign_count, status, role, onboarding_flow,
		public_key_spki, enrollment_binding, binding_signature, enrollment_receipt, created_at, webauthn_cred_id, aaguid)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,'PENDING',$16,$17,$18,$19,$20,$21,$13,$22,$23::uuid)`,
		cred, user, dev, v.Kind, m.cose, v.KeySecurityLevel, v.BiometricBound, v.UVBiometricAssured,
		v.AttestationFormat, v.AttestationVerified, v.AttestationStrength, m.attestation, now, v.BackupEligible,
		int64(v.SignCount), role, nullStr(flow), m.spki, m.bindingJCS, m.bindingSig, v.Receipt,
		m.webauthnID, v.AAGUID); err != nil {
		return dev, cred, err
	}
	return dev, cred, nil
}

func nullStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func isUnique(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "23505"
}

// usernameTaken reports whether a normalised username is in use.
func (s *Service) usernameTaken(ctx context.Context, u string) (bool, error) {
	var t bool
	err := s.d.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE handle = $1)`, u).Scan(&t)
	return t, err
}
