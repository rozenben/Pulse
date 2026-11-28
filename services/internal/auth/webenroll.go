package auth

import (
	"encoding/json"
	"net/http"

	"pulse/services/internal/bavclient"
	"pulse/services/internal/ids"
	"pulse/services/internal/jcs"
	"pulse/services/internal/problem"
	"pulse/services/internal/session"
)

// webEnrollRequest is POST /v1/devices/enrollment/webauthn/verify. The
// browser registered a WebAuthn credential (userVerification "required",
// attestation "direct") whose create() challenge was the digest of
// `binding` (PULSE-ENROLL-WEB-v1).
type webEnrollRequest struct {
	ChallengeID       string          `json:"challenge_id"`
	Binding           json.RawMessage `json:"binding"`
	CredentialID      string          `json:"credential_id"`
	AttestationObject string          `json:"attestation_object"`
	ClientDataJSON    string          `json:"client_data_json"`
	IdentityXsig      string          `json:"identity_xsig"`
	Role              string          `json:"role,omitempty"`
	Account           json.RawMessage `json:"account,omitempty"`
}

// enrollmentVerifyWebAuthn enrolls a WebAuthn signing credential (D-15).
// A web credential is always LINKED and starts PENDING: it can never be an
// account's first device or its primary (the device ledger's ADD/PROMOTE
// signatures need a native ASK), so it becomes usable only through a flow-A
// DEVICE_LINK approval by the primary. The BAV labels it
// uv_biometric_assured = false (UV may be a device PIN) and it cannot
// anchor grace.
func (s *Service) enrollmentVerifyWebAuthn(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, _ := session.FromContext(ctx)
	var req webEnrollRequest
	if !decode(w, r, &req) {
		return
	}
	if req.Role != "" && req.Role != "LINKED" {
		problem.Write(w, r, problem.New(problem.RoleNotPermitted, "a WebAuthn credential can only be LINKED"))
		return
	}
	var bv bindingView
	if len(req.Binding) == 0 || json.Unmarshal(req.Binding, &bv) != nil || bv.Platform != "webauthn" {
		problem.Write(w, r, problem.New(problem.BadRequest, "binding missing or malformed"))
		return
	}
	if bv.DPoPJKT != p.JKT {
		problem.Write(w, r, problem.New(problem.AttestationRejected, "binding is for another DPoP key"))
		return
	}
	o, err := s.principalOnboarding(ctx, s.d.Pool.QueryRow(ctx,
		`SELECT `+onboardingCols+` FROM onboarding_sessions WHERE id = $1`, p.OnboardingID))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !o.UserID.Valid || len(req.Account) > 0 {
		problem.Write(w, r, problem.New(problem.RoleNotPermitted,
			"a web credential cannot create an account; enroll a phone first and link this browser"))
		return
	}
	if s.d.BAV == nil {
		problem.Write(w, r, problem.New(problem.BAVUnavailable, "verifier unavailable"))
		return
	}
	wid := ids.Wire(ids.Onboarding, o.ID)
	v, err := s.d.BAV.VerifyWebAuthnEnrollment(ctx, bavclient.WebAuthnEnrollmentRequest{
		ChallengeID: req.ChallengeID, OnboardingID: wid, Binding: req.Binding, CredentialID: req.CredentialID,
		AttestationObject: req.AttestationObject, ClientDataJSON: req.ClientDataJSON, IdentityXsig: req.IdentityXsig,
	})
	if err != nil {
		s.fail(w, r, err) // nothing written (INV-13)
		return
	}
	if v.DPoPJKT != p.JKT || v.OnboardingID == nil || *v.OnboardingID != wid {
		problem.Write(w, r, problem.New(problem.AttestationRejected, "verdict does not match this enrollment"))
		return
	}
	m, err := s.webMaterial(req, v)
	if err != nil {
		problem.Write(w, r, problem.New(problem.AttestationRejected, "%v", err))
		return
	}
	m.platform, m.bv = "WEB", bv
	// No re-login on the WebAuthn path: create() always mints a new key and a
	// dev/test WebAuthn attestation does not prove possession of a key the
	// server already knows, so a known public key (of any credential, any
	// user) is refused rather than matched (INV-14, INV-15, §6.9).
	var known bool
	if err := s.d.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM credentials WHERE public_key_spki = $1)`,
		m.spki).Scan(&known); err != nil {
		s.fail(w, r, err)
		return
	}
	if known {
		problem.Write(w, r, problem.New(problem.AttestationRejected, "this public key is already enrolled"))
		return
	}
	s.pendingExisting(w, r, o, m, "LINKED")
}

// webMaterial decodes a BAV-verified WebAuthn enrollment. The binding
// "signature" stored with the credential is the attestation object (whose
// clientDataJSON challenge commits to the binding); the attestation blob
// keeps the raw registration for audit.
func (s *Service) webMaterial(req webEnrollRequest, v *bavclient.EnrollmentVerified) (*material, error) {
	blob, _ := json.Marshal(map[string]string{"credential_id": req.CredentialID,
		"attestation_object": req.AttestationObject, "client_data_json": req.ClientDataJSON})
	native := enrollVerifyRequest{Binding: req.Binding, BindingSignature: req.AttestationObject,
		IdentityXsig: req.IdentityXsig, Attestation: blob}
	m, err := s.material(native, v)
	if err != nil {
		return nil, err
	}
	if m.bindingJCS, err = jcs.Transform(req.Binding); err != nil {
		return nil, err
	}
	if m.webauthnID, err = b64.DecodeString(*v.WebAuthnCredID); err != nil || len(m.webauthnID) == 0 {
		return nil, errBadCredID
	}
	return m, nil
}

var errBadCredID = problem.New(problem.AttestationRejected, "WebAuthn credential id encoding")
