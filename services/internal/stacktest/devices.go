package stacktest

import (
	"encoding/json"

	"pulse/services/internal/ids"
	"pulse/services/internal/redisx"
	"pulse/simdriver"
)

// Pending is a second device of an existing account that has passed the
// OTP and (for a SIGNING device) enrolled a PENDING credential.
type Pending struct {
	Dev          *simdriver.Device
	OnboardingID string
	AT           string // onboarding-scope token
	CredentialID string
	DeviceID     string
	Status       int
	Body         map[string]any
}

// StartOnboarding runs the OTP step for an existing handle on a new device.
func (s *Stack) StartOnboarding(handle string, d *simdriver.Device) *Pending {
	s.T.Helper()
	st := s.Do(d, "POST", "/v1/onboarding/sessions", map[string]any{"handle": handle}, "")
	s.Want(st, 201, "")
	id := st.Body["onboarding_id"].(string)
	v := s.Do(d, "POST", "/v1/onboarding/"+id+"/otp/verify", map[string]any{"code": s.lastOTP(handle)}, "")
	s.Want(v, 200, "")
	return &Pending{Dev: d, OnboardingID: id, AT: v.Body["tokens"].(map[string]any)["access_token"].(string)}
}

// Enroll submits the enrollment for p (role "PRIMARY" or "LINKED") and
// records the verify response; on 201 the credential is PENDING.
func (s *Stack) Enroll(p *Pending, platform, role string) Resp {
	s.T.Helper()
	o := s.Do(p.Dev, "POST", "/v1/devices/enrollment/options", map[string]any{"platform": simPlatform[platform]}, p.AT)
	s.Want(o, 200, "")
	p.Dev.NowMs = s.Clk.Now().UnixMilli()
	m, err := p.Dev.EnrollMaterial(o.Body["challenge"].(string), "genuine", true)
	if err != nil {
		s.T.Fatal(err)
	}
	r := s.Do(p.Dev, "POST", "/v1/devices/enrollment/verify", map[string]any{
		"challenge_id": o.Body["challenge_id"], "binding": m.Binding, "binding_signature": m.BindingSignature,
		"identity_xsig": m.IdentityXsig, "attestation": m.Attestation, "role": role,
	}, p.AT)
	p.Status, p.Body = r.Status, r.Body
	if c, ok := r.Body["credential_id"].(string); ok {
		p.CredentialID = c
	}
	if d, ok := r.Body["device_id"].(string); ok {
		p.DeviceID = d
	}
	return r
}

// PendingDevice onboards a new simulated device for a's account up to a
// PENDING credential with the requested role.
func (s *Stack) PendingDevice(a *Account, platform, role string) *Pending {
	s.T.Helper()
	p := s.StartOnboarding(a.Phone, s.Device(platform))
	s.Want(s.Enroll(p, platform, role), 201, "")
	return p
}

// Activate moves a's credential to ACTIVE (test shortcut for an elapsed
// probation) and pushes the change to the BAV cache.
func (s *Stack) Activate(a *Account) {
	s.T.Helper()
	c, err := ids.ParseKind(a.CredentialID, ids.Credential)
	if err != nil {
		s.T.Fatal(err)
	}
	if _, err := s.Pool.Exec(s.T.Context(), `UPDATE credentials SET status = 'ACTIVE' WHERE id = $1`, c); err != nil {
		s.T.Fatal(err)
	}
	if err := s.BAV.Client.InvalidateCredential(s.T.Context(), a.CredentialID); err != nil {
		s.T.Fatal(err)
	}
}

// SignMgmt has a's device sign a management assertion (biometric OK).
func (s *Stack) SignMgmt(a *Account, mgmtType string, target simdriver.Target, contentHash string) json.RawMessage {
	s.T.Helper()
	ch := s.MustChallenge(a, mgmtType)
	a.Dev.NowMs = s.Clk.Now().UnixMilli()
	sa, err := a.Dev.SignMgmt(simdriver.SingleRequest{MgmtType: mgmtType, Target: target,
		ContentHash: contentHash, ChallengeID: ch.ChallengeID, Challenge: ch.Challenge}, true)
	if err != nil {
		s.T.Fatal(err)
	}
	raw, err := json.Marshal(sa.Envelope)
	if err != nil {
		s.T.Fatal(err)
	}
	return raw
}

// ResetOTPSends clears the per-handle OTP send counter (tests that onboard
// more than three devices for one handle within an hour).
func (s *Stack) ResetOTPSends(handle string) {
	s.T.Helper()
	if err := s.RDB.Del(s.T.Context(), redisx.Key("otp", "sends", handle)).Err(); err != nil {
		s.T.Fatal(err)
	}
}
