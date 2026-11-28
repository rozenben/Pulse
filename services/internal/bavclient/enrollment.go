package bavclient

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"

	"pulse/services/internal/jcs"
)

// DomainEnrollReceipt is the domain of the BAV's enrollment receipt.
const DomainEnrollReceipt = "PULSE-BAV-ENR-v1"

// EnrollmentChallengeRequest asks the BAV for a 32-byte, 5-minute,
// single-use enrollment challenge bound to the onboarding DPoP key (§6.8).
type EnrollmentChallengeRequest struct {
	DPoPJKT      string `json:"dpop_jkt"`
	Platform     string `json:"platform"`
	OnboardingID string `json:"onboarding_id,omitempty"`
}

// EnrollmentChallenge is an issued enrollment challenge.
type EnrollmentChallenge struct {
	ChallengeID string `json:"challenge_id"`
	Challenge   string `json:"challenge"`
	Platform    string `json:"platform"`
	ExpiresAt   int64  `json:"expires_at"`
}

// NativeEnrollmentRequest is forwarded verbatim from the device (binding and
// attestation are kept raw so the BAV sees exactly what was signed).
type NativeEnrollmentRequest struct {
	ChallengeID      string          `json:"challenge_id"`
	OnboardingID     string          `json:"onboarding_id,omitempty"`
	Binding          json.RawMessage `json:"binding"`
	BindingSignature string          `json:"binding_signature"`
	IdentityXsig     string          `json:"identity_xsig"`
	Attestation      json.RawMessage `json:"attestation"`
}

// EnrollmentVerified is the BAV's verdict: exactly what the Auth service
// stores in `credentials` with status PENDING.
type EnrollmentVerified struct {
	Kind                string  `json:"kind"`
	Platform            string  `json:"platform"`
	KeySecurityLevel    string  `json:"key_security_level"`
	PublicKeyCOSE       string  `json:"public_key_cose"`
	PublicKeySPKI       string  `json:"public_key_spki"`
	AttestationFormat   string  `json:"attestation_format"`
	AttestationStrength string  `json:"attestation_strength"`
	AttestationVerified bool    `json:"attestation_verified"`
	BackupEligible      bool    `json:"backup_eligible"`
	BiometricBound      bool    `json:"biometric_bound"`
	UVBiometricAssured  bool    `json:"uv_biometric_assured"`
	AAGUID              *string `json:"aaguid"`
	WebAuthnCredID      *string `json:"webauthn_cred_id"`
	SignCount           uint32  `json:"sign_count"`
	AppAttestCounter    *uint32 `json:"app_attest_counter"`
	IdentityKey         string  `json:"identity_key"`
	IdentityXsig        string  `json:"identity_xsig"`
	DPoPJKT             string  `json:"dpop_jkt"`
	OnboardingID        *string `json:"onboarding_id"`
	TrustRoot           string  `json:"trust_root"`
	VerifiedAt          int64   `json:"verified_at"`
	Receipt             string  `json:"receipt"`
}

// IssueEnrollmentChallenge requests an enrollment challenge.
func (c *Client) IssueEnrollmentChallenge(ctx context.Context, r EnrollmentChallengeRequest) (*EnrollmentChallenge, error) {
	var out EnrollmentChallenge
	if err := c.call(ctx, http.MethodPost, "/internal/v1/enrollment/challenge", r, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// VerifyNativeEnrollment submits a native enrollment. The result is
// returned only if its receipt verifies against the BAV token key, so a
// forged or tampered verdict can never create a credential row.
func (c *Client) VerifyNativeEnrollment(ctx context.Context, r NativeEnrollmentRequest) (*EnrollmentVerified, error) {
	var raw json.RawMessage
	if err := c.call(ctx, http.MethodPost, "/internal/v1/enrollment/verify", r, &raw); err != nil {
		return nil, err
	}
	if err := VerifyEnrollmentReceipt(c.o.VTokenKey, raw); err != nil {
		return nil, Unavailable(err.Error())
	}
	var out EnrollmentVerified
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, Unavailable("decode enrollment verdict: " + err.Error())
	}
	if !out.AttestationVerified || out.BackupEligible {
		// Defence in depth for INV-13 (the schema CHECK is the backstop).
		return nil, &Error{Status: 403, Code: "ATTESTATION_REJECTED", Detail: "unattested or backup-eligible key"}
	}
	return &out, nil
}

// VerifyEnrollmentReceipt checks receipt = ECDSA(vtoken key) over
// SHA-256("PULSE-BAV-ENR-v1" ‖ 0x00 ‖ JCS(verdict without "receipt")).
func VerifyEnrollmentReceipt(pub *ecdsa.PublicKey, verdict []byte) error {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(verdict, &m); err != nil {
		return errors.New("enrollment verdict is not an object")
	}
	var rs string
	if err := json.Unmarshal(m["receipt"], &rs); err != nil || rs == "" {
		return errors.New("enrollment verdict has no receipt")
	}
	delete(m, "receipt")
	body, err := json.Marshal(m)
	if err != nil {
		return err
	}
	canon, err := jcs.Transform(body)
	if err != nil {
		return errors.New("enrollment verdict not canonicalizable")
	}
	h := sha256.New()
	h.Write([]byte(DomainEnrollReceipt))
	h.Write([]byte{0})
	h.Write(canon)
	der, err := base64.RawURLEncoding.DecodeString(rs)
	if err != nil || !ecdsa.VerifyASN1(pub, h.Sum(nil), der) {
		return errors.New("enrollment receipt does not verify")
	}
	return nil
}

// WebAuthnEnrollmentRequest is a browser registration (§4.3 "Web"): the
// binding digest was the create() challenge.
type WebAuthnEnrollmentRequest struct {
	ChallengeID       string          `json:"challenge_id"`
	OnboardingID      string          `json:"onboarding_id,omitempty"`
	Binding           json.RawMessage `json:"binding"`
	CredentialID      string          `json:"credential_id"`
	AttestationObject string          `json:"attestation_object"`
	ClientDataJSON    string          `json:"client_data_json"`
	IdentityXsig      string          `json:"identity_xsig"`
}

// VerifyWebAuthnEnrollment submits a WebAuthn registration; like the native
// path, the verdict is used only if its receipt verifies.
func (c *Client) VerifyWebAuthnEnrollment(ctx context.Context, r WebAuthnEnrollmentRequest) (*EnrollmentVerified, error) {
	var raw json.RawMessage
	if err := c.call(ctx, http.MethodPost, "/internal/v1/enrollment/webauthn/verify", r, &raw); err != nil {
		return nil, err
	}
	if err := VerifyEnrollmentReceipt(c.o.VTokenKey, raw); err != nil {
		return nil, Unavailable(err.Error())
	}
	var out EnrollmentVerified
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, Unavailable("decode enrollment verdict: " + err.Error())
	}
	// A synced (backup-eligible) passkey is accepted only when the BAV labelled
	// it DEV_TEST_ATTESTED (dev/test reviewers' laptops); never in production.
	devSynced := out.BackupEligible && out.AttestationStrength == "DEV_TEST_ATTESTED"
	if !out.AttestationVerified || (out.BackupEligible && !devSynced) || out.Kind != "WEBAUTHN" || out.WebAuthnCredID == nil {
		return nil, &Error{Status: 403, Code: "ATTESTATION_REJECTED", Detail: "unattested, backup-eligible or non-WebAuthn key"}
	}
	return &out, nil
}
