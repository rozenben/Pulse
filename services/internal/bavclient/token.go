package bavclient

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// DomainVToken is the domain separator of verification-token signatures; it
// mirrors pulse_core::receipt::DOMAIN_VTOKEN.
const DomainVToken = "PULSE-BAV-VT-v1"

// Claims are the verification-token claims minted by the BAV (INV-42).
type Claims struct {
	V            int    `json:"v"`
	Aud          string `json:"aud"`
	AssertionID  string `json:"assertion_id"`
	Digest       string `json:"digest"`
	UserID       string `json:"user_id"`
	DeviceID     string `json:"device_id"`
	CredentialID string `json:"credential_id"`
	ActionType   string `json:"action_type"`
	BatchSize    int    `json:"batch_size"`
	IatMs        int64  `json:"iat_ms"`
	ExpMs        int64  `json:"exp_ms"`
}

// Binding is what the write service itself derived and requires the token
// to be bound to. Empty optional fields (DeviceID, CredentialID) are not
// compared; Digest, Aud, UserID and ActionType are mandatory.
type Binding struct {
	Digest       string
	Aud          string
	UserID       string
	ActionType   string
	DeviceID     string
	CredentialID string
}

// ErrToken is wrapped by every token verification failure.
var ErrToken = errors.New("bav verification token rejected")

func tokenErr(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrToken, fmt.Sprintf(format, args...))
}

// p256 group order, for the low-S check.
var (
	curveN     = elliptic.P256().Params().N
	curveHalfN = new(big.Int).Rsh(curveN, 1)
)

type derSig struct{ R, S *big.Int }

// VerifyToken checks a token's signature against pub, its expiry against
// now (strictly before exp_ms) and its binding. It returns the claims.
func VerifyToken(pub *ecdsa.PublicKey, token string, b Binding, now time.Time) (*Claims, error) {
	if pub == nil {
		return nil, tokenErr("no verification key configured")
	}
	if b.Digest == "" || b.Aud == "" || b.UserID == "" || b.ActionType == "" {
		return nil, tokenErr("incomplete binding")
	}
	body64, sig64, ok := strings.Cut(token, ".")
	if !ok || strings.Contains(sig64, ".") {
		return nil, tokenErr("malformed")
	}
	body, err := base64.RawURLEncoding.Strict().DecodeString(body64)
	if err != nil {
		return nil, tokenErr("bad body encoding")
	}
	der, err := base64.RawURLEncoding.Strict().DecodeString(sig64)
	if err != nil {
		return nil, tokenErr("bad signature encoding")
	}
	var ds derSig
	rest, err := asn1.Unmarshal(der, &ds)
	if err != nil || len(rest) != 0 || ds.R == nil || ds.S == nil {
		return nil, tokenErr("bad signature DER")
	}
	if ds.S.Sign() <= 0 || ds.S.Cmp(curveHalfN) > 0 {
		return nil, tokenErr("signature not low-S")
	}
	h := sha256.New()
	h.Write([]byte(DomainVToken))
	h.Write([]byte{0})
	h.Write(body)
	if !ecdsa.VerifyASN1(pub, h.Sum(nil), der) {
		return nil, tokenErr("bad signature")
	}
	var c Claims
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, tokenErr("bad claims")
	}
	if dec.More() {
		return nil, tokenErr("trailing data in claims")
	}
	if c.V != 1 {
		return nil, tokenErr("unsupported version %d", c.V)
	}
	nowMs := now.UnixMilli()
	if nowMs >= c.ExpMs {
		return nil, tokenErr("expired")
	}
	if c.IatMs > nowMs+1000 {
		return nil, tokenErr("issued in the future")
	}
	if c.ExpMs-c.IatMs > 5000 {
		return nil, tokenErr("lifetime exceeds 5 s")
	}
	switch {
	case c.Digest != b.Digest:
		return nil, tokenErr("digest mismatch")
	case c.Aud != b.Aud:
		return nil, tokenErr("audience mismatch")
	case c.UserID != b.UserID:
		return nil, tokenErr("user mismatch")
	case c.ActionType != b.ActionType:
		return nil, tokenErr("action type mismatch")
	case b.DeviceID != "" && c.DeviceID != b.DeviceID:
		return nil, tokenErr("device mismatch")
	case b.CredentialID != "" && c.CredentialID != b.CredentialID:
		return nil, tokenErr("credential mismatch")
	}
	return &c, nil
}

// ParsePublicKeyPEM parses a PEM "PUBLIC KEY" (SPKI) and requires P-256.
func ParsePublicKeyPEM(b []byte) (*ecdsa.PublicKey, error) {
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "PUBLIC KEY" {
		return nil, errors.New("bavclient: not a PEM public key")
	}
	return parseSPKI(blk.Bytes)
}

// ParsePublicKeySPKI parses a base64url (unpadded) DER SPKI, as served by
// the BAV's /internal/v1/keys.
func ParsePublicKeySPKI(b64 string) (*ecdsa.PublicKey, error) {
	der, err := base64.RawURLEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("bavclient: spki: %w", err)
	}
	return parseSPKI(der)
}

func parseSPKI(der []byte) (*ecdsa.PublicKey, error) {
	k, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("bavclient: %w", err)
	}
	pk, ok := k.(*ecdsa.PublicKey)
	if !ok || pk.Curve != elliptic.P256() {
		return nil, errors.New("bavclient: verification key is not P-256")
	}
	return pk, nil
}

// LoadVTokenKey reads bav-vtoken.pub from the keystore directory.
func LoadVTokenKey(dir string) (*ecdsa.PublicKey, error) {
	b, err := os.ReadFile(filepath.Join(dir, "bav-vtoken.pub"))
	if err != nil {
		return nil, fmt.Errorf("bavclient: %w (run scripts/gen-dev-keys.sh)", err)
	}
	return ParsePublicKeyPEM(b)
}
