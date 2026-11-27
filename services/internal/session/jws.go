package session

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
)

var b64 = base64.RawURLEncoding

// errJWS is returned for any malformed or unverifiable compact JWS.
var errJWS = errors.New("session: invalid JWS")

// maxJWSLen bounds the size of any token or proof we parse.
const maxJWSLen = 4096

// signES256 produces a compact JWS (header.payload.sig) with a raw r||s
// signature as required by RFC 7518 §3.4.
func signES256(key *ecdsa.PrivateKey, header, claims any) (string, error) {
	h, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	c, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	input := b64.EncodeToString(h) + "." + b64.EncodeToString(c)
	sum := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, sum[:])
	if err != nil {
		return "", err
	}
	var sig [64]byte
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + b64.EncodeToString(sig[:]), nil
}

// splitJWS decodes the three parts of a compact JWS without verifying it.
func splitJWS(tok string) (header, claims, sig []byte, input string, err error) {
	if len(tok) == 0 || len(tok) > maxJWSLen {
		return nil, nil, nil, "", errJWS
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return nil, nil, nil, "", errJWS
	}
	if header, err = b64.DecodeString(parts[0]); err != nil {
		return nil, nil, nil, "", errJWS
	}
	if claims, err = b64.DecodeString(parts[1]); err != nil {
		return nil, nil, nil, "", errJWS
	}
	if sig, err = b64.DecodeString(parts[2]); err != nil || len(sig) != 64 {
		return nil, nil, nil, "", errJWS
	}
	return header, claims, sig, parts[0] + "." + parts[1], nil
}

// verifyES256 checks a raw r||s signature over the JWS signing input.
func verifyES256(pub *ecdsa.PublicKey, input string, sig []byte) bool {
	if pub == nil || len(sig) != 64 {
		return false
	}
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	sum := sha256.Sum256([]byte(input))
	return ecdsa.Verify(pub, sum[:], r, s)
}

// publicJWK is the only JWK shape accepted in a DPoP header: a public
// P-256 key. Any private member ("d") makes the proof invalid.
type publicJWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
	D   string `json:"d,omitempty"`
}

func (j publicJWK) toKey() (*ecdsa.PublicKey, error) {
	if j.Kty != "EC" || j.Crv != "P-256" || j.D != "" {
		return nil, errJWS
	}
	x, err := b64.DecodeString(j.X)
	if err != nil || len(x) != 32 {
		return nil, errJWS
	}
	y, err := b64.DecodeString(j.Y)
	if err != nil || len(y) != 32 {
		return nil, errJWS
	}
	raw := append([]byte{4}, append(x, y...)...)
	// Unmarshal validates that the point is on the curve.
	//nolint:staticcheck // elliptic.Unmarshal is the stable on-curve check for P-256.
	px, py := elliptic.Unmarshal(elliptic.P256(), raw)
	if px == nil {
		return nil, errJWS
	}
	return &ecdsa.PublicKey{Curve: elliptic.P256(), X: px, Y: py}, nil
}
