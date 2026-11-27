package session

import (
	"crypto/ecdsa"
	"encoding/json"
	"time"

	"pulse/services/internal/ids"
)

// Scope separates full device sessions from onboarding tokens (§6.3). An
// onboarding token can neither read nor write (INV-3).
type Scope string

const (
	ScopeSession    Scope = "session"
	ScopeOnboarding Scope = "onboarding"
)

// Lifetimes (DESIGN §6.11, digest §12).
const (
	AccessTokenTTL        = 15 * time.Minute
	SigningIdleTimeout    = 30 * 24 * time.Hour
	CompanionIdleTimeout  = 14 * 24 * time.Hour
	OnboardingTokenMaxTTL = 24 * time.Hour
	// touchInterval throttles last_used_at writes.
	touchInterval = time.Minute
)

const (
	accessTokenIssuer = "pulse-auth"
	accessTokenTyp    = "at+jwt"
)

type tokenHeader struct {
	Typ string `json:"typ"`
	Alg string `json:"alg"`
}

type cnf struct {
	JKT string `json:"jkt"`
}

// accessClaims are the claims of an access token. The token is only a
// pointer to a live family: every use is re-checked against the database,
// so revoking the family invalidates outstanding access tokens at once.
type accessClaims struct {
	Iss   string `json:"iss"`
	Fid   string `json:"fid"`
	Scope Scope  `json:"scope"`
	Gen   int    `json:"gen"`
	Iat   int64  `json:"iat"`
	Exp   int64  `json:"exp"`
	Jti   string `json:"jti"`
	Cnf   cnf    `json:"cnf"`
}

func mintAccessToken(key *ecdsa.PrivateKey, fid ids.UUID, scope Scope, gen int, jkt string, now, exp time.Time) (string, error) {
	return signES256(key, tokenHeader{Typ: accessTokenTyp, Alg: "ES256"}, accessClaims{
		Iss: accessTokenIssuer, Fid: ids.Wire(ids.Session, fid), Scope: scope, Gen: gen,
		Iat: now.Unix(), Exp: exp.Unix(), Jti: ids.NewV7(now).String(), Cnf: cnf{JKT: jkt},
	})
}

// parseAccessToken verifies signature, type, issuer and expiry.
func parseAccessToken(pub *ecdsa.PublicKey, tok string, now time.Time) (accessClaims, ids.UUID, bool) {
	var c accessClaims
	hb, cb, sig, input, err := splitJWS(tok)
	if err != nil {
		return c, ids.UUID{}, false
	}
	var h tokenHeader
	if json.Unmarshal(hb, &h) != nil || h.Typ != accessTokenTyp || h.Alg != "ES256" {
		return c, ids.UUID{}, false
	}
	if !verifyES256(pub, input, sig) {
		return c, ids.UUID{}, false
	}
	if json.Unmarshal(cb, &c) != nil || c.Iss != accessTokenIssuer || c.Cnf.JKT == "" {
		return c, ids.UUID{}, false
	}
	if c.Scope != ScopeSession && c.Scope != ScopeOnboarding {
		return c, ids.UUID{}, false
	}
	if now.Unix() >= c.Exp {
		return c, ids.UUID{}, false
	}
	fid, err := ids.ParseKind(c.Fid, ids.Session)
	if err != nil {
		return c, ids.UUID{}, false
	}
	return c, fid, true
}

// TokenScope reports the scope of a well-formed, correctly signed and
// unexpired access token without consulting the database or a DPoP proof.
// It is only used to classify requests (the onboarding-scope guard, INV-3);
// authorization always goes through Authenticate.
func (m *Manager) TokenScope(tok string) (Scope, bool) {
	c, _, ok := parseAccessToken(&m.key.PublicKey, tok, now(m.clk))
	if !ok {
		return "", false
	}
	return c.Scope, true
}
