package bavclient

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"

	"pulse/services/internal/jcs"
)

// DomainGrace is the grace-message digest domain (INV-25). A digest in this
// domain can never equal an Action Assertion digest.
const DomainGrace = "PULSE-GA-v1"

// GraceActionType is the action type of a grace follow-up message.
const GraceActionType = "MESSAGE_SEND_GRACE"

// GraceExpected is what the messaging service derived for a grace frame.
type GraceExpected struct {
	UserID         string `json:"user_id"`
	DeviceID       string `json:"device_id,omitempty"`
	SessionID      string `json:"session_id,omitempty"`
	ConversationID string `json:"conversation_id"`
	ContentHash    string `json:"content_hash"`
	// WSConnectionID is the connection the frame arrived on (INV-24).
	WSConnectionID string `json:"ws_connection_id"`
	// SealedLen is the length of the received sealed content.
	SealedLen int `json:"sealed_len"`
}

// GraceGrant is the BAV's answer to an anchor's grant (null when refused).
type GraceGrant struct {
	AnchorAssertionID string `json:"anchor_assertion_id"`
	GraceExpiresAt    int64  `json:"grace_expires_at"`
	XS                uint32 `json:"x_s"`
	YMax              uint32 `json:"y_max"`
	PolicyVersion     uint64 `json:"policy_version"`
	GraceIndex        uint32 `json:"grace_index,omitempty"`
}

// GraceEndRequest ends every live chain matching all set filters.
type GraceEndRequest struct {
	CredentialID   string `json:"credential_id,omitempty"`
	UserID         string `json:"user_id,omitempty"`
	PeerUserID     string `json:"peer_user_id,omitempty"`
	ConversationID string `json:"conversation_id,omitempty"`
	WSConnectionID string `json:"ws_connection_id,omitempty"`
	Reason         string `json:"reason"`
}

// EndedChain describes one chain the BAV deleted.
type EndedChain struct {
	CredentialID      string `json:"credential_id"`
	ConversationID    string `json:"conversation_id"`
	UserID            string `json:"user_id"`
	PeerUserID        string `json:"peer_user_id"`
	AnchorAssertionID string `json:"anchor_assertion_id"`
}

// GraceLimits are the runtime system maximums ((0, 0) is the kill switch).
type GraceLimits struct {
	XMax uint32 `json:"x_max"`
	YMax uint32 `json:"y_max"`
}

// GraceDigest recomputes digest_i = SHA-256("PULSE-GA-v1" ‖ 0x00 ‖
// JCS(signed_payload)) from the raw grace envelope as received.
func GraceDigest(envelope []byte) (string, error) {
	var env struct {
		SignedPayload json.RawMessage `json:"signed_payload"`
	}
	if err := json.Unmarshal(envelope, &env); err != nil || len(env.SignedPayload) == 0 {
		return "", &Error{Status: 400, Code: "ASSERTION_MALFORMED", Detail: "envelope has no signed_payload"}
	}
	canon, err := jcs.Transform(env.SignedPayload)
	if err != nil {
		return "", &Error{Status: 400, Code: "ASSERTION_MALFORMED", Detail: "signed_payload not canonicalizable"}
	}
	h := sha256.New()
	h.Write([]byte(DomainGrace))
	h.Write([]byte{0})
	h.Write(canon)
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// VerifyGrace submits a grace envelope. As with VerifyAndConsume, an
// Outcome is returned only with a valid token bound to the locally
// recomputed GA digest, this caller, the user and MESSAGE_SEND_GRACE.
func (c *Client) VerifyGrace(ctx context.Context, envelope []byte, exp GraceExpected) (*Outcome, error) {
	digest, err := GraceDigest(envelope)
	if err != nil {
		return nil, err
	}
	req := struct {
		Assertion string        `json:"assertion"`
		Expected  GraceExpected `json:"expected"`
	}{string(envelope), exp}
	var out Outcome
	if err := c.call(ctx, http.MethodPost, "/internal/v1/grace/verify", req, &out); err != nil {
		return nil, err
	}
	claims, err := VerifyToken(c.o.VTokenKey, out.Token, Binding{
		Digest: digest, Aud: c.o.Caller, UserID: exp.UserID, ActionType: GraceActionType,
		DeviceID: exp.DeviceID,
	}, c.o.Clock.Now())
	if err != nil {
		return nil, Unavailable(err.Error())
	}
	if out.Result.Digest != digest || out.Result.AssertionID != claims.AssertionID ||
		out.Result.CredentialID != claims.CredentialID {
		return nil, Unavailable("result does not match verification token")
	}
	out.Claims = claims
	return &out, nil
}

// EndGrace deletes matching chain state and returns the ended chains.
func (c *Client) EndGrace(ctx context.Context, r GraceEndRequest) ([]EndedChain, error) {
	var out struct {
		Ended []EndedChain `json:"ended"`
	}
	if err := c.call(ctx, http.MethodPost, "/internal/v1/grace/end", r, &out); err != nil {
		return nil, err
	}
	return out.Ended, nil
}

// GetGraceLimits returns the effective system maximums.
func (c *Client) GetGraceLimits(ctx context.Context) (*GraceLimits, error) {
	var out GraceLimits
	if err := c.call(ctx, http.MethodGet, "/internal/v1/grace/limits", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// SetGraceLimits lowers (or restores up to the compiled maximums) the
// system limits; chains they no longer allow end at once.
func (c *Client) SetGraceLimits(ctx context.Context, l GraceLimits) (*GraceLimits, error) {
	var out GraceLimits
	if err := c.call(ctx, http.MethodPost, "/internal/v1/grace/limits", l, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ParseGrant decodes an Outcome's grace member (nil for null or absent).
func ParseGrant(raw json.RawMessage) *GraceGrant {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var g GraceGrant
	if json.Unmarshal(raw, &g) != nil || g.AnchorAssertionID == "" {
		return nil
	}
	return &g
}
