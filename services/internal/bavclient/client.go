// Package bavclient is the write services' only way to obtain a BAV
// verdict (DESIGN §8.4). It calls the Rust BAV's internal RPC with an
// allow-listed caller key, and accepts a result only as a valid, unexpired
// 5-second verification token bound to the digest the service itself
// recomputed from the received envelope (INV-42). Every failure fails
// closed: transport errors and token failures surface as 503
// BAV_UNAVAILABLE (INV-2).
package bavclient

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"pulse/services/internal/clock"
	"pulse/services/internal/jcs"
)

// DomainAction is the Action Assertion digest domain (INV-25).
const DomainAction = "PULSE-AA-v1"

// Error is a typed BAV error carrying the stable problem code.
type Error struct {
	Status int    `json:"status"`
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

func (e *Error) Error() string { return fmt.Sprintf("bav: %d %s: %s", e.Status, e.Code, e.Detail) }

// Unavailable builds the fail-closed error.
func Unavailable(detail string) *Error {
	return &Error{Status: http.StatusServiceUnavailable, Code: "BAV_UNAVAILABLE", Detail: detail}
}

// AsError extracts a *Error from err (nil if err is not one).
func AsError(err error) *Error {
	var e *Error
	if errors.As(err, &e) {
		return e
	}
	return nil
}

// Target is the signed target object.
type Target struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// ExpectedItem is one server-derived batch item.
type ExpectedItem struct {
	ActionType  string `json:"action_type"`
	Target      Target `json:"target"`
	ContentHash string `json:"content_hash"`
}

// Expected is what the domain service derived itself (§8.4 step 3).
type Expected struct {
	UserID      string         `json:"user_id"`
	DeviceID    string         `json:"device_id,omitempty"`
	SessionID   string         `json:"session_id,omitempty"`
	ActionType  string         `json:"action_type"`
	Target      *Target        `json:"target,omitempty"`
	ContentHash string         `json:"content_hash,omitempty"`
	Items       []ExpectedItem `json:"items,omitempty"`
	// WSConnectionID is set for an anchor MESSAGE_SEND received on a
	// WebSocket; grace frames must arrive on this connection (INV-24).
	WSConnectionID string `json:"ws_connection_id,omitempty"`
}

// ChallengeRequest asks for 1-5 challenges for (credential, action type).
type ChallengeRequest struct {
	UserID       string `json:"user_id"`
	CredentialID string `json:"credential_id"`
	DeviceID     string `json:"device_id,omitempty"`
	SessionID    string `json:"session_id,omitempty"`
	ActionType   string `json:"action_type"`
	Count        int    `json:"count,omitempty"`
}

// Challenge is one issued challenge.
type Challenge struct {
	ChallengeID string `json:"challenge_id"`
	Challenge   string `json:"challenge"`
	ActionType  string `json:"action_type"`
	ExpiresAt   int64  `json:"expires_at"`
}

// Receipt is the per-item BAV receipt.
type Receipt struct {
	BatchIndex    int             `json:"batch_index"`
	ActionType    string          `json:"action_type"`
	Target        json.RawMessage `json:"target"`
	ContentHash   string          `json:"content_hash"`
	BavReceiptSig string          `json:"bav_receipt_sig"`
}

// Result is the stored BAV result.
type Result struct {
	AssertionID    string    `json:"assertion_id"`
	ActionType     string    `json:"action_type"`
	UserID         string    `json:"user_id"`
	DeviceID       string    `json:"device_id"`
	CredentialID   string    `json:"credential_id"`
	ChallengeID    string    `json:"challenge_id"`
	ClientActionID string    `json:"client_action_id"`
	Digest         string    `json:"digest"`
	BatchSize      int       `json:"batch_size"`
	VerifiedAt     int64     `json:"verified_at"`
	Receipts       []Receipt `json:"receipts"`
}

// Outcome is a verified BAV verdict.
type Outcome struct {
	Result        Result          `json:"result"`
	Token         string          `json:"token"`
	NextChallenge *Challenge      `json:"next_challenge"`
	Replayed      bool            `json:"replayed"`
	Grace         json.RawMessage `json:"grace"`
	// Claims are the verified token claims.
	Claims *Claims `json:"-"`
}

// Options configure a Client.
type Options struct {
	BaseURL   string // e.g. http://127.0.0.1:7471
	Caller    string // allow-listed caller name, e.g. "pulsed"
	Key       []byte // shared HMAC key (keystore secret bav-caller-<caller>)
	VTokenKey *ecdsa.PublicKey
	Clock     clock.Clock
	HTTP      *http.Client
}

// Client is a BAV RPC client.
type Client struct{ o Options }

// New validates options and returns a client.
func New(o Options) (*Client, error) {
	if o.BaseURL == "" || o.Caller == "" || len(o.Key) < 32 || o.VTokenKey == nil {
		return nil, errors.New("bavclient: BaseURL, Caller, Key (>= 32 bytes) and VTokenKey are required")
	}
	o.BaseURL = strings.TrimRight(o.BaseURL, "/")
	if o.Clock == nil {
		o.Clock = clock.Real{}
	}
	if o.HTTP == nil {
		o.HTTP = &http.Client{Timeout: 3 * time.Second}
	}
	return &Client{o: o}, nil
}

// CallerSig computes the X-Pulse-Sig header value.
func CallerSig(key []byte, ts, method, path string, body []byte) string {
	bh := sha256.Sum256(body)
	m := hmac.New(sha256.New, key)
	m.Write([]byte(ts + "\n" + method + "\n" + path + "\n" + hex.EncodeToString(bh[:])))
	return hex.EncodeToString(m.Sum(nil))
}

func (c *Client) call(ctx context.Context, method, path string, in, out any) error {
	var body []byte
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("bavclient: encode: %w", err)
		}
		body = b
	}
	req, err := http.NewRequestWithContext(ctx, method, c.o.BaseURL+path, bytes.NewReader(body))
	if err != nil {
		return Unavailable("request: " + err.Error())
	}
	// Caller authentication uses the real wall clock (the BAV checks it
	// against its own wall clock, independent of any dev clock offset).
	ts := strconv.FormatInt(time.Now().UnixMilli(), 10)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Pulse-Caller", c.o.Caller)
	req.Header.Set("X-Pulse-Ts", ts)
	req.Header.Set("X-Pulse-Sig", CallerSig(c.o.Key, ts, method, path, body))
	resp, err := c.o.HTTP.Do(req)
	if err != nil {
		return Unavailable("transport: " + err.Error())
	}
	defer resp.Body.Close()
	rb, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return Unavailable("read: " + err.Error())
	}
	if resp.StatusCode != http.StatusOK {
		var e Error
		if json.Unmarshal(rb, &e) != nil || e.Code == "" {
			return Unavailable(fmt.Sprintf("unexpected status %d", resp.StatusCode))
		}
		if e.Status == 0 {
			e.Status = resp.StatusCode
		}
		return &e
	}
	if out != nil {
		if err := json.Unmarshal(rb, out); err != nil {
			return Unavailable("decode: " + err.Error())
		}
	}
	return nil
}

// Health checks BAV liveness (DB and Redis reachable).
func (c *Client) Health(ctx context.Context) error {
	return c.call(ctx, http.MethodGet, "/internal/v1/health", nil, nil)
}

// IssueChallenges requests challenges.
func (c *Client) IssueChallenges(ctx context.Context, r ChallengeRequest) ([]Challenge, error) {
	var out struct {
		Challenges []Challenge `json:"challenges"`
	}
	if err := c.call(ctx, http.MethodPost, "/internal/v1/challenges", r, &out); err != nil {
		return nil, err
	}
	return out.Challenges, nil
}

// InvalidateCredential pushes a status-cache invalidation (INV-19).
func (c *Client) InvalidateCredential(ctx context.Context, credentialID string) error {
	return c.call(ctx, http.MethodPost, "/internal/v1/credentials/invalidate",
		map[string]string{"credential_id": credentialID}, nil)
}

// SetDevClockOffset shares the dev clock offset (refused outside dev/test).
func (c *Client) SetDevClockOffset(ctx context.Context, offset time.Duration) error {
	return c.call(ctx, http.MethodPost, "/internal/v1/dev/clock",
		map[string]int64{"offset_ms": offset.Milliseconds()}, nil)
}

// AssertionDigest recomputes digest = SHA-256("PULSE-AA-v1" ‖ 0x00 ‖
// JCS(signed_payload)) from the raw envelope as received from the client.
func AssertionDigest(envelope []byte) (string, error) {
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
	h.Write([]byte(DomainAction))
	h.Write([]byte{0})
	h.Write(canon)
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// VerifyAndConsume submits the raw client envelope with the server-derived
// expectation. It returns an Outcome only if the BAV accepted it AND its
// verification token is valid, unexpired and bound to the locally
// recomputed digest, this caller, the expected user and action type.
func (c *Client) VerifyAndConsume(ctx context.Context, envelope []byte, exp Expected) (*Outcome, error) {
	digest, err := AssertionDigest(envelope)
	if err != nil {
		return nil, err
	}
	req := struct {
		Assertion string   `json:"assertion"`
		Expected  Expected `json:"expected"`
	}{string(envelope), exp}
	var out Outcome
	if err := c.call(ctx, http.MethodPost, "/internal/v1/verify", req, &out); err != nil {
		return nil, err
	}
	claims, err := VerifyToken(c.o.VTokenKey, out.Token, Binding{
		Digest: digest, Aud: c.o.Caller, UserID: exp.UserID, ActionType: exp.ActionType,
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
