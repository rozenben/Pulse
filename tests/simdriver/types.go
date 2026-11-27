package simdriver

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"time"
)

// Target is the signed target object.
type Target struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// GraceAsk requests a grace grant on a MESSAGE_SEND anchor.
type GraceAsk struct {
	XS            uint32 `json:"x_s"`
	YMax          uint32 `json:"y_max"`
	PolicyVersion uint64 `json:"policy_version"`
}

// SingleRequest is the sign-action / sign-mgmt input.
type SingleRequest struct {
	ActionType     string    `json:"action_type,omitempty"`
	MgmtType       string    `json:"mgmt_type,omitempty"`
	Target         Target    `json:"target"`
	ContentHash    string    `json:"content_hash"`
	ChallengeID    string    `json:"challenge_id"`
	Challenge      string    `json:"challenge"`
	ClientActionID string    `json:"client_action_id,omitempty"`
	ClientTs       int64     `json:"client_ts,omitempty"`
	Grace          *GraceAsk `json:"grace,omitempty"`
	// ForceSeq is a test hook modelling a rolled-back app counter.
	ForceSeq *uint64 `json:"force_seq,omitempty"`
}

// BatchItem is one batch entry.
type BatchItem struct {
	ActionType  string `json:"action_type"`
	Target      Target `json:"target"`
	ContentHash string `json:"content_hash"`
	Nonce       string `json:"nonce,omitempty"`
}

// BatchRequest is the sign-batch input.
type BatchRequest struct {
	Actions        []BatchItem `json:"actions"`
	ChallengeID    string      `json:"challenge_id"`
	Challenge      string      `json:"challenge"`
	ClientActionID string      `json:"client_action_id,omitempty"`
	ClientTs       int64       `json:"client_ts,omitempty"`
	ForceSeq       *uint64     `json:"force_seq,omitempty"`
}

// GraceRequest is the sign-grace input.
type GraceRequest struct {
	AnchorAssertionID string `json:"anchor_assertion_id,omitempty"`
	ContentHash       string `json:"content_hash"`
	ContentLen        int    `json:"content_len,omitempty"`
	ClientActionID    string `json:"client_action_id,omitempty"`
	ClientTs          int64  `json:"client_ts,omitempty"`
}

// Envelope is the §11.2 wire envelope. SignedPayload is kept raw so it can
// be forwarded byte-for-byte; use Payload() for typed access.
type Envelope struct {
	Version           int             `json:"version"`
	Format            string          `json:"format,omitempty"`
	CredentialID      string          `json:"credential_id,omitempty"`
	ChallengeID       string          `json:"challenge_id,omitempty"`
	SignedPayload     json.RawMessage `json:"signed_payload"`
	Signature         string          `json:"signature"`
	AuthenticatorData string          `json:"authenticator_data,omitempty"`
	ClientDataJSON    string          `json:"client_data_json,omitempty"`
}

// Payload is the subset of signed-payload fields tests inspect.
type Payload struct {
	V                 int             `json:"v"`
	ActionType        string          `json:"action_type"`
	MgmtType          string          `json:"mgmt_type"`
	ActorID           string          `json:"actor_id"`
	CredentialID      string          `json:"credential_id"`
	Target            *Target         `json:"target"`
	ContentHash       string          `json:"content_hash"`
	ChallengeID       string          `json:"challenge_id"`
	Challenge         string          `json:"challenge"`
	ClientActionID    string          `json:"client_action_id"`
	ClientTs          int64           `json:"client_ts"`
	Seq               uint64          `json:"seq"`
	Actions           json.RawMessage `json:"actions"`
	Grace             *GraceOffer     `json:"grace"`
	AnchorAssertionID string          `json:"anchor_assertion_id"`
	GraceIndex        uint32          `json:"grace_index"`
	PrevDigest        string          `json:"prev_digest"`
}

// Payload decodes the signed payload.
func (e *Envelope) Payload() (*Payload, error) {
	var p Payload
	if err := json.Unmarshal(e.SignedPayload, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

// GraceOffer is the grant embedded in an anchor.
type GraceOffer struct {
	GkPub         string `json:"gk_pub"`
	XS            uint32 `json:"x_s"`
	YMax          uint32 `json:"y_max"`
	PolicyVersion uint64 `json:"policy_version"`
}

// SignedAssertion is the result of an ASK signature.
type SignedAssertion struct {
	Envelope Envelope    `json:"envelope"`
	Digest   string      `json:"digest"`
	Seq      uint64      `json:"seq"`
	Grace    *GraceOffer `json:"grace,omitempty"`
}

// SignedGrace is the result of a Grace Key signature.
type SignedGrace struct {
	Envelope   Envelope `json:"envelope"`
	Digest     string   `json:"digest"`
	GraceIndex uint32   `json:"grace_index"`
	ChainEnded bool     `json:"chain_ended"`
}

// Attestation is the platform attestation object.
type Attestation struct {
	Format            string   `json:"format"`
	X5c               []string `json:"x5c"`
	AuthenticatorData string   `json:"authenticator_data,omitempty"`
	KeyID             string   `json:"key_id,omitempty"`
}

// EnrollmentMaterial is the /devices/enrollment/verify body material.
type EnrollmentMaterial struct {
	Platform            string          `json:"platform"`
	CredentialPublicKey string          `json:"credential_public_key"`
	Attestation         Attestation     `json:"attestation"`
	Binding             json.RawMessage `json:"binding"`
	BindingSignature    string          `json:"binding_signature"`
	IdentityXsig        string          `json:"identity_xsig"`
	E2ee                json.RawMessage `json:"e2ee"`
	DpopJkt             string          `json:"dpop_jkt"`
	DpopJwk             json.RawMessage `json:"dpop_jwk"`
}

// ChainStatus is the client's view of a live grace chain.
type ChainStatus struct {
	ConversationID    string  `json:"conversation_id"`
	AnchorDigest      string  `json:"anchor_digest"`
	AnchorAssertionID *string `json:"anchor_assertion_id"`
	GkPub             string  `json:"gk_pub"`
	XS                uint32  `json:"x_s"`
	YMax              uint32  `json:"y_max"`
	NextIndex         uint32  `json:"next_index"`
	ClientExpiresAt   int64   `json:"client_expires_at"`
}

// Status is the simulator's status output.
type Status struct {
	Platform           string       `json:"platform"`
	AskStatus          string       `json:"ask_status"`
	AskPublicKey       string       `json:"ask_public_key"`
	Seq                uint64       `json:"seq"`
	Locked             bool         `json:"locked"`
	BiometricLockedOut bool         `json:"biometric_locked_out"`
	FailedAttempts     uint32       `json:"failed_attempts"`
	UserID             *string      `json:"user_id"`
	CredentialID       *string      `json:"credential_id"`
	DeviceID           *string      `json:"device_id"`
	PendingGk          bool         `json:"pending_gk"`
	Grace              *ChainStatus `json:"grace"`
}

// DPoPProof is the dpop-proof output.
type DPoPProof struct {
	DPoP string `json:"dpop"`
	Jkt  string `json:"jkt"`
}

const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// NewID returns a fresh wire id "<prefix>_<26 Crockford base32>" encoding a
// UUIDv7, matching pulse-core's fixed mapping (D-28).
func NewID(prefix string) string {
	var u [16]byte
	if _, err := rand.Read(u[:]); err != nil {
		panic(fmt.Sprintf("crypto/rand: %v", err))
	}
	ms := uint64(time.Now().UnixMilli())
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], ms)
	copy(u[0:6], ts[2:8])
	u[6] = (u[6] & 0x0f) | 0x70
	u[8] = (u[8] & 0x3f) | 0x80
	return prefix + "_" + EncodeID(u)
}

// EncodeID renders 16 UUID bytes as 26 Crockford base32 characters.
func EncodeID(u [16]byte) string {
	hi := binary.BigEndian.Uint64(u[0:8])
	lo := binary.BigEndian.Uint64(u[8:16])
	out := make([]byte, 26)
	for i := 25; i >= 0; i-- {
		out[i] = crockford[lo&0x1f]
		lo = (lo >> 5) | (hi << 59)
		hi >>= 5
	}
	return string(out)
}

// OutboxItem is one frozen offline-outbox MESSAGE_SEND item.
type OutboxItem struct {
	ConversationID string `json:"conversation_id"`
	ContentHash    string `json:"content_hash"`
	Nonce          string `json:"nonce,omitempty"`
}

// OutboxFlush is the result of signing the offline outbox as one batch.
type OutboxFlush struct {
	Assertion SignedAssertion `json:"assertion"`
	Items     []OutboxItem    `json:"items"`
}
