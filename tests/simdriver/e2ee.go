package simdriver

import (
	"encoding/json"
	"strconv"
)

// SignedPrekey is the identity-signed X25519 prekey.
type SignedPrekey struct {
	KeyID     uint32 `json:"key_id"`
	Public    string `json:"public"`
	Signature string `json:"signature"`
}

// OneTimePrekey is an unsigned single-use X25519 prekey.
type OneTimePrekey struct {
	KeyID  uint32 `json:"key_id"`
	Public string `json:"public"`
}

// PrekeyUpload is the device's directory upload material.
type PrekeyUpload struct {
	SignedPrekey   SignedPrekey    `json:"signed_prekey"`
	OneTimePrekeys []OneTimePrekey `json:"one_time_prekeys"`
}

// E2EEStatus summarises the device's session store.
type E2EEStatus struct {
	CredentialID   string   `json:"credential_id"`
	IdentityKey    string   `json:"identity_key"`
	OneTimePrekeys int      `json:"one_time_prekeys"`
	Sessions       []string `json:"sessions"`
}

// PeerIdentity is the ledger-bound peer of a session.
type PeerIdentity struct {
	UserID       string `json:"user_id"`
	DeviceID     string `json:"device_id,omitempty"`
	CredentialID string `json:"credential_id"`
	IdentityKey  string `json:"identity_key"`
}

// DeviceCapsule is one per-device Double Ratchet message carrying a capsule.
type DeviceCapsule struct {
	CredentialID string          `json:"credential_id"`
	Message      json.RawMessage `json:"message"`
}

// SendMessageRequest is the input of SendMessage.
type SendMessageRequest struct {
	ConversationID string   `json:"conversation_id"`
	Text           string   `json:"text"`
	ChallengeID    string   `json:"challenge_id"`
	Challenge      string   `json:"challenge"`
	Recipients     []string `json:"recipients"`
	ClientActionID string   `json:"client_action_id,omitempty"`
	ClientTs       *int64   `json:"client_ts,omitempty"`
	// Grace asks for a grace grant (the message becomes an anchor).
	Grace *GraceAsk `json:"grace,omitempty"`
}

// SentMessage is `{C, assertion, capsules[]}`.
type SentMessage struct {
	SealedContent string          `json:"sealed_content"`
	ContentHash   string          `json:"content_hash"`
	Assertion     SignedAssertion `json:"assertion"`
	Capsules      []DeviceCapsule `json:"capsules"`
}

// Capsule returns the ratchet message addressed to credentialID.
func (m *SentMessage) Capsule(credentialID string) json.RawMessage {
	for _, c := range m.Capsules {
		if c.CredentialID == credentialID {
			return c.Message
		}
	}
	return nil
}

// OpenedMessage is a recipient's decrypted message.
type OpenedMessage struct {
	SenderCredentialID string `json:"sender_credential_id"`
	ContentHash        string `json:"content_hash"`
	Text               string `json:"text"`
}

// Prekeys returns the signed prekey and n fresh one-time prekeys.
func (d *Device) Prekeys(n int) (*PrekeyUpload, error) {
	var u PrekeyUpload
	return &u, d.run(nil, &u, "prekeys", "--count", strconv.Itoa(n))
}

// RotateSpk rotates the signed prekey.
func (d *Device) RotateSpk() (*SignedPrekey, error) {
	var s SignedPrekey
	return &s, d.run(nil, &s, "rotate-spk")
}

// E2EEStatus reports the session store.
func (d *Device) E2EEStatus() (*E2EEStatus, error) {
	var s E2EEStatus
	return &s, d.run(nil, &s, "e2ee-status")
}

// SessionInit starts a session from a fetched bundle, verified against the
// owner's GET /v1/users/{id}/credentials response.
func (d *Device) SessionInit(bundle, credentials json.RawMessage) (*PeerIdentity, error) {
	var p PeerIdentity
	return &p, d.run(map[string]any{"bundle": bundle, "credentials": credentials}, &p, "session-init")
}

// EncryptCapsules encrypts capsule for peers under the device's own ASK
// assertion envelope.
func (d *Device) EncryptCapsules(envelope any, capsule any, peers []string) ([]DeviceCapsule, error) {
	var out []DeviceCapsule
	return out, d.run(map[string]any{"envelope": envelope, "capsule": capsule, "peers": peers}, &out, "encrypt-capsules")
}

// SendMessage seals, signs MESSAGE_SEND and encrypts capsules.
func (d *Device) SendMessage(req SendMessageRequest, biometricOK bool) (*SentMessage, error) {
	var m SentMessage
	return &m, d.run(req, &m, "send-message", "--biometric-ok="+strconv.FormatBool(biometricOK))
}

// OpenMessage decrypts a capsule from the sender and opens C.
func (d *Device) OpenMessage(senderCredentials json.RawMessage, fromCredentialID, conversationID, sealedContent string,
	message json.RawMessage) (*OpenedMessage, error) {
	var o OpenedMessage
	return &o, d.run(map[string]any{
		"credentials": senderCredentials, "from_credential_id": fromCredentialID,
		"conversation_id": conversationID, "sealed_content": sealedContent, "message": message,
	}, &o, "open-message")
}
