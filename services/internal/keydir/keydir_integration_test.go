package keydir_test

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"pulse/services/internal/ids"
	"pulse/services/internal/stacktest"
	"pulse/simdriver"
)

// env is a stack with helpers for the Key Directory.
type env struct {
	*stacktest.Stack
}

func newEnv(t *testing.T) *env { return &env{stacktest.New(t, stacktest.Options{})} }

// publish uploads the signed prekey and n one-time prekeys of a.
func (e *env) publish(a *stacktest.Account, n int) *simdriver.PrekeyUpload {
	e.T.Helper()
	u, err := a.Dev.Prekeys(n)
	if err != nil {
		e.T.Fatal(err)
	}
	e.Want(e.Do(a.Dev, "PUT", "/v1/keys/signed-prekey", u.SignedPrekey, a.AT), 200, "")
	if n > 0 {
		e.Want(e.Do(a.Dev, "POST", "/v1/keys/one-time-prekeys", map[string]any{"one_time_prekeys": u.OneTimePrekeys}, a.AT), 201, "")
	}
	return u
}

type bundlesResp struct {
	UserID  string            `json:"user_id"`
	Bundles []json.RawMessage `json:"bundles"`
}

type bundleView struct {
	DeviceID      string `json:"device_id"`
	CredentialID  string `json:"credential_id"`
	IdentityKey   string `json:"identity_key"`
	IdentityXsig  string `json:"identity_xsig"`
	OneTimePrekey *struct {
		KeyID uint32 `json:"key_id"`
	} `json:"one_time_prekey"`
}

// bundles fetches owner's bundles as caller.
func (e *env) bundles(caller, owner *stacktest.Account) []json.RawMessage {
	e.T.Helper()
	r := e.Do(caller.Dev, "GET", "/v1/users/"+owner.UserID+"/prekey-bundles", nil, caller.AT)
	e.Want(r, 200, "")
	var b bundlesResp
	if err := json.Unmarshal(r.Raw, &b); err != nil {
		e.T.Fatal(err)
	}
	return b.Bundles
}

func view(t *testing.T, raw json.RawMessage) bundleView {
	t.Helper()
	var v bundleView
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func (e *env) credentials(caller, owner *stacktest.Account) json.RawMessage {
	e.T.Helper()
	r := e.Do(caller.Dev, "GET", "/v1/users/"+owner.UserID+"/credentials", nil, caller.AT)
	e.Want(r, 200, "")
	return r.Raw
}

// connect opens a session from a to b's freshly fetched bundle.
func (e *env) connect(a, b *stacktest.Account) {
	e.T.Helper()
	bs := e.bundles(a, b)
	if len(bs) != 1 {
		e.T.Fatalf("want 1 bundle, got %d", len(bs))
	}
	p, err := a.Dev.SessionInit(bs[0], e.credentials(a, b))
	if err != nil {
		e.T.Fatalf("session-init: %v", err)
	}
	if p.CredentialID != b.CredentialID {
		e.T.Fatalf("session bound to %s, want %s", p.CredentialID, b.CredentialID)
	}
}

func (e *env) send(from, to *stacktest.Account, conv, text string, bio bool) (*simdriver.SentMessage, error) {
	e.T.Helper()
	ch := e.MustChallenge(from, "MESSAGE_SEND")
	from.Dev.NowMs = e.Clk.Now().UnixMilli()
	return from.Dev.SendMessage(simdriver.SendMessageRequest{ConversationID: conv, Text: text,
		ChallengeID: ch.ChallengeID, Challenge: ch.Challenge, Recipients: []string{to.CredentialID}}, bio)
}

func (e *env) mustSend(from, to *stacktest.Account, conv, text string) *simdriver.SentMessage {
	e.T.Helper()
	m, err := e.send(from, to, conv, text, true)
	if err != nil {
		e.T.Fatalf("send-message: %v", err)
	}
	if len(m.Capsules) != 1 || m.Capsule(to.CredentialID) == nil {
		e.T.Fatalf("capsules: %+v", m.Capsules)
	}
	return m
}

func (e *env) open(to, from *stacktest.Account, conv string, m *simdriver.SentMessage, creds json.RawMessage) (string, error) {
	e.T.Helper()
	o, err := to.Dev.OpenMessage(creds, from.CredentialID, conv, m.SealedContent, m.Capsule(to.CredentialID))
	if err != nil {
		return "", err
	}
	return o.Text, nil
}

func (e *env) mustOpen(to, from *stacktest.Account, conv string, m *simdriver.SentMessage, want string) {
	e.T.Helper()
	got, err := e.open(to, from, conv, m, e.credentials(to, from))
	if err != nil {
		e.T.Fatalf("open-message %q: %v", want, err)
	}
	if got != want {
		e.T.Fatalf("opened %q, want %q", got, want)
	}
}

func conversation() string { w, _ := ids.New(ids.Conversation, time.Now()); return w }

// Two simulators establish a session from a directory bundle and exchange
// capsules in both directions, with out-of-order delivery.
func TestSessionFromDirectoryBundleBothDirectionsOutOfOrder(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.FirstDevice("ios"), e.FirstDevice("android")
	e.publish(alice, 3)
	e.publish(bob, 3)
	conv := conversation()

	e.connect(alice, bob)
	m1 := e.mustSend(alice, bob, conv, "hello bob")
	m2 := e.mustSend(alice, bob, conv, "second")
	m3 := e.mustSend(alice, bob, conv, "third")
	// Bob receives 3, 1, 2: the first to arrive still carries the X3DH header.
	e.mustOpen(bob, alice, conv, m3, "third")
	e.mustOpen(bob, alice, conv, m1, "hello bob")
	e.mustOpen(bob, alice, conv, m2, "second")
	// Replaying a delivered capsule fails (message keys are single-use).
	if _, err := e.open(bob, alice, conv, m2, e.credentials(bob, alice)); err == nil {
		t.Fatal("replayed capsule was accepted")
	}

	// Bob answers over the established session (no bundle fetch).
	r1 := e.mustSend(bob, alice, conv, "hi alice")
	r2 := e.mustSend(bob, alice, conv, "how are you")
	e.mustOpen(alice, bob, conv, r2, "how are you")
	e.mustOpen(alice, bob, conv, r1, "hi alice")
	// And another round trip after the DH ratchet stepped.
	e.mustOpen(bob, alice, conv, e.mustSend(alice, bob, conv, "fine"), "fine")

	st, err := alice.Dev.E2EEStatus()
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Sessions) != 1 || st.Sessions[0] != bob.CredentialID {
		t.Fatalf("alice sessions: %v", st.Sessions)
	}
	// Alice's bundle fetch consumed exactly one of Bob's one-time prekeys.
	r := e.Do(bob.Dev, "GET", "/v1/keys/count", nil, bob.AT)
	e.Want(r, 200, "")
	if n := r.Body["one_time_prekeys"].(float64); n != 2 {
		t.Fatalf("bob one-time prekeys left: %v", n)
	}
}

// A cancelled biometric prompt consumes no ratchet state: the next message
// still decrypts in order and no capsule was produced.
func TestCancelledPromptConsumesNoRatchetState(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.FirstDevice("ios"), e.FirstDevice("ios")
	e.publish(bob, 1)
	conv := conversation()
	e.connect(alice, bob)
	before := e2eeState(t, alice)
	if m, err := e.send(alice, bob, conv, "never sent", false); err == nil {
		t.Fatalf("send with cancelled prompt succeeded: %+v", m)
	}
	after := e2eeState(t, alice)
	if before != after {
		t.Fatalf("store changed by a cancelled prompt:\n%s\n%s", before, after)
	}
	e.mustOpen(bob, alice, conv, e.mustSend(alice, bob, conv, "after cancel"), "after cancel")
}

// e2eeState is the simulator's persisted session store (ratchet state).
func e2eeState(t *testing.T, a *stacktest.Account) string {
	t.Helper()
	raw, err := os.ReadFile(a.Dev.State)
	if err != nil {
		t.Fatal(err)
	}
	var st map[string]json.RawMessage
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	if len(st["e2ee"]) < 10 {
		t.Fatalf("no e2ee state in %s", a.Dev.State)
	}
	return string(st["e2ee"])
}

func mustStatus(t *testing.T, a *stacktest.Account) *simdriver.E2EEStatus {
	t.Helper()
	s, err := a.Dev.E2EEStatus()
	if err != nil {
		t.Fatal(err)
	}
	return s
}
