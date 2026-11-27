package simdriver

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

var b64 = base64.RawURLEncoding

var (
	oidAndroidDev   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 32473, 1, 1}
	oidAppAttestDev = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 32473, 1, 2}
)

func requireBin(t *testing.T) {
	t.Helper()
	if _, err := os.Stat(BinPath()); err != nil {
		t.Fatalf("pulse-sim binary missing at %s (run `cargo build -p pulse-sim`): %v", BinPath(), err)
	}
}

// newDevice creates and binds a fresh simulated device.
func newDevice(t *testing.T, platform string) (*Device, string, string) {
	t.Helper()
	requireBin(t)
	d := New(filepath.Join(t.TempDir(), "device.json"))
	if _, err := d.Init(platform, "test-"+platform); err != nil {
		t.Fatal(err)
	}
	user, cred := NewID("usr"), NewID("cred")
	if _, err := d.Bind(user, cred, NewID("dev")); err != nil {
		t.Fatal(err)
	}
	return d, user, cred
}

func randChallenge(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b64.EncodeToString(b)
}

func contentHash(b []byte) string {
	h := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(h[:])
}

func messageReq(t *testing.T, conv string, grace *GraceAsk) SingleRequest {
	return SingleRequest{
		ActionType:  "MESSAGE_SEND",
		Target:      Target{Type: "conversation", ID: conv},
		ContentHash: contentHash([]byte("sealed-" + conv)),
		ChallengeID: NewID("chl"),
		Challenge:   randChallenge(t),
		Grace:       grace,
	}
}

func parseSPKI(t *testing.T, s string) *ecdsa.PublicKey {
	t.Helper()
	der, err := b64.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	k, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		t.Fatal(err)
	}
	pk, ok := k.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("not an ECDSA key: %T", k)
	}
	return pk
}

// verifyDigestSig checks a DER ECDSA signature with the digest as prehash.
func verifyDigestSig(t *testing.T, pub *ecdsa.PublicKey, digest, sig string) {
	t.Helper()
	dg, err := hex.DecodeString(strings.TrimPrefix(digest, "sha256:"))
	if err != nil || len(dg) != 32 {
		t.Fatalf("bad digest %q", digest)
	}
	sb, err := b64.DecodeString(sig)
	if err != nil {
		t.Fatal(err)
	}
	if !ecdsa.VerifyASN1(pub, dg, sb) {
		t.Fatal("signature does not verify over digest")
	}
	// Low-S (INV-7): s <= n/2.
	var rs struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(sb, &rs); err != nil {
		t.Fatal(err)
	}
	halfN := new(big.Int).Rsh(elliptic.P256().Params().N, 1)
	if rs.S.Cmp(halfN) > 0 {
		t.Fatal("signature is high-S")
	}
}

func TestBiometricFailureProducesNothingAndKeepsSeq(t *testing.T) {
	d, _, _ := newDevice(t, "android")
	_, err := d.SignAction(messageReq(t, NewID("cnv"), nil), false)
	if !IsCode(err, "BIOMETRIC_FAILED") {
		t.Fatalf("want BIOMETRIC_FAILED, got %v", err)
	}
	st, err := d.Status()
	if err != nil {
		t.Fatal(err)
	}
	if st.Seq != 0 || st.FailedAttempts != 1 {
		t.Fatalf("seq=%d failed=%d, want 0/1", st.Seq, st.FailedAttempts)
	}
}

func TestAssertionsVerifyAndSeqIncreases(t *testing.T) {
	d, user, cred := newDevice(t, "android")
	st, _ := d.Status()
	pub := parseSPKI(t, st.AskPublicKey)
	var last uint64
	for i := 0; i < 3; i++ {
		a, err := d.SignAction(messageReq(t, NewID("cnv"), nil), true)
		if err != nil {
			t.Fatal(err)
		}
		verifyDigestSig(t, pub, a.Digest, a.Envelope.Signature)
		p, err := a.Envelope.Payload()
		if err != nil {
			t.Fatal(err)
		}
		if p.ActorID != user || p.CredentialID != cred || a.Envelope.Format != "pulse-native-v1" {
			t.Fatalf("payload not bound to device: %+v", p)
		}
		if p.Seq <= last || a.Seq != p.Seq {
			t.Fatalf("seq not strictly increasing: %d after %d", p.Seq, last)
		}
		last = p.Seq
	}
}

func TestAssertionVerifiesWithPulseCore(t *testing.T) {
	cli := filepath.Join(RepoRoot(), "target", "debug", "pulse-cli")
	if _, err := os.Stat(cli); err != nil {
		t.Fatalf("pulse-cli missing at %s: %v", cli, err)
	}
	d, _, _ := newDevice(t, "ios")
	st, _ := d.Status()
	a, err := d.SignAction(messageReq(t, NewID("cnv"), nil), true)
	if err != nil {
		t.Fatal(err)
	}
	env, _ := json.Marshal(a.Envelope)
	run := func(envBytes []byte) error {
		f := filepath.Join(t.TempDir(), "env.json")
		if err := os.WriteFile(f, envBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		return exec.Command(cli, "verify-envelope", "--public-key", st.AskPublicKey, f).Run()
	}
	if err := run(env); err != nil {
		t.Fatalf("pulse-core rejected a genuine assertion: %v", err)
	}
	// Negative: tampering with the signed payload must fail verification.
	tampered := bytes.Replace(env, []byte(`"MESSAGE_SEND"`), []byte(`"POST_CREATE"`), 1)
	if err := run(tampered); err == nil {
		t.Fatal("pulse-core accepted a tampered payload")
	}
	// Negative: another device's key must not verify it.
	other, _, _ := newDevice(t, "ios")
	ost, _ := other.Status()
	f := filepath.Join(t.TempDir(), "env.json")
	_ = os.WriteFile(f, env, 0o600)
	if exec.Command(cli, "verify-envelope", "--public-key", ost.AskPublicKey, f).Run() == nil {
		t.Fatal("assertion verified under the wrong key")
	}
}

func TestBiometricChangeInvalidatesForever(t *testing.T) {
	d, _, _ := newDevice(t, "android")
	st, err := d.BiometricChange()
	if err != nil {
		t.Fatal(err)
	}
	if st.AskStatus != "INVALIDATED" {
		t.Fatalf("ask_status=%s", st.AskStatus)
	}
	for _, ok := range []bool{true, false} {
		if _, err := d.SignAction(messageReq(t, NewID("cnv"), nil), ok); !IsCode(err, "KEY_INVALIDATED") {
			t.Fatalf("want KEY_INVALIDATED, got %v", err)
		}
	}
	if _, err := d.Unlock(); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SignMgmt(SingleRequest{
		MgmtType: "DEVICE_REVOKE", Target: Target{Type: "timeline", ID: NewID("usr")},
		ContentHash: contentHash([]byte("x")), ChallengeID: NewID("chl"), Challenge: randChallenge(t),
	}, true); !IsCode(err, "KEY_INVALIDATED") {
		t.Fatalf("mgmt after invalidation: want KEY_INVALIDATED, got %v", err)
	}
	if st, _ := d.Status(); st.AskStatus != "INVALIDATED" {
		t.Fatal("invalidation did not persist")
	}
}

func TestBatchOneSignatureAndLimits(t *testing.T) {
	d, _, _ := newDevice(t, "android")
	st, _ := d.Status()
	pub := parseSPKI(t, st.AskPublicKey)
	item := func() BatchItem {
		return BatchItem{ActionType: "REACTION_SET", Target: Target{Type: "post", ID: NewID("pst")},
			ContentHash: contentHash([]byte(`{"reaction":"LIKE"}`))}
	}
	items := []BatchItem{item(), item(), item()}
	a, err := d.SignBatch(BatchRequest{Actions: items, ChallengeID: NewID("chl"), Challenge: randChallenge(t)}, true)
	if err != nil {
		t.Fatal(err)
	}
	verifyDigestSig(t, pub, a.Digest, a.Envelope.Signature)
	p, _ := a.Envelope.Payload()
	var acts []map[string]any
	if err := json.Unmarshal(p.Actions, &acts); err != nil || len(acts) != 3 || p.Grace != nil {
		t.Fatalf("bad batch payload: %s", p.Actions)
	}
	big := make([]BatchItem, 11)
	for i := range big {
		big[i] = item()
	}
	if _, err := d.SignBatch(BatchRequest{Actions: big, ChallengeID: NewID("chl"), Challenge: randChallenge(t)}, true); err == nil {
		t.Fatal("11-item batch was signed")
	}
	if _, err := d.SignBatch(BatchRequest{Actions: items, ChallengeID: NewID("chl"), Challenge: randChallenge(t)}, false); !IsCode(err, "BIOMETRIC_FAILED") {
		t.Fatalf("want BIOMETRIC_FAILED, got %v", err)
	}
}

func TestBiometricLockoutNeedsPasscode(t *testing.T) {
	d, _, _ := newDevice(t, "ios")
	for i := 0; i < 5; i++ {
		_, _ = d.SignAction(messageReq(t, NewID("cnv"), nil), false)
	}
	st, _ := d.Status()
	if !st.BiometricLockedOut {
		t.Fatal("no lockout after 5 failures")
	}
	if _, err := d.SignAction(messageReq(t, NewID("cnv"), nil), true); err == nil {
		t.Fatal("signed while biometry locked out")
	}
	if _, err := d.Unlock(); err != nil {
		t.Fatal(err)
	}
	a, err := d.SignAction(messageReq(t, NewID("cnv"), nil), true)
	if err != nil {
		t.Fatalf("biometric after passcode re-enable: %v", err)
	}
	if a.Seq != 1 {
		t.Fatalf("failed prompts advanced seq: %d", a.Seq)
	}
}

func TestOfflineOutboxBatch(t *testing.T) {
	d, _, _ := newDevice(t, "ios")
	st, _ := d.Status()
	pub := parseSPKI(t, st.AskPublicKey)
	conv := NewID("cnv")
	for i := 1; i <= 10; i++ {
		n, err := d.OutboxQueue(OutboxItem{ConversationID: conv, ContentHash: contentHash([]byte{byte(i)})})
		if err != nil || n != i {
			t.Fatalf("queue %d: %d %v", i, n, err)
		}
	}
	if _, err := d.OutboxQueue(OutboxItem{ConversationID: conv, ContentHash: contentHash([]byte{11})}); err == nil {
		t.Fatal("11th outbox item accepted")
	}
	if _, err := d.OutboxFlush(NewID("chl"), randChallenge(t), false); !IsCode(err, "BIOMETRIC_FAILED") {
		t.Fatalf("want BIOMETRIC_FAILED, got %v", err)
	}
	f, err := d.OutboxFlush(NewID("chl"), randChallenge(t), true)
	if err != nil {
		t.Fatal(err)
	}
	verifyDigestSig(t, pub, f.Assertion.Digest, f.Assertion.Envelope.Signature)
	p, _ := f.Assertion.Envelope.Payload()
	var acts []map[string]any
	if err := json.Unmarshal(p.Actions, &acts); err != nil || len(acts) != 10 || p.Grace != nil || len(f.Items) != 10 {
		t.Fatalf("bad outbox batch: %s", p.Actions)
	}
	for _, a := range acts {
		if a["action_type"] != "MESSAGE_SEND" {
			t.Fatalf("outbox item type %v", a["action_type"])
		}
	}
	if _, err := d.OutboxFlush(NewID("chl"), randChallenge(t), true); err == nil {
		t.Fatal("empty outbox flushed")
	}
}
