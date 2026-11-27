package simdriver

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGraceKeyLockAndChainEnd(t *testing.T) {
	d, _, _ := newDevice(t, "ios")
	conv := NewID("cnv")
	anchor, err := d.SignAction(messageReq(t, conv, &GraceAsk{XS: 60, YMax: 3, PolicyVersion: 1}), true)
	if err != nil {
		t.Fatal(err)
	}
	if anchor.Grace == nil || anchor.Grace.GkPub == "" {
		t.Fatal("anchor carries no grace grant")
	}
	gk := parseSPKI(t, anchor.Grace.GkPub)
	aaID := NewID("aa")

	// GK signs without any biometric input.
	g1, err := d.SignGrace(GraceRequest{AnchorAssertionID: aaID, ContentHash: contentHash([]byte("g1"))})
	if err != nil {
		t.Fatal(err)
	}
	verifyDigestSig(t, gk, g1.Digest, g1.Envelope.Signature)
	p1, _ := g1.Envelope.Payload()
	if p1.ActionType != "MESSAGE_SEND_GRACE" || p1.GraceIndex != 1 || p1.PrevDigest != anchor.Digest ||
		p1.AnchorAssertionID != aaID || p1.Target.ID != conv {
		t.Fatalf("bad grace payload: %+v", p1)
	}
	// Domain separation (INV-25): GK digest is not the ASK-style digest.
	if g1.Digest == anchor.Digest {
		t.Fatal("grace digest equals anchor digest")
	}

	// Locked device: GK refuses.
	if _, err := d.Lock(); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SignGrace(GraceRequest{AnchorAssertionID: aaID, ContentHash: contentHash([]byte("g2"))}); !IsCode(err, "DEVICE_LOCKED") {
		t.Fatalf("want DEVICE_LOCKED, got %v", err)
	}
	if _, err := d.Unlock(); err != nil {
		t.Fatal(err)
	}
	st, _ := d.Status()
	if st.Grace == nil {
		// Locking is itself a client-side chain ender in some models; the
		// simulator keeps the chain but refuses while locked.
		t.Fatal("chain unexpectedly gone after unlock")
	}
	g2, err := d.SignGrace(GraceRequest{AnchorAssertionID: aaID, ContentHash: contentHash([]byte("g2"))})
	if err != nil {
		t.Fatal(err)
	}
	p2, _ := g2.Envelope.Payload()
	if p2.GraceIndex != 2 || p2.PrevDigest != g1.Digest {
		t.Fatalf("chain link broken: %+v", p2)
	}

	// grace-end destroys the GK.
	st, err = d.GraceEnd()
	if err != nil {
		t.Fatal(err)
	}
	if st.Grace != nil {
		t.Fatal("chain survived grace-end")
	}
	if _, err := d.SignGrace(GraceRequest{AnchorAssertionID: aaID, ContentHash: contentHash([]byte("g3"))}); !IsCode(err, "GRACE_NOT_ACTIVE") {
		t.Fatalf("want GRACE_NOT_ACTIVE, got %v", err)
	}
}

func TestGraceLimitEndsChain(t *testing.T) {
	d, _, _ := newDevice(t, "android")
	if _, err := d.SignAction(messageReq(t, NewID("cnv"), &GraceAsk{XS: 60, YMax: 1, PolicyVersion: 1}), true); err != nil {
		t.Fatal(err)
	}
	aaID := NewID("aa")
	g, err := d.SignGrace(GraceRequest{AnchorAssertionID: aaID, ContentHash: contentHash([]byte("only"))})
	if err != nil {
		t.Fatal(err)
	}
	if !g.ChainEnded {
		t.Fatal("chain should end after y_max messages")
	}
	if _, err := d.SignGrace(GraceRequest{AnchorAssertionID: aaID, ContentHash: contentHash([]byte("more"))}); !IsCode(err, "GRACE_NOT_ACTIVE") {
		t.Fatalf("want GRACE_NOT_ACTIVE, got %v", err)
	}
}

func loadRoot(t *testing.T) *x509.CertPool {
	t.Helper()
	pemBytes, err := os.ReadFile(filepath.Join(DefaultRootDir(), "test-attestation-root.crt"))
	if err != nil {
		t.Fatalf("test attestation root missing (run scripts/gen-dev-keys.sh): %v", err)
	}
	blk, _ := pem.Decode(pemBytes)
	root, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	return pool
}

// verifyChain returns the leaf after verifying x5c to the test root.
func verifyChain(att Attestation, roots *x509.CertPool) (*x509.Certificate, error) {
	var certs []*x509.Certificate
	for _, c := range att.X5c {
		der, err := b64.DecodeString(c)
		if err != nil {
			return nil, err
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		certs = append(certs, cert)
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	_, err := certs[0].Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	return certs[0], err
}

func extJSON(t *testing.T, leaf *x509.Certificate, oid asn1.ObjectIdentifier) map[string]any {
	t.Helper()
	for _, e := range leaf.Extensions {
		if e.Id.Equal(oid) {
			var inner []byte
			if _, err := asn1.Unmarshal(e.Value, &inner); err != nil {
				t.Fatal(err)
			}
			var m map[string]any
			if err := json.Unmarshal(inner, &m); err != nil {
				t.Fatal(err)
			}
			return m
		}
	}
	t.Fatalf("leaf lacks extension %v", oid)
	return nil
}

func TestAndroidAttestationChain(t *testing.T) {
	roots := loadRoot(t)
	d, _, _ := newDevice(t, "android")
	ch := randChallenge(t)
	m, err := d.EnrollMaterial(ch, "genuine", true)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := verifyChain(m.Attestation, roots)
	if err != nil {
		t.Fatalf("genuine chain does not verify to the test root: %v", err)
	}
	spki, _ := b64.DecodeString(m.CredentialPublicKey)
	if string(leaf.RawSubjectPublicKeyInfo) != string(spki) {
		t.Fatal("leaf key is not the ASK")
	}
	desc := extJSON(t, leaf, oidAndroidDev)
	if desc["attestation_challenge"] != ch {
		t.Fatalf("challenge not embedded: %v", desc["attestation_challenge"])
	}
	genuineLevel := desc["attestation_security_level"]

	// Software-key variant: still chains, but the description says software.
	sw, err := d.EnrollMaterial(ch, "software-key", true)
	if err != nil {
		t.Fatal(err)
	}
	swLeaf, err := verifyChain(sw.Attestation, roots)
	if err != nil {
		t.Fatal(err)
	}
	swLevel := extJSON(t, swLeaf, oidAndroidDev)["attestation_security_level"]
	if swLevel == genuineLevel || !strings.Contains(strings.ToLower(swLevel.(string)), "software") {
		t.Fatalf("software variant not marked: %v vs %v", swLevel, genuineLevel)
	}

	// Untrusted-root variant must not chain to the test root.
	ur, err := d.EnrollMaterial(ch, "untrusted-root", true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyChain(ur.Attestation, roots); err == nil {
		t.Fatal("untrusted-root chain verified")
	}
	// Wrong-challenge variant embeds a different challenge.
	wc, _ := d.EnrollMaterial(ch, "wrong-challenge", true)
	wcLeaf, err := verifyChain(wc.Attestation, roots)
	if err != nil {
		t.Fatal(err)
	}
	if extJSON(t, wcLeaf, oidAndroidDev)["attestation_challenge"] == ch {
		t.Fatal("wrong-challenge variant embeds the real challenge")
	}
}

func TestIOSAttestationChain(t *testing.T) {
	roots := loadRoot(t)
	d, _, _ := newDevice(t, "ios")
	ch := randChallenge(t)
	m, err := d.EnrollMaterial(ch, "genuine", true)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := verifyChain(m.Attestation, roots)
	if err != nil {
		t.Fatalf("app-attest chain: %v", err)
	}
	desc := extJSON(t, leaf, oidAppAttestDev)
	if desc["nonce"] == "" || m.Attestation.AuthenticatorData == "" {
		t.Fatal("app-attest material incomplete")
	}
	// nonce = SHA-256(authData ‖ SHA-256(challenge ‖ public_key)).
	chBytes, _ := b64.DecodeString(ch)
	spki, _ := b64.DecodeString(m.CredentialPublicKey)
	cdh := sha256.Sum256(append(append([]byte{}, chBytes...), spki...))
	ad, _ := b64.DecodeString(m.Attestation.AuthenticatorData)
	nonce := sha256.Sum256(append(ad, cdh[:]...))
	if desc["nonce"] != b64.EncodeToString(nonce[:]) {
		t.Fatalf("nonce does not bind challenge and key")
	}
}

func TestEnrollmentBinding(t *testing.T) {
	d, _, _ := newDevice(t, "android")
	ch := randChallenge(t)
	if _, err := d.EnrollMaterial(ch, "genuine", false); !IsCode(err, "BIOMETRIC_FAILED") {
		t.Fatalf("enrollment without biometric: want BIOMETRIC_FAILED, got %v", err)
	}
	m, err := d.EnrollMaterial(ch, "genuine", true)
	if err != nil {
		t.Fatal(err)
	}
	var b struct {
		EnrollmentChallenge string `json:"enrollment_challenge"`
		CredentialPublicKey string `json:"credential_public_key"`
		DpopJkt             string `json:"dpop_jkt"`
		E2ee                struct {
			IdentityKey string `json:"identity_key"`
		} `json:"e2ee"`
	}
	if err := json.Unmarshal(m.Binding, &b); err != nil {
		t.Fatal(err)
	}
	if b.EnrollmentChallenge != ch || b.CredentialPublicKey != m.CredentialPublicKey || b.DpopJkt != m.DpopJkt {
		t.Fatalf("binding does not cover challenge/key/dpop: %+v", b)
	}
	// The binding JSON emitted by the simulator is already JCS (sorted keys,
	// compact, integers only), so its digest can be recomputed here.
	digest := sha256.Sum256(append([]byte("PULSE-ENROLL-v1\x00"), m.Binding...))
	ask := parseSPKI(t, m.CredentialPublicKey)
	verifyDigestSig(t, ask, "sha256:"+hexs(digest[:]), m.BindingSignature)

	// Identity key counter-signs the ASK SPKI.
	idb64 := strings.TrimPrefix(b.E2ee.IdentityKey, "ed25519:")
	idPub, err := b64.DecodeString(idb64)
	if err != nil || len(idPub) != ed25519.PublicKeySize {
		t.Fatalf("bad identity key %q", b.E2ee.IdentityKey)
	}
	spki, _ := b64.DecodeString(m.CredentialPublicKey)
	xsig, _ := b64.DecodeString(m.IdentityXsig)
	msg := append([]byte("PULSE-E2EE-XSIG-v1\x00"), spki...)
	if !ed25519.Verify(idPub, msg, xsig) {
		t.Fatal("identity xsig does not verify")
	}
	other, _, _ := newDevice(t, "android")
	ost, _ := other.Status()
	ospki, _ := b64.DecodeString(ost.AskPublicKey)
	if ed25519.Verify(idPub, append([]byte("PULSE-E2EE-XSIG-v1\x00"), ospki...), xsig) {
		t.Fatal("xsig verifies for another ASK")
	}
}

func TestDPoPProofShape(t *testing.T) {
	d, _, _ := newDevice(t, "android")
	p, err := d.DPoPProof("POST", "https://api.pulse.test/v1/actions/challenge", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(p.DPoP, ".") != 2 || p.Jkt == "" {
		t.Fatalf("bad DPoP proof: %+v", p)
	}
	hdr, _ := b64.DecodeString(strings.Split(p.DPoP, ".")[0])
	if !strings.Contains(string(hdr), `"dpop+jwt"`) || !strings.Contains(string(hdr), `"ES256"`) {
		t.Fatalf("bad DPoP header: %s", hdr)
	}
}

func hexs(b []byte) string {
	const h = "0123456789abcdef"
	out := make([]byte, 0, 2*len(b))
	for _, c := range b {
		out = append(out, h[c>>4], h[c&0xf])
	}
	return string(out)
}
