package auth_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"testing"

	"pulse/services/internal/jcs"
	"pulse/services/internal/stacktest"
	"pulse/simdriver"
)

// M23 review: behavioural tests for POST /v1/devices/enrollment/webauthn/verify
// (D-15). Registrations are built byte-exactly in Go so the attack cases
// (caller-chosen public key, foreign DPoP key) can be expressed directly.

const webOrigin = "http://localhost:5173"

var cdpAAGUID = []byte{1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8}

// --- minimal CBOR encoder (definite lengths only) ---

func cborHead(major byte, n int) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 256:
		return []byte{major<<5 | 24, byte(n)}
	default:
		return []byte{major<<5 | 25, byte(n >> 8), byte(n)}
	}
}
func cborBytes(b []byte) []byte { return append(cborHead(2, len(b)), b...) }
func cborText(s string) []byte  { return append(cborHead(3, len(s)), s...) }
func cborInt(i int) []byte {
	if i >= 0 {
		return cborHead(0, i)
	}
	return cborHead(1, -1-i)
}

func coseP256(pub *ecdsa.PublicKey) []byte {
	x, y := make([]byte, 32), make([]byte, 32)
	pub.X.FillBytes(x)
	pub.Y.FillBytes(y)
	out := cborHead(5, 5)
	for _, kv := range [][]byte{cborInt(1), cborInt(2), cborInt(3), cborInt(-7), cborInt(-1), cborInt(1),
		cborInt(-2), cborBytes(x), cborInt(-3), cborBytes(y)} {
		out = append(out, kv...)
	}
	return out
}

// webReg is one WebAuthn registration attempt for an onboarding session.
type webReg struct {
	binding   map[string]any
	idKey     ed25519.PrivateKey
	credKey   *ecdsa.PrivateKey // nil: credPub is caller-chosen without a private key
	credPub   *ecdsa.PublicKey
	fmt       string // "packed" (self attestation) or "none"
	flags     byte
	challenge string
	chID      string
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// newWebReg fetches enrollment options and builds a binding for jkt.
func newWebReg(s *stacktest.Stack, p *stacktest.Pending, jkt string) *webReg {
	s.T.Helper()
	o := s.Do(p.Dev, "POST", "/v1/devices/enrollment/options", map[string]any{"platform": "webauthn"}, p.AT)
	s.Want(o, 200, "")
	_, idKey, _ := ed25519.GenerateKey(rand.Reader)
	_, mls, _ := ed25519.GenerateKey(rand.Reader)
	spk := make([]byte, 32)
	_, _ = rand.Read(spk)
	spkMsg := append([]byte("PULSE-SPK-v1\x00"), 0, 0, 0, 1)
	spkMsg = append(spkMsg, spk...)
	ck, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return &webReg{
		binding: map[string]any{
			"v": 1, "enrollment_challenge": o.Body["challenge"], "platform": "webauthn",
			"e2ee": map[string]any{
				"identity_key": "ed25519:" + b64(idKey.Public().(ed25519.PublicKey)),
				"signed_prekey": map[string]any{"key_id": 1, "public": "x25519:" + b64(spk),
					"signature": b64(ed25519.Sign(idKey, spkMsg))},
				"mls_signature_key": "ed25519:" + b64(mls.Public().(ed25519.PublicKey)),
			},
			"device":   map[string]any{"model": "Chromium", "os_version": "Linux", "app_version": "0.1.0", "name": "web"},
			"dpop_jkt": jkt,
		},
		idKey: idKey, credKey: ck, credPub: &ck.PublicKey, fmt: "packed",
		flags: 0x45, // UP | UV | AT
		chID:  o.Body["challenge_id"].(string),
	}
}

// body builds the verify request body (role and account are added by callers).
func (w *webReg) body(t testing.TB) map[string]any {
	t.Helper()
	raw, _ := json.Marshal(w.binding)
	canon, err := jcs.Transform(raw)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(append([]byte("PULSE-ENROLL-WEB-v1\x00"), canon...))
	cdj, _ := json.Marshal(map[string]any{"type": "webauthn.create", "challenge": b64(digest[:]),
		"origin": webOrigin, "crossOrigin": false})
	credID := make([]byte, 16)
	_, _ = rand.Read(credID)
	rp := sha256.Sum256([]byte("localhost"))
	ad := append([]byte{}, rp[:]...)
	ad = append(ad, w.flags, 0, 0, 0, 0)
	ad = append(ad, cdpAAGUID...)
	ad = binary.BigEndian.AppendUint16(ad, uint16(len(credID)))
	ad = append(ad, credID...)
	ad = append(ad, coseP256(w.credPub)...)
	stmt := cborHead(5, 0)
	if w.fmt == "packed" {
		cdh := sha256.Sum256(cdj)
		h := sha256.Sum256(append(append([]byte{}, ad...), cdh[:]...))
		sig, err := ecdsa.SignASN1(rand.Reader, w.credKey, h[:])
		if err != nil {
			t.Fatal(err)
		}
		stmt = append(cborHead(5, 2), cborText("alg")...)
		stmt = append(stmt, cborInt(-7)...)
		stmt = append(stmt, cborText("sig")...)
		stmt = append(stmt, cborBytes(sig)...)
	}
	ao := cborHead(5, 3)
	ao = append(ao, cborText("fmt")...)
	ao = append(ao, cborText(w.fmt)...)
	ao = append(ao, cborText("attStmt")...)
	ao = append(ao, stmt...)
	ao = append(ao, cborText("authData")...)
	ao = append(ao, cborBytes(ad)...)
	spki, err := x509.MarshalPKIXPublicKey(w.credPub)
	if err != nil {
		t.Fatal(err)
	}
	xsig := ed25519.Sign(w.idKey, append([]byte("PULSE-E2EE-XSIG-v1\x00"), spki...))
	return map[string]any{"challenge_id": w.chID, "binding": w.binding, "credential_id": b64(credID),
		"attestation_object": b64(ao), "client_data_json": b64(cdj), "identity_xsig": b64(xsig)}
}

func jktOf(t testing.TB, d *simdriver.Device) string {
	t.Helper()
	p, err := d.DPoPProof("GET", "http://localhost/x", "", "")
	if err != nil {
		t.Fatal(err)
	}
	return p.Jkt
}

func webVerify(s *stacktest.Stack, p *stacktest.Pending, body map[string]any) stacktest.Resp {
	s.T.Helper()
	return s.Do(p.Dev, "POST", "/v1/devices/enrollment/webauthn/verify", body, p.AT)
}

func rowCounts(s *stacktest.Stack) string {
	return fmt.Sprintf("users=%d devices=%d credentials=%d ledger=%d",
		s.Count(`SELECT count(*) FROM users`), s.Count(`SELECT count(*) FROM devices`),
		s.Count(`SELECT count(*) FROM credentials`), s.Count(`SELECT count(*) FROM device_ledger`))
}

func devPlatformStack(t *testing.T) *stacktest.Stack {
	return stacktest.New(t, stacktest.Options{BAVEnv: []string{"PULSE_WEBAUTHN_DEV_PLATFORM=1"}})
}

// The core review finding: a WebAuthn registration carrying the public key of
// one of the user's live credentials (readable from the public credential
// list) must never yield a session for that device. With the dev platform
// policy a fmt=none attestation is not verified at all, so the attacker needs
// only an OTP and the victim's SPKI, not the private key.
func TestWebEnrollKnownKeyNeverReLogsIn(t *testing.T) {
	s := devPlatformStack(t)
	victim := s.FirstDevice("ios")
	s.Activate(victim)
	var spki []byte
	if err := s.Pool.QueryRow(t.Context(), `SELECT public_key_spki FROM credentials WHERE id = $1`,
		uuidOf(t, victim.CredentialID)).Scan(&spki); err != nil {
		t.Fatal(err)
	}
	pub, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		t.Fatal(err)
	}
	before := rowCounts(s)
	sessionsBefore := s.Count(`SELECT count(*) FROM session_families WHERE scope = 'session'`)
	for _, f := range []string{"none"} {
		p := s.StartOnboarding(victim.Phone, s.Device("android"))
		w := newWebReg(s, p, jktOf(t, p.Dev))
		w.fmt, w.credKey, w.credPub = f, nil, pub.(*ecdsa.PublicKey)
		r := webVerify(s, p, w.body(t))
		if r.Status < 400 {
			t.Fatalf("known key accepted: %d %s", r.Status, r.Raw)
		}
		if _, ok := r.Body["tokens"]; ok {
			t.Fatalf("session issued for a known key: %s", r.Raw)
		}
		s.Want(r, 403, "ATTESTATION_REJECTED")
		// The onboarding token still has onboarding scope only.
		s.Want(s.Do(p.Dev, "GET", "/v1/devices", nil, p.AT), 403, "ONBOARDING_SCOPE")
	}
	if after := rowCounts(s); after != before {
		t.Fatalf("rows changed: %s -> %s", before, after)
	}
	if n := s.Count(`SELECT count(*) FROM session_families WHERE scope = 'session'`); n != sessionsBefore {
		t.Fatalf("sessions %d -> %d", sessionsBefore, n)
	}
}

// A genuine (new-key) WebAuthn enrollment is PENDING/LINKED and has no
// authority until the primary approves it with DEVICE_LINK.
func TestWebEnrollPendingUntilDeviceLink(t *testing.T) {
	s := devPlatformStack(t)
	primary := s.FirstDevice("ios")
	for _, f := range []string{"packed", "none"} {
		p := s.StartOnboarding(primary.Phone, s.Device("android"))
		w := newWebReg(s, p, jktOf(t, p.Dev))
		w.fmt = f
		r := webVerify(s, p, w.body(t))
		s.Want(r, 201, "")
		if r.Body["status"] != "PENDING" || r.Body["role"] != "LINKED" {
			t.Fatalf("%s: body %s", f, r.Raw)
		}
		if _, ok := r.Body["tokens"]; ok {
			t.Fatalf("%s: PENDING enrollment issued a session: %s", f, r.Raw)
		}
		cred := r.Body["credential_id"].(string)
		var kind, role, status string
		var uvAssured, bio bool
		if err := s.Pool.QueryRow(t.Context(), `SELECT kind, role, status, biometric_bound FROM credentials WHERE id = $1`,
			uuidOf(t, cred)).Scan(&kind, &role, &status, &bio); err != nil {
			t.Fatal(err)
		}
		_ = uvAssured
		if kind != "WEBAUTHN" || role != "LINKED" || status != "PENDING" || bio {
			t.Fatalf("%s: row kind=%s role=%s status=%s bio=%v", f, kind, role, status, bio)
		}
		p.CredentialID, p.DeviceID = cred, r.Body["device_id"].(string)
		// No session, no reads, before approval.
		s.Want(s.Do(p.Dev, "POST", "/v1/onboarding/"+p.OnboardingID+"/complete", nil, p.AT), 403, "CREDENTIAL_ON_HOLD")
		s.Want(s.Do(p.Dev, "GET", "/v1/conversations", nil, p.AT), 403, "ONBOARDING_SCOPE")
		s.Want(s.Do(p.Dev, "POST", "/v1/actions/challenge",
			map[string]any{"action_type": "CALL_PLACE", "count": 1}, p.AT), 403, "ONBOARDING_SCOPE")
		if f == "packed" {
			s.Activate(primary)
			l := link(s, p)
			s.Want(approve(s, primary, l, "DEVICE_LINK"), 200, "")
			if got := credStatus(s, cred); got != "PROBATION" {
				t.Fatalf("after DEVICE_LINK status %s", got)
			}
		}
	}
}

func TestWebEnrollHandlerNegatives(t *testing.T) {
	s := devPlatformStack(t)
	primary := s.FirstDevice("ios")

	t.Run("role PRIMARY refused", func(t *testing.T) {
		p := s.StartOnboarding(primary.Phone, s.Device("android"))
		before := rowCounts(s)
		b := newWebReg(s, p, jktOf(t, p.Dev)).body(t)
		b["role"] = "PRIMARY"
		s.Want(webVerify(s, p, b), 403, "ROLE_NOT_PERMITTED")
		if after := rowCounts(s); after != before {
			t.Fatalf("rows changed: %s -> %s", before, after)
		}
	})
	t.Run("new account refused", func(t *testing.T) {
		phone := randomPhone()
		d := s.Device("android")
		st := s.Do(d, "POST", "/v1/onboarding/sessions", map[string]any{"handle": phone}, "")
		s.Want(st, 201, "")
		id := st.Body["onboarding_id"].(string)
		v := s.Do(d, "POST", "/v1/onboarding/"+id+"/otp/verify", map[string]any{"code": otpFor(s, phone)}, "")
		s.Want(v, 200, "")
		p := &stacktest.Pending{Dev: d, OnboardingID: id, AT: v.Body["tokens"].(map[string]any)["access_token"].(string)}
		before := rowCounts(s)
		s.Want(webVerify(s, p, newWebReg(s, p, jktOf(t, d)).body(t)), 403, "ROLE_NOT_PERMITTED")
		b := newWebReg(s, p, jktOf(t, d)).body(t)
		b["account"] = map[string]any{"handle": "webonly", "display_name": "W"}
		s.Want(webVerify(s, p, b), 403, "ROLE_NOT_PERMITTED")
		if after := rowCounts(s); after != before {
			t.Fatalf("rows changed: %s -> %s", before, after)
		}
	})
	t.Run("account body on existing user refused", func(t *testing.T) {
		p := s.StartOnboarding(primary.Phone, s.Device("android"))
		before := rowCounts(s)
		b := newWebReg(s, p, jktOf(t, p.Dev)).body(t)
		b["account"] = map[string]any{"handle": "webonly2", "display_name": "W"}
		s.Want(webVerify(s, p, b), 403, "ROLE_NOT_PERMITTED")
		if after := rowCounts(s); after != before {
			t.Fatalf("rows changed: %s -> %s", before, after)
		}
	})
	t.Run("binding for another DPoP key refused", func(t *testing.T) {
		s.ResetOTPSends(primary.Phone)
		p := s.StartOnboarding(primary.Phone, s.Device("android"))
		before := rowCounts(s)
		other := jktOf(t, s.Device("android"))
		s.Want(webVerify(s, p, newWebReg(s, p, other).body(t)), 403, "ATTESTATION_REJECTED")
		if after := rowCounts(s); after != before {
			t.Fatalf("rows changed: %s -> %s", before, after)
		}
	})
	t.Run("UV=0 refused even with dev platform policy", func(t *testing.T) {
		p := s.StartOnboarding(primary.Phone, s.Device("android"))
		before := rowCounts(s)
		w := newWebReg(s, p, jktOf(t, p.Dev))
		w.fmt, w.flags = "none", 0x41
		s.Want(webVerify(s, p, w.body(t)), 403, "ATTESTATION_REJECTED")
		if after := rowCounts(s); after != before {
			t.Fatalf("rows changed: %s -> %s", before, after)
		}
	})
}

// Without the dev platform policy (the test profile default) fmt=none is refused.
func TestWebEnrollNoneRefusedWithoutDevPlatform(t *testing.T) {
	s := stacktest.New(t, stacktest.Options{})
	primary := s.FirstDevice("ios")
	p := s.StartOnboarding(primary.Phone, s.Device("android"))
	w := newWebReg(s, p, jktOf(t, p.Dev))
	w.fmt = "none"
	s.Want(webVerify(s, p, w.body(t)), 403, "ATTESTATION_REJECTED")
}

func otpFor(s *stacktest.Stack, handle string) string {
	s.T.Helper()
	entries, err := s.Outbox.List(s.T.Context(), handle, 0, 500)
	if err != nil {
		s.T.Fatal(err)
	}
	for i := len(entries) - 1; i >= 0; i-- {
		if entries[i].Kind == "otp" {
			var b struct{ Code string }
			_ = json.Unmarshal(entries[i].Body, &b)
			return b.Code
		}
	}
	s.T.Fatalf("no OTP for %s", handle)
	return ""
}
