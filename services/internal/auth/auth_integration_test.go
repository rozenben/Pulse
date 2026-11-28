package auth_test

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"pulse/simdriver"
)

func cliBinary(t testing.TB) string {
	if b := os.Getenv("PULSE_CLI_BIN"); b != "" {
		return b
	}
	b := filepath.Join(simdriver.RepoRoot(), "target", "debug", "pulse-cli")
	if _, err := os.Stat(b); err != nil {
		t.Fatalf("pulse-cli not built at %s (make test-auth builds it)", b)
	}
	return b
}

// ledgerVerify runs `pulse-cli ledger-verify` on a credentials response.
func ledgerVerify(t testing.TB, doc []byte) (bool, string) {
	t.Helper()
	f := filepath.Join(t.TempDir(), "creds.json")
	if err := os.WriteFile(f, doc, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(cliBinary(t), "ledger-verify", f).CombinedOutput()
	if err != nil {
		if _, ok := err.(*exec.ExitError); !ok {
			t.Fatal(err)
		}
		return false, string(out)
	}
	return true, string(out)
}

func TestFirstDeviceFlowAndLedger(t *testing.T) {
	e := newEnv(t, true)
	ctx := context.Background()
	d := e.device("android")
	phone := randomPhone()
	onbID, onbTok, _ := e.onboard(d, phone)

	// INV-3/INV-14: an OTP alone yields only an onboarding token, which can
	// neither read nor write anywhere outside onboarding.
	for _, c := range []struct{ m, p string }{
		{"GET", "/v1/sessions"}, {"GET", "/v1/sessions/current"},
		{"GET", "/v1/users/usr_00000000000000000000000000/credentials"},
		{"POST", "/v1/blocks"}, {"POST", "/v1/messages"}, {"POST", "/v1/actions/challenge"},
	} {
		e.want(e.do(d, c.m, c.p, map[string]any{}, onbTok), 403, "ONBOARDING_SCOPE")
	}
	if got := e.do(d, "GET", "/v1/onboarding/"+onbID, nil, onbTok); got.status != 200 || got.body["state"] != "ENROLLING" {
		t.Fatalf("onboarding status: %d %s", got.status, got.raw)
	}

	r := e.enroll(d, "android", onbTok, "genuine", map[string]any{"handle": randomUsername(), "display_name": "Ada"})
	e.want(r, 201, "")
	if r.body["status"] != "PROBATION" || r.body["role"] != "PRIMARY" || r.body["ledger_seq"] != float64(1) {
		t.Fatalf("enroll result %s", r.raw)
	}
	uid, cid := r.body["user_id"].(string), r.body["credential_id"].(string)
	at := r.body["tokens"].(map[string]any)["access_token"].(string)
	rt := r.body["tokens"].(map[string]any)["refresh_token"].(string)

	// The onboarding token ended with the flow.
	e.want(e.do(d, "GET", "/v1/onboarding/"+onbID, nil, onbTok), 401, "SESSION_INVALID")

	if n := e.count(`SELECT count(*) FROM device_ledger WHERE event = 'ADD' AND seq = 1 AND signer_credential_id = credential_id`); n != 1 {
		t.Fatalf("genesis ADD rows = %d", n)
	}
	if n := e.count(`SELECT count(*) FROM devices WHERE e2ee_published_at IS NOT NULL AND e2ee_keys IS NOT NULL`); n != 1 {
		t.Fatalf("published devices = %d", n)
	}
	if n := e.count(`SELECT count(*) FROM kt_log`); n != 2 {
		t.Fatalf("kt leaves = %d", n)
	}
	if n := e.count(`SELECT count(*) FROM credentials WHERE status = 'PROBATION'
		AND probation_until BETWEEN now() + interval '6 days 23 hours' AND now() + interval '7 days 1 hour'`); n != 1 {
		t.Fatalf("probation rows = %d", n)
	}

	cr := e.do(d, "GET", "/v1/users/"+uid+"/credentials", nil, at)
	e.want(cr, 200, "")
	creds := cr.body["credentials"].([]any)
	if len(creds) != 1 || creds[0].(map[string]any)["credential_id"] != cid ||
		creds[0].(map[string]any)["status"] != "PROBATION" || creds[0].(map[string]any)["e2ee"] == nil {
		t.Fatalf("credentials %s", cr.raw)
	}
	if ok, out := ledgerVerify(t, cr.raw); !ok {
		t.Fatalf("ledger-verify failed on a genuine ledger: %s", out)
	}
	// Tampering with any part of an entry breaks verification.
	tamper := func(mut func(item map[string]any)) []byte {
		var doc map[string]any
		_ = json.Unmarshal(cr.raw, &doc)
		mut(doc["ledger"].([]any)[0].(map[string]any))
		b, _ := json.Marshal(doc)
		return b
	}
	for name, mut := range map[string]func(map[string]any){
		"role":      func(it map[string]any) { it["entry"].(map[string]any)["role"] = "LINKED" },
		"ts":        func(it map[string]any) { it["entry"].(map[string]any)["ts"] = float64(1) },
		"hash":      func(it map[string]any) { it["entry_hash"] = "sha256:00" },
		"signature": func(it map[string]any) { it["signature"] = "MEUCIQ" },
		"auth_doc":  func(it map[string]any) { it["auth_doc"].(map[string]any)["dpop_jkt"] = "AAAA" },
	} {
		if ok, _ := ledgerVerify(t, tamper(mut)); ok {
			t.Fatalf("tampered %s still verifies", name)
		}
	}

	// After 7 days of test clock the scheduler activates the credential.
	e.clk.Advance(FirstProbationPlus)
	res, err := e.svc.Tick(ctx)
	if err != nil || res.Activated != 1 {
		t.Fatalf("tick %+v %v", res, err)
	}
	ref := e.do(d, "POST", "/v1/sessions/refresh", map[string]any{"refresh_token": rt}, "")
	e.want(ref, 200, "")
	cr = e.do(d, "GET", "/v1/users/"+uid+"/credentials", nil, ref.body["access_token"].(string))
	e.want(cr, 200, "")
	if cr.body["credentials"].([]any)[0].(map[string]any)["status"] != "ACTIVE" {
		t.Fatalf("not ACTIVE after probation: %s", cr.raw)
	}
	if ok, out := ledgerVerify(t, cr.raw); !ok {
		t.Fatalf("ledger-verify: %s", out)
	}
}

const FirstProbationPlus = 7*24*time.Hour + time.Minute

func TestStartResponseIdenticalForKnownAndUnknown(t *testing.T) {
	e := newEnv(t, true)
	a := e.firstDevice("ios")
	strip := func(r resp) map[string]any {
		e.want(r, 201, "")
		m := map[string]any{}
		for k, v := range r.body {
			m[k] = v
		}
		delete(m, "onboarding_id")
		delete(m, "expires_at")
		otp := map[string]any{}
		for k, v := range m["otp"].(map[string]any) {
			otp[k] = v
		}
		delete(otp, "sent_to")
		m["otp"] = otp
		return m
	}
	known := e.start(e.device("android"), a.phone)
	unknown := e.start(e.device("android"), randomPhone())
	if !reflect.DeepEqual(strip(known), strip(unknown)) {
		t.Fatalf("responses differ:\nknown   %s\nunknown %s", known.raw, unknown.raw)
	}
	var kk, uk []string
	for k := range known.body {
		kk = append(kk, k)
	}
	for k := range unknown.body {
		uk = append(uk, k)
	}
	if len(kk) != len(uk) {
		t.Fatalf("key sets differ: %v %v", kk, uk)
	}
	// Bad handles are refused the same way regardless of accounts.
	e.want(e.start(e.device("android"), "not-a-handle"), 400, "BAD_REQUEST")
}

func TestOTPLockoutAndSendLimit(t *testing.T) {
	e := newEnv(t, false)
	d := e.device("android")
	phone := randomPhone()
	s := e.start(d, phone)
	e.want(s, 201, "")
	id := s.body["onboarding_id"].(string)
	code := e.lastOTP(phone)
	wrong := "000000"
	if code == wrong {
		wrong = "111111"
	}
	for i := 0; i < 5; i++ {
		e.want(e.do(d, "POST", "/v1/onboarding/"+id+"/otp/verify", map[string]any{"code": wrong}, ""), 400, "OTP_INVALID")
	}
	// The code is locked: even the right code is refused.
	e.want(e.do(d, "POST", "/v1/onboarding/"+id+"/otp/verify", map[string]any{"code": code}, ""), 429, "OTP_RATE_LIMITED")
	if n := e.count(`SELECT count(*) FROM session_families`); n != 0 {
		t.Fatalf("a locked OTP issued %d token families", n)
	}
	// Another device's DPoP key cannot use this onboarding session.
	other := e.device("ios")
	e.want(e.do(other, "POST", "/v1/onboarding/"+id+"/otp/verify", map[string]any{"code": code}, ""), 401, "SESSION_INVALID")

	// 3 sends per hour per handle: the 4th within the hour is refused.
	e.want(e.start(d, phone), 201, "")
	e.want(e.start(d, phone), 201, "")
	r := e.start(d, phone)
	e.want(r, 429, "OTP_RATE_LIMITED")
	if r.hdr.Get("Retry-After") == "" {
		t.Fatal("no Retry-After")
	}
	// Starting without a DPoP proof is refused.
	e.want(e.do(nil, "POST", "/v1/onboarding/sessions", map[string]any{"handle": randomPhone()}, ""), 401, "SESSION_INVALID")
}

func TestRejectedAttestationLeavesNoRows(t *testing.T) {
	e := newEnv(t, true)
	for _, variant := range []string{"software-key", "untrusted-root"} {
		d := e.device("android")
		id, at, _ := e.onboard(d, randomPhone())
		r := e.enroll(d, "android", at, variant, map[string]any{"handle": randomUsername(), "display_name": "Eve"})
		e.want(r, 403, "ATTESTATION_REJECTED")
		for _, tbl := range []string{"users", "devices", "credentials", "device_ledger", "kt_log"} {
			if n := e.count(`SELECT count(*) FROM ` + tbl); n != 0 {
				t.Fatalf("%s: %s has %d rows", variant, tbl, n)
			}
		}
		if g := e.do(d, "GET", "/v1/onboarding/"+id, nil, at); g.body["state"] != "ENROLLING" {
			t.Fatalf("onboarding state %s", g.raw)
		}
	}
}

func TestBAVUnavailableFailsClosed(t *testing.T) {
	e := newEnv(t, false)
	d := e.device("android")
	_, at, _ := e.onboard(d, randomPhone())
	e.want(e.do(d, "POST", "/v1/devices/enrollment/options", map[string]any{"platform": "android_keystore"}, at), 503, "BAV_UNAVAILABLE")
}

func TestSecondDeviceStaysPendingAndUnlisted(t *testing.T) {
	e := newEnv(t, true)
	ctx := context.Background()
	a := e.firstDevice("android")
	d2 := e.device("ios")
	_, at2, v := e.onboard(d2, a.phone)
	if v.body["account_exists"] != true || v.body["flow"] != nil {
		t.Fatalf("verify for existing account: %s", v.raw)
	}
	// The onboarding token of an existing account still cannot read it.
	e.want(e.do(d2, "GET", "/v1/users/"+a.userID+"/credentials", nil, at2), 403, "ONBOARDING_SCOPE")
	r := e.enroll(d2, "ios", at2, "genuine", nil)
	e.want(r, 201, "")
	if r.body["status"] != "PENDING" || r.body["tokens"] != nil {
		t.Fatalf("second device: %s", r.raw)
	}
	cr := e.do(a.dev, "GET", "/v1/users/"+a.userID+"/credentials", nil, a.at)
	e.want(cr, 200, "")
	if n := len(cr.body["credentials"].([]any)); n != 1 || len(cr.body["ledger"].([]any)) != 1 {
		t.Fatalf("pending device listed: %s", cr.raw)
	}
	if n := e.count(`SELECT count(*) FROM devices WHERE e2ee_published_at IS NULL`); n != 1 {
		t.Fatalf("unpublished devices = %d", n)
	}
	// No approval within 24 h: the PENDING credential is revoked.
	e.clk.Advance(25 * time.Hour)
	res, err := e.svc.Tick(ctx)
	if err != nil || res.PendingRevoked != 1 {
		t.Fatalf("tick %+v %v", res, err)
	}
	if n := e.count(`SELECT count(*) FROM credentials WHERE status = 'REVOKED' AND revoke_reason = 'PENDING_EXPIRED'`); n != 1 {
		t.Fatalf("revoked = %d", n)
	}
}

func TestCancelRevokesPending(t *testing.T) {
	e := newEnv(t, true)
	a := e.firstDevice("android")
	d2 := e.device("android")
	id, at2, _ := e.onboard(d2, a.phone)
	e.want(e.enroll(d2, "android", at2, "genuine", nil), 201, "")
	if g := e.do(d2, "DELETE", "/v1/onboarding/"+id, nil, at2); g.status != 204 {
		t.Fatalf("cancel: %d %s", g.status, g.raw)
	}
	if n := e.count(`SELECT count(*) FROM credentials WHERE status = 'REVOKED'`); n != 1 {
		t.Fatalf("revoked = %d", n)
	}
	e.want(e.do(d2, "GET", "/v1/onboarding/"+id, nil, at2), 401, "SESSION_INVALID")
}
