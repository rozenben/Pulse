package auth_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"pulse/services/internal/auth"
	"pulse/services/internal/bavclient"
	"pulse/services/internal/ids"
	"pulse/services/internal/stacktest"
	"pulse/simdriver"
)

// link opens a SIGNING link session for p and returns its response body.
func link(s *stacktest.Stack, p *stacktest.Pending) map[string]any {
	s.T.Helper()
	r := s.Do(p.Dev, "POST", "/v1/devices/link-sessions", map[string]any{}, p.AT)
	s.Want(r, 201, "")
	return r.Body
}

// approve has signer approve link session l with mgmtType.
func approve(s *stacktest.Stack, signer *stacktest.Account, l map[string]any, mgmtType string) stacktest.Resp {
	s.T.Helper()
	lw := l["link_session_id"].(string)
	ch := stacktest.ContentHash(s.T, map[string]any{"link_session_id": lw, "kind": l["kind"], "role": l["role"],
		"key_hash": l["key_hash"]})
	env := s.SignMgmt(signer, mgmtType, simdriver.Target{Type: "link_session", ID: lw}, ch)
	return s.Do(signer.Dev, "POST", "/v1/devices/link-sessions/"+lw+"/approve",
		map[string]any{"action_assertion": env}, signer.AT)
}

// complete exchanges p's onboarding token for a device session.
func complete(s *stacktest.Stack, owner *stacktest.Account, p *stacktest.Pending) *stacktest.Account {
	s.T.Helper()
	r := s.Do(p.Dev, "POST", "/v1/onboarding/"+p.OnboardingID+"/complete", nil, p.AT)
	s.Want(r, 200, "")
	tok := r.Body["tokens"].(map[string]any)
	a := &stacktest.Account{Dev: p.Dev, Phone: owner.Phone, UserID: owner.UserID, DeviceID: r.Body["device_id"].(string),
		CredentialID: p.CredentialID, AT: tok["access_token"].(string), RT: tok["refresh_token"].(string)}
	if p.CredentialID != "" {
		if _, err := p.Dev.Bind(a.UserID, a.CredentialID, a.DeviceID); err != nil {
			s.T.Fatal(err)
		}
	}
	return a
}

func linked(s *stacktest.Stack, primary *stacktest.Account) *stacktest.Account {
	s.T.Helper()
	p := s.PendingDevice(primary, "android", "LINKED")
	s.Want(approve(s, primary, link(s, p), "DEVICE_LINK"), 200, "")
	return complete(s, primary, p)
}

func revoke(s *stacktest.Stack, by *stacktest.Account, deviceWire string) stacktest.Resp {
	s.T.Helper()
	ch := stacktest.ContentHash(s.T, auth.RevokeContent(deviceWire))
	env := s.SignMgmt(by, "DEVICE_REVOKE", simdriver.Target{Type: "device", ID: deviceWire}, ch)
	return s.Do(by.Dev, "DELETE", "/v1/devices/"+deviceWire, map[string]any{"action_assertion": env}, by.AT)
}

// checkLedger fetches the account's credentials response and requires the
// pulse-core verifier (signatures, key bindings, roles) to accept it.
func checkLedger(s *stacktest.Stack, a *stacktest.Account) {
	s.T.Helper()
	r := s.Do(a.Dev, "GET", "/v1/users/"+a.UserID+"/credentials", nil, a.AT)
	s.Want(r, 200, "")
	if ok, out := ledgerVerify(s.T, r.Raw); !ok {
		s.T.Fatalf("ledger-verify failed: %s\n%s", out, r.Raw)
	}
}

func credStatus(s *stacktest.Stack, wire string) string {
	s.T.Helper()
	var st string
	if err := s.Pool.QueryRow(s.T.Context(), `SELECT status FROM credentials WHERE id = $1`, uuidOf(s.T, wire)).Scan(&st); err != nil {
		s.T.Fatal(err)
	}
	return st
}

func uuidOf(t testing.TB, wire string) ids.UUID {
	t.Helper()
	_, u, err := ids.Parse(wire)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestDevicesAFlowALink(t *testing.T) {
	s := stacktest.New(t, stacktest.Options{})
	primary := s.FirstDevice("ios")
	p := s.PendingDevice(primary, "android", "LINKED")
	l := link(s, p)

	// Before approval: no session, no reads, no writes.
	s.Want(s.Do(p.Dev, "POST", "/v1/onboarding/"+p.OnboardingID+"/complete", nil, p.AT), 403, "CREDENTIAL_ON_HOLD")
	s.Want(s.Do(p.Dev, "GET", "/v1/devices", nil, p.AT), 403, "ONBOARDING_SCOPE")
	s.Want(s.Do(p.Dev, "GET", "/v1/feed", nil, p.AT), 403, "ONBOARDING_SCOPE")

	// A PROBATION primary may not link (granting type needs ACTIVE).
	s.Want(approve(s, primary, l, "DEVICE_LINK"), 403, "PROBATION_RESTRICTED")
	// The endpoint derives the type: a PRIMARY_TRANSFER signature for a link is refused.
	s.Activate(primary)
	r := approve(s, primary, l, "PRIMARY_TRANSFER")
	if r.Status < 400 {
		t.Fatalf("mismatched mgmt type accepted: %d %s", r.Status, r.Raw)
	}
	r = approve(s, primary, l, "DEVICE_LINK")
	s.Want(r, 200, "")
	if r.Body["status"] != "PROBATION" || r.Body["role"] != "LINKED" {
		t.Fatalf("approve body %s", r.Raw)
	}
	if got := credStatus(s, p.CredentialID); got != "PROBATION" {
		t.Fatalf("status %s", got)
	}
	var until time.Time
	_ = s.Pool.QueryRow(t.Context(), `SELECT probation_until FROM credentials WHERE id = $1`, uuidOf(t, p.CredentialID)).Scan(&until)
	if d := until.Sub(s.Clk.Now()); d < 23*time.Hour || d > 25*time.Hour {
		t.Fatalf("probation %v", d)
	}
	// Ledger ADD signed by the primary's credential.
	if n := s.Count(`SELECT count(*) FROM device_ledger WHERE event = 'ADD' AND credential_id = $1 AND signer_credential_id = $2`,
		uuidOf(t, p.CredentialID), uuidOf(t, primary.CredentialID)); n != 1 {
		t.Fatalf("ledger ADD rows %d", n)
	}
	// The change is announced to the verified handle and to every device.
	wantLedgerNotice(s, primary.Phone, "DEVICE_LINK", primary.DeviceID, p.DeviceID)
	// Replay of the same approval link session is refused.
	s.Want(approve(s, primary, l, "DEVICE_LINK"), 410, "LINK_SESSION_EXPIRED")

	ln := complete(s, primary, p)
	s.Want(s.Do(ln.Dev, "GET", "/v1/devices", nil, ln.AT), 200, "")
	checkLedger(s, primary)
	// Session hand-off is single-use.
	s.Want(s.Do(p.Dev, "POST", "/v1/onboarding/"+p.OnboardingID+"/complete", nil, p.AT), 401, "")

	// A linked device cannot link devices.
	s.Activate(ln)
	p2 := s.PendingDevice(primary, "android", "LINKED")
	s.Want(approve(s, ln, link(s, p2), "DEVICE_LINK"), 403, "ROLE_NOT_PERMITTED")
}

func TestDevicesACapsAndExpiry(t *testing.T) {
	s := stacktest.New(t, stacktest.Options{})
	primary := s.FirstDevice("ios")
	s.Activate(primary)
	for i := 0; i < 3; i++ {
		s.ResetOTPSends(primary.Phone) // OTP send limit: 3 per hour per handle
		linked(s, primary)
	}
	s.ResetOTPSends(primary.Phone)
	p := s.PendingDevice(primary, "android", "LINKED")
	s.Want(approve(s, primary, link(s, p), "DEVICE_LINK"), 409, "DEVICE_LIMIT")
	if got := credStatus(s, p.CredentialID); got != "PENDING" {
		t.Fatalf("over-cap credential is %s", got)
	}

	// Expired QR session: signed in time, submitted after 5 minutes.
	s2 := stacktest.New(t, stacktest.Options{})
	pr := s2.FirstDevice("ios")
	s2.Activate(pr)
	q := s2.PendingDevice(pr, "android", "LINKED")
	l := link(s2, q)
	s2.Clk.Advance(6 * time.Minute)
	s2.Want(approve(s2, pr, l, "DEVICE_LINK"), 410, "LINK_SESSION_EXPIRED")

	// Unapproved PENDING is revoked after 24 h.
	s2.Clk.Advance(25 * time.Hour)
	s2.Want(s2.Do(pr.Dev, "POST", "/v1/dev/jobs/auth-tick", nil, ""), 200, "")
	if got := credStatus(s2, q.CredentialID); got != "REVOKED" {
		t.Fatalf("stale PENDING is %s", got)
	}
}

func TestDevicesAPrimaryTransfer(t *testing.T) {
	s := stacktest.New(t, stacktest.Options{})
	old := s.FirstDevice("ios")
	s.Activate(old)
	pre := s.MustChallenge(old, "POST_CREATE") // obtained while still live
	p := s.PendingDevice(old, "android", "PRIMARY")
	l := link(s, p)
	if l["mgmt_type"] != "PRIMARY_TRANSFER" {
		t.Fatalf("link %v", l)
	}
	s.Want(approve(s, old, l, "PRIMARY_TRANSFER"), 200, "")
	if credStatus(s, old.CredentialID) != "REVOKED" || credStatus(s, p.CredentialID) != "PROBATION" {
		t.Fatal("transfer did not swap credentials")
	}
	if n := s.Count(`SELECT count(*) FROM credentials WHERE user_id = (SELECT user_id FROM credentials WHERE id = $1)
		AND role = 'PRIMARY' AND status <> 'REVOKED'`, uuidOf(t, p.CredentialID)); n != 1 {
		t.Fatalf("live primaries %d", n)
	}
	if n := s.Count(`SELECT count(*) FROM device_ledger WHERE event IN ('PROMOTE','REVOKE') AND signer_credential_id = $1`,
		uuidOf(t, old.CredentialID)); n != 2 {
		t.Fatalf("ledger PROMOTE+REVOKE %d", n)
	}
	// Announced to the handle, the new primary and the retired one.
	wantLedgerNotice(s, old.Phone, "PRIMARY_TRANSFER", old.DeviceID, p.DeviceID)
	// Old device: session dead, BAV refuses its credential.
	s.Want(s.Do(old.Dev, "GET", "/v1/devices", nil, old.AT), 401, "")
	h := stacktest.ContentHash(t, map[string]any{"x": 1})
	tgt := simdriver.Target{Type: "timeline", ID: old.UserID}
	env := s.Sign(old, pre, "POST_CREATE", tgt, h)
	_, err := s.BAV.Client.VerifyAndConsume(t.Context(), env, bavclient.Expected{UserID: old.UserID, DeviceID: old.DeviceID,
		ActionType: "POST_CREATE", Target: &bavclient.Target{Type: tgt.Type, ID: tgt.ID}, ContentHash: h})
	if e := bavclient.AsError(err); e == nil || e.Code != "CREDENTIAL_REVOKED" {
		t.Fatalf("old credential verdict: %v", err)
	}
	np := complete(s, old, p)
	s.Want(s.Do(np.Dev, "GET", "/v1/devices", nil, np.AT), 200, "")
	checkLedger(s, np)
}

func TestDevicesATransferAtFullCap(t *testing.T) {
	s := stacktest.New(t, stacktest.Options{})
	old := s.FirstDevice("ios")
	s.Activate(old)
	for i := 0; i < 3; i++ {
		s.ResetOTPSends(old.Phone)
		linked(s, old)
	}
	s.ResetOTPSends(old.Phone)
	p := s.PendingDevice(old, "android", "PRIMARY")
	s.Want(approve(s, old, link(s, p), "PRIMARY_TRANSFER"), 200, "")
	if n := s.Count(`SELECT count(*) FROM credentials WHERE user_id = $1 AND status IN ('HOLD','PROBATION','ACTIVE','FROZEN')`,
		uuidOf(t, old.UserID)); n != 4 {
		t.Fatalf("signing credentials %d", n)
	}
	np := complete(s, old, p)
	checkLedger(s, np)
}

func TestDevicesALeftoverSessionOfRevokedDevice(t *testing.T) {
	s := stacktest.New(t, stacktest.Options{})
	primary := s.FirstDevice("ios")
	s.Activate(primary)
	ln := linked(s, primary)
	s.Want(s.Do(ln.Dev, "GET", "/v1/devices", nil, ln.AT), 200, "")
	// Simulate a lost post-commit session kill: the device is revoked but
	// its session family row is untouched. Authentication must still fail.
	if _, err := s.Pool.Exec(t.Context(), `UPDATE devices SET revoked_at = now() WHERE id = $1`, uuidOf(t, ln.DeviceID)); err != nil {
		t.Fatal(err)
	}
	s.Want(s.Do(ln.Dev, "GET", "/v1/devices", nil, ln.AT), 401, "")
	// Same for a credential revoked without its device row.
	s.ResetOTPSends(primary.Phone)
	ln2 := linked(s, primary)
	if _, err := s.Pool.Exec(t.Context(), `UPDATE credentials SET status = 'REVOKED', revoked_at = now() WHERE id = $1`,
		uuidOf(t, ln2.CredentialID)); err != nil {
		t.Fatal(err)
	}
	s.Want(s.Do(ln2.Dev, "GET", "/v1/devices", nil, ln2.AT), 401, "")
	// The revoke transaction itself ends the device's session families.
	s.ResetOTPSends(primary.Phone)
	ln3 := linked(s, primary)
	s.Want(revoke(s, primary, ln3.DeviceID), 200, "")
	if n := s.Count(`SELECT count(*) FROM session_families WHERE device_id = $1 AND revoked_at IS NULL`, uuidOf(t, ln3.DeviceID)); n != 0 {
		t.Fatalf("live session families after revoke: %d", n)
	}
	checkLedger(s, primary)
}

func TestDevicesARevokeAndSessions(t *testing.T) {
	s := stacktest.New(t, stacktest.Options{})
	primary := s.FirstDevice("ios")
	s.Activate(primary)
	ln := linked(s, primary)
	dev := uuidOf(t, ln.DeviceID)
	user := uuidOf(t, primary.UserID)
	tx, err := s.Pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	for _, q := range []string{
		`SET LOCAL session_replication_role = replica`,
		`INSERT INTO queued_messages (message_id, conversation_id, conversation_seq, sender_user_id, sender_device_id,
		  assertion_id, sealed_content, content_hash, assertion_envelope, server_ts, expires_at, backstop_at)
		  VALUES ('01900000-0000-7000-8000-000000000001', gen_random_uuid(), 1, $1, $2, gen_random_uuid(),
		  decode(repeat('ab', 80), 'hex'), sha256(decode(repeat('ab', 80), 'hex')), '\x7b7d', now(), now() + interval '30 days', now() + interval '31 days')`,
		`INSERT INTO message_pending (message_id, device_id, user_id) VALUES ('01900000-0000-7000-8000-000000000001', $2, $1)`,
		`INSERT INTO device_inbox (device_id, day, item_id, frame_kind, message_id, created_at)
		  VALUES ($2, current_date, gen_random_uuid(), 'MESSAGE', '01900000-0000-7000-8000-000000000001', now())`,
	} {
		args := []any{}
		switch {
		case strings.HasPrefix(q, "INSERT INTO device_inbox"):
			args = []any{dev}
			q = strings.ReplaceAll(q, "$2", "$1")
		case q[0] != 'S':
			args = []any{user, dev}
		}
		if _, err := tx.Exec(t.Context(), q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	// A PROBATION linked device cannot revoke.
	s.Want(revoke(s, ln, primary.DeviceID), 403, "PROBATION_RESTRICTED")
	r := revoke(s, primary, ln.DeviceID)
	s.Want(r, 200, "")
	if credStatus(s, ln.CredentialID) != "REVOKED" {
		t.Fatal("not revoked")
	}
	wantLedgerNotice(s, primary.Phone, "DEVICE_REVOKE", primary.DeviceID, ln.DeviceID)
	s.Want(s.Do(ln.Dev, "GET", "/v1/devices", nil, ln.AT), 401, "")
	if n := s.Count(`SELECT count(*) FROM device_inbox WHERE device_id = $1`, dev) +
		s.Count(`SELECT count(*) FROM message_pending WHERE device_id = $1`, dev) +
		s.Count(`SELECT count(*) FROM queued_messages WHERE message_id = '01900000-0000-7000-8000-000000000001'`); n != 0 {
		t.Fatalf("queue rows left: %d", n)
	}
	if n := s.Count(`SELECT count(*) FROM device_ledger WHERE event = 'REVOKE' AND credential_id = $1`, uuidOf(t, ln.CredentialID)); n != 1 {
		t.Fatalf("ledger REVOKE %d", n)
	}
	checkLedger(s, primary)
	var body struct {
		Devices []map[string]any `json:"devices"`
	}
	lr := s.Do(primary.Dev, "GET", "/v1/devices", nil, primary.AT)
	s.Want(lr, 200, "")
	_ = json.Unmarshal(lr.Raw, &body)
	if len(body.Devices) != 2 {
		t.Fatalf("devices %s", lr.Raw)
	}
	// Re-login of the revoked key is refused; re-login of the live primary works.
	s.ResetOTPSends(primary.Phone)
	p := s.StartOnboarding(primary.Phone, ln.Dev)
	s.Want(s.Enroll(p, "android", "LINKED"), 403, "CREDENTIAL_REVOKED")
	p2 := s.StartOnboarding(primary.Phone, primary.Dev)
	rl := s.Enroll(p2, "ios", "PRIMARY")
	s.Want(rl, 200, "")
	if rl.Body["relogin"] != true || rl.Body["credential_id"] != primary.CredentialID {
		t.Fatalf("relogin %s", rl.Raw)
	}
}

func TestDevicesASchemaGuard(t *testing.T) {
	s := stacktest.New(t, stacktest.Options{})
	primary := s.FirstDevice("ios")
	p := s.PendingDevice(primary, "android", "LINKED")
	_, err := s.Pool.Exec(t.Context(), `UPDATE credentials SET status = 'PROBATION' WHERE id = $1`, uuidOf(t, p.CredentialID))
	if err == nil {
		t.Fatal("PENDING -> PROBATION without approval committed")
	}
}

func TestDevicesACompanionLink(t *testing.T) {
	s := stacktest.New(t, stacktest.Options{})
	primary := s.FirstDevice("ios")
	s.Activate(primary)
	p := s.StartOnboarding(primary.Phone, s.Device("android"))
	proof, err := p.Dev.DPoPProof("GET", "http://x/", "", "")
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	ik := "ed25519:" + base64.RawURLEncoding.EncodeToString(pub)
	stmt, err := auth.CompanionStatement(primary.UserID, p.OnboardingID, ik, proof.Jkt)
	if err != nil {
		t.Fatal(err)
	}
	// A signature over another DPoP key is refused.
	bad, _ := auth.CompanionStatement(primary.UserID, p.OnboardingID, ik, "other")
	req := map[string]any{"kind": "COMPANION", "platform": "WEB", "identity_key": ik,
		"identity_sig": base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, bad))}
	s.Want(s.Do(p.Dev, "POST", "/v1/devices/link-sessions", req, p.AT), 403, "ATTESTATION_REJECTED")
	req["identity_sig"] = base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, stmt))
	r := s.Do(p.Dev, "POST", "/v1/devices/link-sessions", req, p.AT)
	s.Want(r, 201, "")
	s.Want(approve(s, primary, r.Body, "DEVICE_LINK"), 200, "")
	c := complete(s, primary, p)
	lr := s.Do(c.Dev, "GET", "/v1/devices", nil, c.AT)
	s.Want(lr, 200, "")
	if n := s.Count(`SELECT count(*) FROM devices WHERE kind = 'COMPANION' AND revoked_at IS NULL`); n != 1 {
		t.Fatalf("companions %d", n)
	}
	// A companion session holds no credential: it cannot obtain challenges.
	cr := s.Do(c.Dev, "POST", "/v1/actions/challenge", map[string]any{"action_type": "POST_CREATE", "count": 1}, c.AT)
	if cr.Status < 400 {
		t.Fatalf("companion got challenges: %s", cr.Raw)
	}
}
