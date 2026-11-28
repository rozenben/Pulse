package auth_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"pulse/services/internal/auth"
	"pulse/services/internal/stacktest"
	"pulse/simdriver"
)

// approveReq signs (on the calling goroutine) and returns the approval path
// and body, so the HTTP call itself can run concurrently.
func approveReq(s *stacktest.Stack, signer *stacktest.Account, l map[string]any, mgmtType string) (string, map[string]any) {
	s.T.Helper()
	lw := l["link_session_id"].(string)
	ch := stacktest.ContentHash(s.T, map[string]any{"link_session_id": lw, "kind": l["kind"], "role": l["role"],
		"key_hash": l["key_hash"]})
	env := s.SignMgmt(signer, mgmtType, simdriver.Target{Type: "link_session", ID: lw}, ch)
	return "/v1/devices/link-sessions/" + lw + "/approve", map[string]any{"action_assertion": env}
}

func revokeReq(s *stacktest.Stack, by *stacktest.Account, deviceWire string) (string, map[string]any) {
	s.T.Helper()
	ch := stacktest.ContentHash(s.T, auth.RevokeContent(deviceWire))
	env := s.SignMgmt(by, "DEVICE_REVOKE", simdriver.Target{Type: "device", ID: deviceWire}, ch)
	return "/v1/devices/" + deviceWire, map[string]any{"action_assertion": env}
}

// accountLock holds a row lock on one users row from a second connection.
// FOR NO KEY UPDATE conflicts with the service's FOR UPDATE but not with
// the FOR KEY SHARE that foreign-key checks take, so the BAV can still
// write its assertion row: a request stalls exactly where the device-set
// transaction takes the account lock, after the BAV's verdict.
type accountLock struct {
	s    *stacktest.Stack
	conn *pgx.Conn // dedicated: the service's pool must stay free for the stalled request
	pid  int32
}

func holdAccount(s *stacktest.Stack, userWire string) *accountLock {
	s.T.Helper()
	ctx := context.Background()
	conn, err := pgx.ConnectConfig(ctx, s.Pool.Config().ConnConfig)
	if err != nil {
		s.T.Fatal(err)
	}
	a := &accountLock{s: s, conn: conn}
	s.T.Cleanup(func() { _ = conn.Close(context.Background()) })
	a.exec(`BEGIN`)
	if err := conn.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&a.pid); err != nil {
		s.T.Fatal(err)
	}
	a.exec(`SELECT 1 FROM users WHERE id = $1 FOR NO KEY UPDATE`, uuidOf(s.T, userWire))
	return a
}

func (a *accountLock) exec(sql string, args ...any) {
	a.s.T.Helper()
	if _, err := a.conn.Exec(context.Background(), sql, args...); err != nil {
		a.s.T.Fatalf("%s: %v", sql, err)
	}
}

// waitBlocked waits until n backends of this test's database are waiting
// for a lock (directly behind the holder, or queued behind another waiter),
// each on the account-lock statement of a device-set transaction.
func (a *accountLock) waitBlocked(n int) {
	a.s.T.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		// pg_stat_activity is snapshotted per transaction; this one stays open.
		a.exec(`SELECT pg_stat_clear_snapshot()`)
		rows, err := a.conn.Query(context.Background(),
			`SELECT query FROM pg_stat_activity WHERE datname = current_database() AND pid <> $1
			 AND wait_event_type = 'Lock'`, a.pid)
		if err != nil {
			a.s.T.Fatal(err)
		}
		var qs []string
		for rows.Next() {
			var q string
			if err := rows.Scan(&q); err != nil {
				a.s.T.Fatal(err)
			}
			qs = append(qs, q)
		}
		rows.Close()
		if len(qs) == n {
			for _, q := range qs {
				if !strings.Contains(q, "FROM users WHERE id = $1 FOR UPDATE") {
					a.s.T.Fatalf("request is blocked somewhere other than the account lock: %q", q)
				}
			}
			return
		}
		if time.Now().After(deadline) {
			a.s.T.Fatalf("timed out waiting for %d blocked requests (have %v)", n, qs)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// async sends a prepared request from another goroutine.
func async(s *stacktest.Stack, a *stacktest.Account, method, path string, body map[string]any) <-chan stacktest.Resp {
	ch := make(chan stacktest.Resp, 1)
	go func() { ch <- s.Do(a.Dev, method, path, body, a.AT) }()
	return ch
}

// The signer's credential is re-checked inside the transaction that holds
// the account lock: a signer ended (or demoted) between the BAV's verdict
// and the lock can neither link nor revoke, and nothing is written.
func TestDevicesASignerEndedBeforeLock(t *testing.T) {
	s := stacktest.New(t, stacktest.Options{})
	primary := s.FirstDevice("ios")
	s.Activate(primary)
	ln := linked(s, primary)
	s.Activate(ln)
	s.ResetOTPSends(primary.Phone)
	p := s.PendingDevice(primary, "android", "LINKED")
	l := link(s, p)
	pc := uuidOf(t, primary.CredentialID)
	ledgerRows := s.Count(`SELECT count(*) FROM device_ledger`)

	restore := func() {
		t.Helper()
		for _, q := range []string{
			`UPDATE credentials SET status = 'ACTIVE', role = 'PRIMARY', revoked_at = NULL WHERE id = $1`,
			`UPDATE devices SET revoked_at = NULL WHERE id = (SELECT device_id FROM credentials WHERE id = $1)`,
		} {
			if _, err := s.Pool.Exec(t.Context(), q, pc); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.BAV.Client.InvalidateCredential(t.Context(), primary.CredentialID); err != nil {
			t.Fatal(err)
		}
	}
	unchanged := func(what string) {
		t.Helper()
		if got := credStatus(s, p.CredentialID); got != "PENDING" {
			t.Fatalf("%s: pending credential is %s", what, got)
		}
		if got := credStatus(s, ln.CredentialID); got != "ACTIVE" {
			t.Fatalf("%s: linked credential is %s", what, got)
		}
		if n := s.Count(`SELECT count(*) FROM device_ledger`); n != ledgerRows {
			t.Fatalf("%s: ledger grew from %d to %d rows", what, ledgerRows, n)
		}
		if n := s.Count(`SELECT count(*) FROM device_approvals WHERE credential_id = $1`, uuidOf(t, p.CredentialID)) +
			s.Count(`SELECT count(*) FROM device_revocations WHERE device_id = $1`, uuidOf(t, ln.DeviceID)) +
			s.Count(`SELECT count(*) FROM devices WHERE id = $1 AND revoked_at IS NOT NULL`, uuidOf(t, ln.DeviceID)) +
			s.Count(`SELECT count(*) FROM link_sessions WHERE id = $1 AND state <> 'OPEN'`, uuidOf(t, l["link_session_id"].(string))); n != 0 {
			t.Fatalf("%s: %d rows written by a refused change", what, n)
		}
		// The ledger is still accepted by the pulse-core verifier.
		checkLedger(s, ln)
	}

	cases := []struct {
		name, flip, code string
		revoke           bool
	}{
		{"link/revoked", `UPDATE credentials SET status = 'REVOKED', revoked_at = now() WHERE id = $1`, "CREDENTIAL_REVOKED", false},
		{"link/frozen", `UPDATE credentials SET status = 'FROZEN' WHERE id = $1`, "CREDENTIAL_REVOKED", false},
		{"link/demoted", `UPDATE credentials SET role = 'LINKED' WHERE id = $1`, "ROLE_NOT_PERMITTED", false},
		{"link/device-revoked", `UPDATE devices SET revoked_at = now() WHERE id = (SELECT device_id FROM credentials WHERE id = $1)`,
			"CREDENTIAL_REVOKED", false},
		{"revoke/revoked", `UPDATE credentials SET status = 'REVOKED', revoked_at = now() WHERE id = $1`, "CREDENTIAL_REVOKED", true},
	}
	for _, c := range cases {
		method, path, body := "POST", "", map[string]any(nil)
		if c.revoke {
			method = "DELETE"
			path, body = revokeReq(s, primary, ln.DeviceID)
		} else {
			path, body = approveReq(s, primary, l, "DEVICE_LINK")
		}
		lock := holdAccount(s, primary.UserID)
		res := async(s, primary, method, path, body)
		lock.waitBlocked(1)
		lock.exec(c.flip, pc)
		lock.exec(`COMMIT`)
		r := <-res
		if r.Status != 403 || r.Body["code"] != c.code {
			t.Fatalf("%s: got %d %s, want 403 %s", c.name, r.Status, r.Raw, c.code)
		}
		// Undo the simulated concurrent change, then require that the
		// refused request itself changed nothing.
		restore()
		unchanged(c.name)
	}

	// An account frozen under the lock blocks linking (§6.10).
	path, body := approveReq(s, primary, l, "DEVICE_LINK")
	lock := holdAccount(s, primary.UserID)
	res := async(s, primary, "POST", path, body)
	lock.waitBlocked(1)
	lock.exec(`UPDATE users SET frozen_at = now() WHERE id = $1`, uuidOf(t, primary.UserID))
	lock.exec(`COMMIT`)
	if r := <-res; r.Status != 423 || r.Body["code"] != "ACCOUNT_FROZEN" {
		t.Fatalf("frozen: got %d %s", r.Status, r.Raw)
	}
	if _, err := s.Pool.Exec(t.Context(), `UPDATE users SET frozen_at = NULL WHERE id = $1`, uuidOf(t, primary.UserID)); err != nil {
		t.Fatal(err)
	}
	unchanged("frozen")

	// Nothing was half-written: the same link session is still approvable.
	s.Want(approve(s, primary, l, "DEVICE_LINK"), 200, "")
	checkLedger(s, primary)
}

// Two ACTIVE devices revoke each other at the same moment. Both pass the
// BAV; exactly one may commit, and the ledger must stay verifiable.
func TestDevicesAMutualRevokeRace(t *testing.T) {
	s := stacktest.New(t, stacktest.Options{})
	primary := s.FirstDevice("ios")
	s.Activate(primary)
	ln := linked(s, primary)
	s.Activate(ln)
	p1, b1 := revokeReq(s, primary, ln.DeviceID)
	p2, b2 := revokeReq(s, ln, primary.DeviceID)
	lock := holdAccount(s, primary.UserID)
	r1 := async(s, primary, "DELETE", p1, b1)
	r2 := async(s, ln, "DELETE", p2, b2)
	lock.waitBlocked(2)
	lock.exec(`ROLLBACK`)
	a, b := <-r1, <-r2
	winner, loser := primary, b
	switch {
	case a.Status == 200 && b.Status != 200:
	case b.Status == 200 && a.Status != 200:
		winner, loser = ln, a
	default:
		t.Fatalf("want exactly one success: %d %s / %d %s", a.Status, a.Raw, b.Status, b.Raw)
	}
	if loser.Status != 403 || loser.Body["code"] != "CREDENTIAL_REVOKED" {
		t.Fatalf("loser got %d %s", loser.Status, loser.Raw)
	}
	user := uuidOf(t, primary.UserID)
	if n := s.Count(`SELECT count(*) FROM device_ledger WHERE user_id = $1 AND event = 'REVOKE'`, user); n != 1 {
		t.Fatalf("ledger REVOKE rows %d", n)
	}
	if n := s.Count(`SELECT count(*) FROM credentials WHERE user_id = $1 AND status = 'ACTIVE'`, user); n != 1 {
		t.Fatalf("live credentials %d", n)
	}
	if got := credStatus(s, winner.CredentialID); got != "ACTIVE" {
		t.Fatalf("winner is %s", got)
	}
	checkLedger(s, winner)
}

// companionLink opens a COMPANION link session on a fresh device.
func companionLink(s *stacktest.Stack, primary *stacktest.Account) (*stacktest.Pending, map[string]any) {
	s.T.Helper()
	s.ResetOTPSends(primary.Phone)
	p := s.StartOnboarding(primary.Phone, s.Device("android"))
	proof, err := p.Dev.DPoPProof("GET", "http://x/", "", "")
	if err != nil {
		s.T.Fatal(err)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	ik := "ed25519:" + base64.RawURLEncoding.EncodeToString(pub)
	stmt, err := auth.CompanionStatement(primary.UserID, p.OnboardingID, ik, proof.Jkt)
	if err != nil {
		s.T.Fatal(err)
	}
	r := s.Do(p.Dev, "POST", "/v1/devices/link-sessions", map[string]any{"kind": "COMPANION", "platform": "WEB",
		"identity_key": ik, "identity_sig": base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, stmt))}, p.AT)
	s.Want(r, 201, "")
	return p, r.Body
}

// INV-17: at most 4 companions; a companion exists only by approval.
func TestDevicesACompanionCap(t *testing.T) {
	s := stacktest.New(t, stacktest.Options{})
	primary := s.FirstDevice("ios")
	s.Activate(primary)
	user := uuidOf(t, primary.UserID)
	live := `SELECT count(*) FROM devices WHERE user_id = $1 AND kind = 'COMPANION' AND revoked_at IS NULL`
	var last string
	for i := 0; i < auth.MaxCompanions; i++ {
		_, l := companionLink(s, primary)
		r := approve(s, primary, l, "DEVICE_LINK")
		s.Want(r, 200, "")
		last = r.Body["device_id"].(string)
	}
	if n := s.Count(live, user); n != auth.MaxCompanions {
		t.Fatalf("companions %d", n)
	}
	_, l5 := companionLink(s, primary)
	s.Want(approve(s, primary, l5, "DEVICE_LINK"), 409, "DEVICE_LIMIT")
	if n := s.Count(`SELECT count(*) FROM devices WHERE user_id = $1 AND kind = 'COMPANION'`, user); n != auth.MaxCompanions {
		t.Fatalf("a fifth companion device row exists (%d rows)", n)
	}
	if n := s.Count(`SELECT count(*) FROM link_sessions WHERE id = $1 AND state = 'OPEN'`, uuidOf(t, l5["link_session_id"].(string))); n != 1 {
		t.Fatal("refused link session was not left open")
	}
	// Companions do not count against the signing caps.
	s.ResetOTPSends(primary.Phone)
	linked(s, primary)
	// Unlinking one frees a slot.
	s.Want(revoke(s, primary, last), 200, "")
	s.Want(approve(s, primary, l5, "DEVICE_LINK"), 200, "")
	if n := s.Count(live, user); n != auth.MaxCompanions {
		t.Fatalf("companions after unlink and relink %d", n)
	}
	checkLedger(s, primary)

	// Schema guard: a companion row cannot be inserted without a DEVICE_LINK approval.
	_, err := s.Pool.Exec(t.Context(), `INSERT INTO devices (id, user_id, platform, kind, e2ee_identity_key, e2ee_key_cross_sig)
		VALUES (gen_random_uuid(), $1, 'WEB', 'COMPANION', decode(repeat('01', 32), 'hex'), decode(repeat('02', 64), 'hex'))`, user)
	if err == nil || !strings.Contains(err.Error(), "DEVICE_LINK approval") {
		t.Fatalf("unapproved companion insert: %v", err)
	}
}

// wantLedgerNotice requires exactly one ledger.change notification for the
// given management event on the verified handle and one push per listed
// device, and no push to any other recipient (§6.9).
func wantLedgerNotice(s *stacktest.Stack, phone, event string, devices ...string) {
	s.T.Helper()
	const q = `SELECT count(*) FROM dev_outbox WHERE kind = 'ledger.change' AND body->>'event' = $1 AND channel = $2`
	if n := s.Count(q+` AND recipient = $3`, event, "SMS", phone); n != 1 {
		s.T.Fatalf("%s: %d SMS notifications to the verified handle, want 1", event, n)
	}
	for _, d := range devices {
		if n := s.Count(q+` AND recipient = $3`, event, "PUSH", d); n != 1 {
			s.T.Fatalf("%s: %d push notifications to %s, want 1", event, n, d)
		}
	}
	if n := s.Count(q, event, "PUSH"); n != len(devices) {
		s.T.Fatalf("%s: %d push notifications, want %d", event, n, len(devices))
	}
}
