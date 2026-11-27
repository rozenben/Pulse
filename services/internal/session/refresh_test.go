package session_test

import (
	"testing"
	"time"

	"pulse/services/internal/events"
	"pulse/services/internal/ids"
	"pulse/services/internal/keystore"
	"pulse/services/internal/problem"
	"pulse/services/internal/session"
)

func TestRefreshRotates(t *testing.T) {
	f := newFx(t)
	t0, key, _ := f.login(f.user(), session.KindSigning)
	t1, err := f.m.Refresh(f.ctx, t0.RefreshToken, f.proof(key, "POST", refreshURL, ""), refreshURL)
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if t1.RefreshToken == t0.RefreshToken || t1.AccessToken == t0.AccessToken || t1.SessionID != t0.SessionID {
		t.Fatal("refresh did not rotate within the family")
	}
	if _, err := f.auth(t1.AccessToken, key); err != nil {
		t.Fatalf("new access token: %v", err)
	}
	t2, err := f.m.Refresh(f.ctx, t1.RefreshToken, f.proof(key, "POST", refreshURL, ""), refreshURL)
	if err != nil || t2.RefreshToken == t1.RefreshToken {
		t.Fatalf("second refresh: %v", err)
	}
}

func TestRefreshReuseRevokesFamily(t *testing.T) {
	f := newFx(t)
	t0, key, _ := f.login(f.user(), session.KindSigning)
	t1, err := f.m.Refresh(f.ctx, t0.RefreshToken, f.proof(key, "POST", refreshURL, ""), refreshURL)
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	// An attacker (or a stale client) replays the first refresh token.
	_, err = f.m.Refresh(f.ctx, t0.RefreshToken, f.proof(key, "POST", refreshURL, ""), refreshURL)
	wantCode(t, err, problem.SessionInvalid)

	// The whole family is dead: current access token and newest refresh token.
	if _, err := f.auth(t1.AccessToken, key); err == nil {
		t.Fatal("access token survived family revocation")
	}
	if _, err := f.m.Refresh(f.ctx, t1.RefreshToken, f.proof(key, "POST", refreshURL, ""), refreshURL); err == nil {
		t.Fatal("newest refresh token survived family revocation")
	}
	var reason string
	if err := f.pool.QueryRow(f.ctx, `SELECT revoke_reason FROM session_families`).Scan(&reason); err != nil || reason != session.ReasonRefreshReuse {
		t.Fatalf("revoke_reason=%q err=%v", reason, err)
	}
	evs := f.rec.Events[events.StreamSecurity]
	if len(evs) != 1 || evs[0].Type != "session.refresh_reuse" || evs[0].UserID == "" {
		t.Fatalf("security events: %+v", evs)
	}
}

func TestRefreshNeedsBoundKey(t *testing.T) {
	f := newFx(t)
	t0, key, _ := f.login(f.user(), session.KindSigning)
	thief := newKey(t)
	_, err := f.m.Refresh(f.ctx, t0.RefreshToken, f.proof(thief, "POST", refreshURL, ""), refreshURL)
	wantCode(t, err, problem.SessionInvalid)
	// With an access-token-style proof (ath present) or the wrong URL.
	if _, err := f.m.Refresh(f.ctx, t0.RefreshToken, f.proof(key, "POST", refreshURL, t0.AccessToken), refreshURL); err == nil {
		t.Fatal("proof with ath accepted at token endpoint")
	}
	if _, err := f.m.Refresh(f.ctx, t0.RefreshToken, f.proof(key, "POST", htu, ""), refreshURL); err == nil {
		t.Fatal("proof for another URL accepted")
	}
	if _, err := f.m.Refresh(f.ctx, "prt_unknown_token", f.proof(key, "POST", refreshURL, ""), refreshURL); err == nil {
		t.Fatal("unknown refresh token accepted")
	}
	// The failed attempts did not consume the token: the owner still refreshes.
	if _, err := f.m.Refresh(f.ctx, t0.RefreshToken, f.proof(key, "POST", refreshURL, ""), refreshURL); err != nil {
		t.Fatalf("owner refresh after thief attempt: %v", err)
	}
}

func TestIdleExpiry(t *testing.T) {
	f := newFx(t)
	u := f.user()
	comp, ckey, _ := f.login(u, session.KindCompanion)
	sign, skey, _ := f.login(u, session.KindSigning)
	f.clk.Advance(14*24*time.Hour + time.Second)
	if _, err := f.m.Refresh(f.ctx, comp.RefreshToken, f.proof(ckey, "POST", refreshURL, ""), refreshURL); err == nil {
		t.Fatal("companion refreshed after 14 days idle")
	}
	s2, err := f.m.Refresh(f.ctx, sign.RefreshToken, f.proof(skey, "POST", refreshURL, ""), refreshURL)
	if err != nil {
		t.Fatalf("signing device at 14 days: %v", err)
	}
	f.clk.Advance(30*24*time.Hour + time.Second)
	if _, err := f.m.Refresh(f.ctx, s2.RefreshToken, f.proof(skey, "POST", refreshURL, ""), refreshURL); err == nil {
		t.Fatal("signing device refreshed after 30 days idle")
	}
}

func TestOnboardingScope(t *testing.T) {
	f := newFx(t)
	key := newKey(t)
	onb := f.onboarding(key)
	toks, err := f.m.IssueOnboarding(f.ctx, onb, [16]byte{}, keystore.Thumbprint(&key.PublicKey), f.clk.Now().Add(72*time.Hour))
	if err != nil {
		t.Fatalf("issue onboarding: %v", err)
	}
	if toks.Scope != session.ScopeOnboarding {
		t.Fatalf("scope %q", toks.Scope)
	}
	p, err := f.auth(toks.AccessToken, key)
	if err != nil || p.Scope != session.ScopeOnboarding || p.OnboardingID != onb || p.HasUser() {
		t.Fatalf("onboarding principal %+v err=%v", p, err)
	}
	// Session-only operations refuse onboarding scope.
	if _, err := f.m.List(f.ctx, p); err == nil {
		t.Fatal("onboarding token listed sessions")
	} else {
		wantCode(t, err, problem.OnboardingScope)
	}
	// Capped at 24 h even though the hold was 72 h away.
	r := toks.RefreshToken
	for i := 0; i < 2; i++ {
		f.clk.Advance(11 * time.Hour)
		nt, err := f.m.Refresh(f.ctx, r, f.proof(key, "POST", refreshURL, ""), refreshURL)
		if err != nil {
			t.Fatalf("refresh %d: %v", i, err)
		}
		r = nt.RefreshToken
	}
	f.clk.Advance(3 * time.Hour)
	if _, err := f.m.Refresh(f.ctx, r, f.proof(key, "POST", refreshURL, ""), refreshURL); err == nil {
		t.Fatal("onboarding token outlived 24 h")
	}
}

func TestSignOutAndRevokeDevice(t *testing.T) {
	f := newFx(t)
	u := f.user()
	sign, skey, _ := f.login(u, session.KindSigning)
	comp, ckey, cdev := f.login(u, session.KindCompanion)
	other, _, _ := f.login(f.user(), session.KindSigning)

	sp, _ := f.auth(sign.AccessToken, skey)
	cp, _ := f.auth(comp.AccessToken, ckey)
	list, err := f.m.List(f.ctx, sp)
	if err != nil || len(list) != 2 {
		t.Fatalf("list=%v err=%v", list, err)
	}
	// A companion cannot end the signing device's session.
	wantCode(t, f.m.SignOut(f.ctx, cp, sp.FamilyID), problem.RoleNotPermitted)
	// Nobody can end another user's session.
	_ = other
	var otherFid ids.UUID
	if err := f.pool.QueryRow(f.ctx, `SELECT id FROM session_families WHERE user_id <> $1`, u).Scan(&otherFid); err != nil {
		t.Fatal(err)
	}
	wantCode(t, f.m.SignOut(f.ctx, sp, otherFid), problem.NotFound)
	// The signing device ends the companion's session.
	if err := f.m.SignOut(f.ctx, sp, cp.FamilyID); err != nil {
		t.Fatalf("sign out companion: %v", err)
	}
	if _, err := f.auth(comp.AccessToken, ckey); err == nil {
		t.Fatal("companion session survived sign-out")
	}
	n, err := f.m.RevokeDevice(f.ctx, cdev, session.ReasonDeviceRevoke)
	if err != nil || n != 0 {
		t.Fatalf("revoke already-signed-out device: n=%d err=%v", n, err)
	}
	// Device revocation kills that device's sessions at once.
	sdev := sp.DeviceID
	if n, err := f.m.RevokeDevice(f.ctx, sdev, session.ReasonDeviceRevoke); err != nil || n != 1 {
		t.Fatalf("revoke device: n=%d err=%v", n, err)
	}
	if _, err := f.auth(sign.AccessToken, skey); err == nil {
		t.Fatal("session survived device revocation")
	}
	if _, err := f.m.Refresh(f.ctx, sign.RefreshToken, f.proof(skey, "POST", refreshURL, ""), refreshURL); err == nil {
		t.Fatal("refresh survived device revocation")
	}
}
