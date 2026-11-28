package keydir_test

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"

	"pulse/services/internal/ids"
	"pulse/services/internal/stacktest"
)

// One-time prekeys are served at most once, including under concurrent
// fetches; once exhausted the bundle carries only the signed prekey.
func TestOneTimePrekeysServedOnce(t *testing.T) {
	e := newEnv(t)
	bob := e.FirstDevice("android")
	e.publish(bob, 5)
	fetchers := make([]*stacktest.Account, 8) // one simulator per goroutine
	for i := range fetchers {
		fetchers[i] = e.FirstDevice("ios")
	}
	var (
		mu   sync.Mutex
		seen []uint32
		wg   sync.WaitGroup
	)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(a *stacktest.Account) {
			defer wg.Done()
			for _, b := range e.bundles(a, bob) {
				if v := view(t, b); v.OneTimePrekey != nil {
					mu.Lock()
					seen = append(seen, v.OneTimePrekey.KeyID)
					mu.Unlock()
				}
			}
		}(fetchers[i])
	}
	wg.Wait()
	sort.Slice(seen, func(i, j int) bool { return seen[i] < seen[j] })
	if len(seen) != 5 {
		t.Fatalf("served %d one-time prekeys, want 5: %v", len(seen), seen)
	}
	for i := 1; i < len(seen); i++ {
		if seen[i] == seen[i-1] {
			t.Fatalf("one-time prekey %d served twice", seen[i])
		}
	}
	if n := e.Count(`SELECT count(*) FROM e2ee_one_time_prekeys`); n != 0 {
		t.Fatalf("%d one-time prekeys left after exhaustion", n)
	}
	// Exhausted: signed-prekey-only bundle, and a session still works.
	bs := e.bundles(fetchers[0], bob)
	if len(bs) != 1 || view(t, bs[0]).OneTimePrekey != nil {
		t.Fatalf("exhausted bundle: %s", bs)
	}
	if _, err := fetchers[0].Dev.SessionInit(bs[0], e.credentials(fetchers[0], bob)); err != nil {
		t.Fatalf("session without one-time prekey: %v", err)
	}
	// A claimed key id can never be uploaded again.
	r := e.Do(bob.Dev, "POST", "/v1/keys/one-time-prekeys", map[string]any{"one_time_prekeys": []map[string]any{
		{"key_id": seen[0], "public": "x25519:" + "AQ" + strings.Repeat("A", 41)}}}, bob.AT)
	e.Want(r, 409, "")
}

// Keys of PENDING and HOLD (and FROZEN, INVALIDATED, REVOKED) credentials
// and of lost or dormant devices are never served.
func TestIneligibleCredentialKeysNotServed(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.FirstDevice("ios"), e.FirstDevice("android")
	e.publish(bob, 10)
	ctx := context.Background()
	cred, err := ids.ParseKind(bob.CredentialID, ids.Credential)
	if err != nil {
		t.Fatal(err)
	}
	dev, _ := ids.ParseKind(bob.DeviceID, ids.Device)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := e.Pool.Exec(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	for _, st := range []struct{ name, set string }{
		{"PENDING", `status = 'PENDING'`},
		{"HOLD", `status = 'HOLD', hold_until = now() + interval '1 day'`},
		{"FROZEN", `status = 'FROZEN'`},
		{"INVALIDATED", `status = 'INVALIDATED'`},
	} {
		exec(`UPDATE credentials SET `+st.set+` WHERE id = $1`, cred)
		if bs := e.bundles(alice, bob); len(bs) != 0 {
			t.Fatalf("%s credential served: %s", st.name, bs)
		}
		// Fixture restore: bypass the activation guard (0012), which only
		// lets an approval move a credential out of PENDING/HOLD.
		exec(fmt.Sprintf(`BEGIN; SET LOCAL session_replication_role = replica;
			UPDATE credentials SET status = 'PROBATION', hold_until = NULL WHERE id = '%s'; COMMIT`, cred))
		if bs := e.bundles(alice, bob); len(bs) != 1 {
			t.Fatalf("restored credential not served after %s", st.name)
		}
	}
	exec(`UPDATE devices SET dormant_since = now() WHERE id = $1`, dev)
	if bs := e.bundles(alice, bob); len(bs) != 0 {
		t.Fatal("dormant device served")
	}
	exec(`UPDATE devices SET dormant_since = NULL, e2ee_published_at = NULL WHERE id = $1`, dev)
	if bs := e.bundles(alice, bob); len(bs) != 0 {
		t.Fatal("unpublished device keys served")
	}
	exec(`UPDATE devices SET e2ee_published_at = now(), lost_at = now() WHERE id = $1`, dev)
	if bs := e.bundles(alice, bob); len(bs) != 0 {
		t.Fatal("lost device served")
	}
	// Refused fetches claim nothing: only the four served bundles (one per
	// restored status) consumed keys: 10 - 4 = 6 remain.
	if n := e.Count(`SELECT count(*) FROM e2ee_one_time_prekeys WHERE device_id = $1`, dev); n != 6 {
		t.Fatalf("unexpected one-time prekeys left: %d", n)
	}
	// The caller's own device is never in its own bundle list.
	if bs := e.bundles(bob, bob); len(bs) != 0 {
		t.Fatalf("own device served: %s", bs)
	}
}

// The client rejects a bundle whose identity key is not cross-signed by the
// ledgered ASK, and a bundle whose identity key was substituted.
func TestClientRejectsBundleNotCrossSignedByLedgeredASK(t *testing.T) {
	e := newEnv(t)
	alice, bob, mallory := e.FirstDevice("ios"), e.FirstDevice("android"), e.FirstDevice("ios")
	e.publish(bob, 2)
	e.publish(mallory, 2)
	bobCreds := e.credentials(alice, bob)
	good := e.bundles(alice, bob)[0]
	evil := view(t, e.bundles(alice, mallory)[0])

	mutate := func(f func(m map[string]any)) json.RawMessage {
		var m map[string]any
		if err := json.Unmarshal(good, &m); err != nil {
			t.Fatal(err)
		}
		f(m)
		raw, _ := json.Marshal(m)
		return raw
	}
	var evilFull map[string]any
	_ = json.Unmarshal(e.bundles(alice, mallory)[0], &evilFull)
	cases := map[string]json.RawMessage{
		// Another device's cross-signature (over another ASK).
		"foreign xsig": mutate(func(m map[string]any) { m["identity_xsig"] = evil.IdentityXsig }),
		// Server-substituted identity key with a self-consistent xsig + SPK.
		"substituted identity": mutate(func(m map[string]any) {
			m["identity_key"] = evil.IdentityKey
			m["identity_xsig"] = evil.IdentityXsig
			m["signed_prekey"] = evilFull["signed_prekey"]
		}),
		// Bob's bundle presented against Mallory's ledger.
		"wrong ledger": good,
		// Signed prekey not signed by the identity key.
		"foreign spk": mutate(func(m map[string]any) { m["signed_prekey"] = evilFull["signed_prekey"] }),
	}
	for name, b := range cases {
		creds := bobCreds
		if name == "wrong ledger" {
			creds = e.credentials(alice, mallory)
		}
		if _, err := alice.Dev.SessionInit(b, creds); err == nil {
			t.Fatalf("%s: bundle accepted", name)
		}
	}
	if st := mustStatus(t, alice); len(st.Sessions) != 0 {
		t.Fatalf("rejected bundles created sessions: %v", st.Sessions)
	}
	if _, err := alice.Dev.SessionInit(good, bobCreds); err != nil {
		t.Fatalf("genuine bundle rejected: %v", err)
	}
}

// Upload validation and session-only access.
func TestUploadValidationAndSessionOnly(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.FirstDevice("ios"), e.FirstDevice("android")
	// No session → 401.
	r := e.Do(nil, "GET", "/v1/users/"+bob.UserID+"/prekey-bundles", nil, "")
	e.Want(r, 401, "")
	r = e.Do(nil, "PUT", "/v1/keys/signed-prekey", map[string]any{}, "")
	e.Want(r, 401, "")
	// A signed prekey signed by another identity key is refused.
	bu, _ := bob.Dev.Prekeys(0)
	e.Want(e.Do(alice.Dev, "PUT", "/v1/keys/signed-prekey", bu.SignedPrekey, alice.AT), 400, "")
	// Malformed keys, duplicates, oversize batches and re-used ids.
	au, _ := alice.Dev.Prekeys(2)
	bad := []any{
		map[string]any{"one_time_prekeys": []any{}},
		map[string]any{"one_time_prekeys": []any{map[string]any{"key_id": 1, "public": "x25519:short"}}},
		map[string]any{"one_time_prekeys": []any{au.OneTimePrekeys[0], au.OneTimePrekeys[0]}},
		map[string]any{"one_time_prekeys": au.OneTimePrekeys, "extra": 1},
	}
	for i, b := range bad {
		if r := e.Do(alice.Dev, "POST", "/v1/keys/one-time-prekeys", b, alice.AT); r.Status != 400 {
			t.Fatalf("bad upload %d: %d %s", i, r.Status, r.Raw)
		}
	}
	big, _ := alice.Dev.Prekeys(100)
	e.Want(e.Do(alice.Dev, "POST", "/v1/keys/one-time-prekeys", map[string]any{"one_time_prekeys": big.OneTimePrekeys}, alice.AT), 201, "")
	more, _ := alice.Dev.Prekeys(100)
	e.Want(e.Do(alice.Dev, "POST", "/v1/keys/one-time-prekeys", map[string]any{"one_time_prekeys": more.OneTimePrekeys}, alice.AT), 201, "")
	extra, _ := alice.Dev.Prekeys(1)
	e.Want(e.Do(alice.Dev, "POST", "/v1/keys/one-time-prekeys", map[string]any{"one_time_prekeys": extra.OneTimePrekeys}, alice.AT), 409, "")
	e.Want(e.Do(alice.Dev, "POST", "/v1/keys/one-time-prekeys", map[string]any{"one_time_prekeys": big.OneTimePrekeys[:1]}, alice.AT), 409, "")
	// Rotated signed prekey is served next.
	spk, err := alice.Dev.RotateSpk()
	if err != nil {
		t.Fatal(err)
	}
	e.Want(e.Do(alice.Dev, "PUT", "/v1/keys/signed-prekey", spk, alice.AT), 200, "")
	var b struct {
		SignedPrekey struct {
			KeyID uint32 `json:"key_id"`
		} `json:"signed_prekey"`
	}
	_ = json.Unmarshal(e.bundles(bob, alice)[0], &b)
	if b.SignedPrekey.KeyID != spk.KeyID {
		t.Fatalf("served spk %d, want rotated %d", b.SignedPrekey.KeyID, spk.KeyID)
	}
	// Unknown user → 404; a non-user id → 404.
	nu, _ := ids.New(ids.User, e.Clk.Now())
	e.Want(e.Do(bob.Dev, "GET", "/v1/users/"+nu+"/prekey-bundles", nil, bob.AT), 404, "")
	e.Want(e.Do(bob.Dev, "GET", "/v1/users/"+alice.DeviceID+"/prekey-bundles", nil, bob.AT), 404, "")
}
