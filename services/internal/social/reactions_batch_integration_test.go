package social_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"os"
	"testing"

	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/cryptobyte/asn1"

	"pulse/services/internal/jcs"
	"pulse/services/internal/stacktest"
)

// forge re-signs env's (modified) signed_payload with the device's own ASK,
// read from the simulator state file. It models a malicious client that
// holds a valid key and signs a payload the honest simulator would refuse.
func (e *env) forge(a *stacktest.Account, env map[string]any) {
	e.T.Helper()
	raw, err := os.ReadFile(a.Dev.State)
	if err != nil {
		e.T.Fatal(err)
	}
	var st struct {
		Ask string `json:"ask"`
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		e.T.Fatal(err)
	}
	d, err := base64.RawURLEncoding.DecodeString(st.Ask)
	if err != nil {
		e.T.Fatal(err)
	}
	priv := &ecdsa.PrivateKey{D: new(big.Int).SetBytes(d)}
	priv.Curve = elliptic.P256()
	priv.X, priv.Y = priv.Curve.ScalarBaseMult(d)
	pj, _ := json.Marshal(env["signed_payload"])
	canon, err := jcs.Transform(pj)
	if err != nil {
		e.T.Fatal(err)
	}
	digest := sha256.Sum256(append([]byte("PULSE-AA-v1\x00"), canon...))
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		e.T.Fatal(err)
	}
	n := priv.Curve.Params().N
	if s.Cmp(new(big.Int).Rsh(n, 1)) > 0 {
		s.Sub(n, s)
	}
	var b cryptobyte.Builder
	b.AddASN1(asn1.SEQUENCE, func(c *cryptobyte.Builder) { c.AddASN1BigInt(r); c.AddASN1BigInt(s) })
	der, _ := b.Bytes()
	env["signature"] = base64.RawURLEncoding.EncodeToString(der)
}

func actions(env map[string]any) []any {
	return env["signed_payload"].(map[string]any)["actions"].([]any)
}

func (e *env) posts(a *stacktest.Account, n int) []string {
	e.T.Helper()
	var out []string
	for i := 0; i < n; i++ {
		out = append(out, e.createPost(a, "p", "PUBLIC"))
	}
	return out
}

func TestReactionBatchTenItemsPerItemResults(t *testing.T) {
	e := newEnv(t)
	alice, bob, carol := e.FirstDevice("android"), e.FirstDevice("ios"), e.FirstDevice("android")
	e.age(alice)
	e.age(carol)
	pids := e.posts(alice, 9)
	blocked := e.createPost(carol, "carol's", "PUBLIC")
	e.Want(e.Do(carol.Dev, "POST", "/v1/blocks", map[string]any{"user_id": bob.UserID}, carol.AT), 200, "")

	var items []rItem
	for _, p := range pids[:5] {
		items = append(items, rItem{p, strp("LIKE")})
	}
	items = append(items, rItem{blocked, strp("LIKE")})
	for _, p := range pids[5:] {
		items = append(items, rItem{p, strp("LOVE")})
	}
	env, body := e.signBatch(bob, items)
	r := e.batch(bob, env, body)
	e.Want(r, 200, "")
	res := r.Body["results"].([]any)
	if len(res) != 10 || r.Body["applied"] != float64(9) || r.Body["assertion_id"] == nil || r.Body["next_challenge"] == nil {
		t.Fatalf("batch response: %s", r.Raw)
	}
	for i, x := range res {
		m := x.(map[string]any)
		if i == 5 {
			if m["status"] != "REJECTED" || m["code"] != "FORBIDDEN_TARGET" {
				t.Fatalf("blocked item: %v", m)
			}
		} else if m["status"] != "APPLIED" {
			t.Fatalf("item %d: %v", i, m)
		}
	}
	aid := r.Body["assertion_id"].(string)
	if n := e.Count(`SELECT count(DISTINCT batch_index) FROM action_assertions WHERE action_type = 'REACTION_SET'
		AND assertion_id = (SELECT assertion_id FROM action_assertions WHERE action_type='REACTION_SET' LIMIT 1)`); n != 10 {
		t.Fatalf("assertion rows sharing one assertion_id: %d", n)
	}
	if n := e.Count(`SELECT count(DISTINCT assertion_id) FROM action_assertions WHERE action_type = 'REACTION_SET'`); n != 1 {
		t.Fatalf("distinct assertion ids: %d", n)
	}
	if n := e.Count(`SELECT count(*) FROM reactions`); n != 9 {
		t.Fatalf("reaction rows: %d", n)
	}
	if n := e.Count(`SELECT count(DISTINCT batch_index) FROM reactions`); n != 9 {
		t.Fatalf("reaction batch_index values: %d", n)
	}
	if c := e.counts(alice, pids[0]); c["counts"].(map[string]any)["LIKE"] != float64(1) {
		t.Fatalf("counts: %v", c)
	}

	// An identical retry returns the original per-item results, no new rows.
	rr := e.batch(bob, env, body)
	e.Want(rr, 200, "")
	if rr.Body["assertion_id"] != aid || rr.Body["applied"] != float64(9) {
		t.Fatalf("retry: %s", rr.Raw)
	}
	if m := rr.Body["results"].([]any)[5].(map[string]any); m["status"] != "REJECTED" || m["code"] != "FORBIDDEN_TARGET" {
		t.Fatalf("retry item 5: %v", m)
	}
	if n := e.Count(`SELECT count(*) FROM action_assertions WHERE action_type = 'REACTION_SET'`); n != 10 {
		t.Fatalf("assertion rows after retry: %d", n)
	}
}

func TestReactionBatchRejections(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.FirstDevice("android"), e.FirstDevice("ios")
	e.age(alice)
	e.age(bob) // rejected attempts still spend REACTION_SET tokens
	pids := e.posts(alice, 11)
	ten := func() []rItem {
		var it []rItem
		for _, p := range pids[:10] {
			it = append(it, rItem{p, strp("LIKE")})
		}
		return it
	}
	noRows := func(name string) {
		t.Helper()
		if n := e.Count(`SELECT count(*) FROM reactions`); n != 0 {
			t.Fatalf("%s: reaction rows written: %d", name, n)
		}
		if n := e.Count(`SELECT count(*) FROM action_assertions WHERE action_type = 'REACTION_SET'`); n != 0 {
			t.Fatalf("%s: assertion rows written: %d", name, n)
		}
	}
	reject := func(name string, r stacktest.Resp) {
		t.Helper()
		if r.Status < 400 || r.Status >= 500 {
			t.Fatalf("%s: want 4xx, got %d %s", name, r.Status, r.Raw)
		}
		if r.Status == 429 || r.Status == 401 {
			t.Fatalf("%s: rejected for an unrelated reason: %d %s", name, r.Status, r.Raw)
		}
		t.Logf("%s: %d %v", name, r.Status, r.Body["code"])
		noRows(name)
	}

	// 11 body items: refused before the BAV.
	env, body := e.signBatch(bob, ten())
	body11 := append(body, map[string]any{"target_id": pids[10], "reaction": "LIKE"})
	e.Want(e.batch(bob, env, body11), 400, "")
	noRows("11 body items")

	// An 11th action appended to the signed payload and re-signed with the ASK.
	env, body = e.signBatch(bob, ten())
	acts := actions(env)
	extra := map[string]any{}
	for k, v := range acts[0].(map[string]any) {
		extra[k] = v
	}
	extra["target"] = map[string]any{"type": "post", "id": pids[10]}
	extra["nonce"] = "0190f0f0-0000-7000-8000-00000000000b"
	env["signed_payload"].(map[string]any)["actions"] = append(acts, extra)
	e.forge(bob, env)
	reject("11 signed actions", e.batch(bob, env, append(body, map[string]any{"target_id": pids[10], "reaction": "LIKE"})))
	reject("11 signed actions, 10 in body", e.batch(bob, env, body))

	// A POST_CREATE or MESSAGE_SEND_GRACE item, properly signed.
	for _, typ := range []string{"POST_CREATE", "MESSAGE_SEND_GRACE"} {
		env, body = e.signBatch(bob, ten())
		actions(env)[3].(map[string]any)["action_type"] = typ
		e.forge(bob, env)
		reject("batch with "+typ, e.batch(bob, env, body))
	}

	// A grace grant inside a batch, properly signed.
	env, body = e.signBatch(bob, ten())
	env["signed_payload"].(map[string]any)["grace"] = map[string]any{
		"gk_pub": "AAAA", "x_s": 60, "y_max": 5, "policy_version": 1}
	e.forge(bob, env)
	reject("batch with grace", e.batch(bob, env, body))

	// An item altered after signing (payload and body) breaks the signature.
	env, body = e.signBatch(bob, ten())
	actions(env)[2].(map[string]any)["target"] = map[string]any{"type": "post", "id": pids[10]}
	body[2]["target_id"] = pids[10]
	e.Want(e.batch(bob, env, body), 403, "ASSERTION_SIGNATURE_INVALID")
	noRows("altered signed item")

	// An item altered in the body only: the rebuilt payload differs.
	env, body = e.signBatch(bob, ten())
	body[7]["reaction"] = "ANGRY"
	e.Want(e.batch(bob, env, body), 422, "ASSERTION_PAYLOAD_MISMATCH")
	noRows("altered body item")

	// Reordered body items also mismatch (the order is signed).
	env, body = e.signBatch(bob, ten())
	body[0], body[1] = body[1], body[0]
	e.Want(e.batch(bob, env, body), 422, "ASSERTION_PAYLOAD_MISMATCH")
	noRows("reordered body")

	// Sanity: the honest batch succeeds.
	env, body = e.signBatch(bob, ten())
	e.Want(e.batch(bob, env, body), 200, "")
}

func TestReactionRateLimits(t *testing.T) {
	e := newEnv(t)
	alice := e.FirstDevice("android")
	e.age(alice)
	pids := e.posts(alice, 10)
	// The bucket refills continuously (2/s at 120/min, 0.5/s at 30/min), so
	// the over-limit probe is a whole batch of 10: far more than any refill
	// during the test.
	batchOf := func(a *stacktest.Account, i int) stacktest.Resp {
		var it []rItem
		r := strp("LIKE")
		if i%2 == 1 {
			r = strp("LOVE")
		}
		for _, p := range pids {
			it = append(it, rItem{p, r})
		}
		env, body := e.signBatch(a, it)
		return e.batch(a, env, body)
	}
	run := func(a *stacktest.Account, batches int) {
		t.Helper()
		for i := 0; i < batches; i++ {
			e.Want(batchOf(a, i), 200, "")
		}
		resp := batchOf(a, batches)
		e.Want(resp, 429, "RATE_LIMITED")
		if resp.Header.Get("Retry-After") == "" {
			t.Fatalf("429 without Retry-After: %v", resp.Header)
		}
	}
	// New account: 25% of 120/min = 30 reactions.
	newbie := e.FirstDevice("ios")
	run(newbie, 3)
	// Aged account: the full 120/min.
	vet := e.FirstDevice("ios")
	e.age(vet)
	run(vet, 12)
}
