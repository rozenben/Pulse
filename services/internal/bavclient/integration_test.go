package bavclient

// Integration tests against the real Rust BAV binary (crates/pulse-bav).
// `make test-bav` builds it and sets PULSE_BAV_BIN; elsewhere the test uses
// target/debug/pulse-bav if present and is skipped otherwise (unless
// PULSE_REQUIRE_BAV=1).

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"pulse/services/internal/config"
	"pulse/services/internal/ids"
	"pulse/services/internal/jcs"
	"pulse/services/internal/testenv"
)

type bavEnv struct {
	client *Client
	pool   *pgxpool.Pool
	key    []byte
	vtoken *ecdsa.PublicKey
	url    string
}

func bavBinary(t *testing.T) string {
	if p := os.Getenv("PULSE_BAV_BIN"); p != "" {
		return p
	}
	wd, _ := os.Getwd()
	if root, err := config.FindRepoRoot(wd); err == nil {
		p := filepath.Join(root, "target", "debug", "pulse-bav")
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	if os.Getenv("PULSE_REQUIRE_BAV") == "1" {
		t.Fatal("pulse-bav binary not found (set PULSE_BAV_BIN)")
	}
	t.Skip("pulse-bav binary not built; run make test-bav")
	return ""
}

func freePort(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func startBAV(t *testing.T, extraEnv ...string) *bavEnv {
	t.Helper()
	bin := bavBinary(t)
	cfg := testenv.Config(t)
	pool := testenv.FreshDB(t, true)
	u, err := url.Parse(cfg.TestDatabaseURL)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + pool.Config().ConnConfig.Database
	ru, err := url.Parse(cfg.TestRedisURL)
	if err != nil {
		t.Fatal(err)
	}
	ru.Path = "/5" // dedicated Redis DB for this suite
	addr := freePort(t)
	logf, err := os.CreateTemp(t.TempDir(), "bav-*.log")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin)
	cmd.Env = append(os.Environ(),
		"PULSE_ENV=test",
		"PULSE_DATABASE_URL="+u.String(),
		"PULSE_REDIS_URL="+ru.String(),
		"PULSE_KEY_DIR="+cfg.KeyDir,
		"PULSE_BAV_ADDR="+addr,
		"PULSE_BAV_CRED_CACHE_MS=0",
	)
	cmd.Env = append(cmd.Env, extraEnv...) // later entries win
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		if t.Failed() {
			b, _ := os.ReadFile(logf.Name())
			t.Logf("bav log:\n%s", b)
		}
	})
	keyHex, err := os.ReadFile(filepath.Join(cfg.KeyDir, "bav-caller-pulsed.hex"))
	if err != nil {
		t.Fatalf("caller key: %v (run scripts/gen-dev-keys.sh)", err)
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(keyHex)))
	if err != nil {
		t.Fatal(err)
	}
	vt, err := LoadVTokenKey(cfg.KeyDir)
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(Options{BaseURL: "http://" + addr, Caller: "pulsed", Key: key, VTokenKey: vt})
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		if err = c.Health(context.Background()); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("bav did not become healthy: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	return &bavEnv{client: c, pool: pool, key: key, vtoken: vt, url: "http://" + addr}
}

type simDev struct {
	user, device, cred string
	sk                 *ecdsa.PrivateKey
	seq                int64
}

func coseP256(pk *ecdsa.PublicKey) []byte {
	out := []byte{0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}
	out = append(out, pk.X.FillBytes(make([]byte, 32))...)
	out = append(out, 0x22, 0x58, 0x20)
	return append(out, pk.Y.FillBytes(make([]byte, 32))...)
}

func (e *bavEnv) enroll(t *testing.T, status string) *simDev {
	t.Helper()
	now := time.Now()
	uid, did, cid := ids.NewV7(now), ids.NewV7(now), ids.NewV7(now)
	sk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ctx := context.Background()
	exec := func(q string, args ...any) {
		if _, err := e.pool.Exec(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`INSERT INTO users (id, handle, display_name) VALUES ($1, $2, 'T')`, uid, "g"+hex.EncodeToString(uid[10:]))
	exec(`INSERT INTO devices (id, user_id, platform, e2ee_identity_key, e2ee_key_cross_sig)
	      VALUES ($1, $2, 'ANDROID', '\x01', '\x02')`, did, uid)
	exec(`INSERT INTO credentials (id, user_id, device_id, kind, public_key_cose, key_security_level,
	        biometric_bound, attestation_format, attestation_verified, attestation_strength, attested_at,
	        status, role, onboarding_flow, revoked_at)
	      VALUES ($1, $2, $3, 'IOS_SECURE_ENCLAVE', $4, 'SECURE_ENCLAVE', TRUE, 'apple-appattest', TRUE,
	        'DEV_TEST_ATTESTED', now(), $5, 'PRIMARY', 'FIRST',
	        CASE WHEN $5 = 'REVOKED' THEN now() END)`, cid, uid, did, coseP256(&sk.PublicKey), status)
	return &simDev{user: ids.Wire(ids.User, uid), device: ids.Wire(ids.Device, did),
		cred: ids.Wire(ids.Credential, cid), sk: sk}
}

var halfN = new(big.Int).Rsh(elliptic.P256().Params().N, 1)

// signDigest signs digest = SHA-256("PULSE-AA-v1"‖0‖JCS(p)); highS flips S.
func signEnvelope(t *testing.T, d *simDev, p map[string]any, highS bool) []byte {
	t.Helper()
	raw, _ := json.Marshal(p)
	canon, err := jcs.Transform(raw)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(append([]byte(DomainAction+"\x00"), canon...))
	r, s, err := ecdsa.Sign(rand.Reader, d.sk, h[:])
	if err != nil {
		t.Fatal(err)
	}
	n := elliptic.P256().Params().N
	if (s.Cmp(halfN) > 0) != highS {
		s = new(big.Int).Sub(n, s)
	}
	der, _ := asn1.Marshal(struct{ R, S *big.Int }{r, s})
	env, _ := json.Marshal(map[string]any{
		"version": 1, "format": "pulse-native-v1",
		"credential_id": p["credential_id"], "challenge_id": p["challenge_id"],
		"signed_payload": json.RawMessage(canon),
		"signature":      base64.RawURLEncoding.EncodeToString(der),
	})
	return env
}

func (e *bavEnv) commentPayload(t *testing.T, d *simDev, post, hash string) map[string]any {
	t.Helper()
	chs, err := e.client.IssueChallenges(context.Background(), ChallengeRequest{
		UserID: d.user, CredentialID: d.cred, DeviceID: d.device, ActionType: "COMMENT_CREATE", Count: 1})
	if err != nil || len(chs) != 1 {
		t.Fatalf("challenge: %v %v", chs, err)
	}
	d.seq++
	return map[string]any{
		"v": 1, "action_type": "COMMENT_CREATE", "actor_id": d.user, "credential_id": d.cred,
		"target":       map[string]any{"type": "post", "id": post},
		"content_hash": hash, "challenge_id": chs[0].ChallengeID, "challenge": chs[0].Challenge,
		"client_action_id": ids.NewV7(time.Now()).String(),
		"client_ts":        time.Now().UnixMilli(), "seq": d.seq,
	}
}

func expectComment(d *simDev, post, hash string) Expected {
	return Expected{UserID: d.user, DeviceID: d.device, ActionType: "COMMENT_CREATE",
		Target: &Target{Type: "post", ID: post}, ContentHash: hash}
}

func wantCode(t *testing.T, err error, code string) {
	t.Helper()
	e := AsError(err)
	if e == nil || e.Code != code {
		t.Fatalf("want %s, got %v", code, err)
	}
}

func newHash(s string) string {
	h := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(h[:])
}

func newPost() string { s, _ := ids.New(ids.Post, time.Now()); return s }

func TestBAVIntegrationAcceptReplayAndToken(t *testing.T) {
	e := startBAV(t)
	ctx := context.Background()
	d := e.enroll(t, "ACTIVE")
	post, hash := newPost(), newHash("hello")
	p := e.commentPayload(t, d, post, hash)
	env := signEnvelope(t, d, p, false)
	out, err := e.client.VerifyAndConsume(ctx, env, expectComment(d, post, hash))
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !strings.HasPrefix(out.Result.AssertionID, "aa_") || out.Replayed || out.NextChallenge == nil {
		t.Fatalf("bad outcome %+v", out)
	}
	if len(out.Result.Receipts) != 1 || out.Result.Receipts[0].BavReceiptSig == "" {
		t.Fatalf("missing receipt: %+v", out.Result.Receipts)
	}
	var n int
	if err := e.pool.QueryRow(ctx, `SELECT count(*) FROM action_assertions WHERE bav_receipt_sig IS NOT NULL
	      AND action_type = 'COMMENT_CREATE' AND target_id = $1`, post).Scan(&n); err != nil || n != 1 {
		t.Fatalf("persisted rows = %d (%v)", n, err)
	}

	// Identical retry returns the original result (INV-10, D-7).
	again, err := e.client.VerifyAndConsume(ctx, env, expectComment(d, post, hash))
	if err != nil || !again.Replayed || again.Result.AssertionID != out.Result.AssertionID {
		t.Fatalf("retry: %+v %v", again, err)
	}
	// Same challenge, different payload: replay.
	p2 := map[string]any{}
	for k, v := range p {
		p2[k] = v
	}
	p2["client_action_id"] = ids.NewV7(time.Now()).String()
	d.seq++
	p2["seq"] = d.seq
	_, err = e.client.VerifyAndConsume(ctx, signEnvelope(t, d, p2, false), expectComment(d, post, hash))
	wantCode(t, err, "CHALLENGE_ALREADY_USED")

	// Token minted by the real BAV is refused once older than 5 s.
	late, _ := New(Options{BaseURL: e.url, Caller: "pulsed", Key: e.key, VTokenKey: e.vtoken,
		Clock: &manualClock{t: time.Now().Add(6 * time.Second)}})
	p3 := e.commentPayload(t, d, post, hash)
	_, err = late.VerifyAndConsume(ctx, signEnvelope(t, d, p3, false), expectComment(d, post, hash))
	wantUnavailable(t, err)
	if !strings.Contains(err.Error(), "expired") {
		t.Fatalf("want expired token, got %v", err)
	}
	if _, err := VerifyToken(e.vtoken, out.Token, Binding{Digest: out.Result.Digest, Aud: "pulsed",
		UserID: d.user, ActionType: "COMMENT_CREATE"}, time.Now().Add(5*time.Second)); err == nil {
		t.Fatal("token accepted at exactly 5 s")
	}
}

func TestBAVIntegrationRejections(t *testing.T) {
	e := startBAV(t)
	ctx := context.Background()
	d := e.enroll(t, "ACTIVE")
	post, hash := newPost(), newHash("x")
	count := func() int {
		var n int
		_ = e.pool.QueryRow(ctx, `SELECT count(*) FROM action_assertions`).Scan(&n)
		return n
	}

	// High-S signature.
	_, err := e.client.VerifyAndConsume(ctx, signEnvelope(t, d, e.commentPayload(t, d, post, hash), true),
		expectComment(d, post, hash))
	wantCode(t, err, "ASSERTION_SIGNATURE_INVALID")
	// content_hash differs from what the server recomputed.
	_, err = e.client.VerifyAndConsume(ctx, signEnvelope(t, d, e.commentPayload(t, d, post, hash), false),
		expectComment(d, post, newHash("other")))
	wantCode(t, err, "ASSERTION_PAYLOAD_MISMATCH")
	// Endpoint action type differs.
	exp := expectComment(d, post, hash)
	exp.ActionType = "POST_CREATE"
	_, err = e.client.VerifyAndConsume(ctx, signEnvelope(t, d, e.commentPayload(t, d, post, hash), false), exp)
	wantCode(t, err, "ASSERTION_ACTION_MISMATCH")
	// Clock skew.
	p := e.commentPayload(t, d, post, hash)
	p["client_ts"] = time.Now().Add(-2 * time.Minute).UnixMilli()
	_, err = e.client.VerifyAndConsume(ctx, signEnvelope(t, d, p, false), expectComment(d, post, hash))
	wantCode(t, err, "ASSERTION_CLOCK_SKEW")
	// Ineligible credentials.
	for _, st := range []string{"PENDING", "FROZEN", "INVALIDATED", "REVOKED"} {
		x := e.enroll(t, st)
		_, err := e.client.IssueChallenges(ctx, ChallengeRequest{UserID: x.user, CredentialID: x.cred,
			ActionType: "COMMENT_CREATE", Count: 1})
		if err == nil {
			t.Fatalf("%s credential got a challenge", st)
		}
	}
	if n := count(); n != 0 {
		t.Fatalf("rejections wrote %d assertion rows", n)
	}

	// Unknown caller key is refused.
	bad := make([]byte, 32)
	c, _ := New(Options{BaseURL: e.url, Caller: "pulsed", Key: bad, VTokenKey: e.vtoken})
	wantCode(t, c.Health(ctx), "CALLER_UNAUTHORIZED")
	c, _ = New(Options{BaseURL: e.url, Caller: "intruder", Key: e.key, VTokenKey: e.vtoken})
	wantCode(t, c.Health(ctx), "CALLER_UNAUTHORIZED")
}

// INV-19: with the status cache on (configured above the cap, so it runs at
// the 5 s maximum), a push invalidation makes a revoked or frozen credential
// unusable at once.
func TestBAVIntegrationCacheInvalidation(t *testing.T) {
	e := startBAV(t, "PULSE_BAV_CRED_CACHE_MS=60000")
	ctx := context.Background()
	for _, st := range []string{"REVOKED", "FROZEN"} {
		d := e.enroll(t, "ACTIVE")
		post, hash := newPost(), newHash("cache")
		first := e.commentPayload(t, d, post, hash)
		second := e.commentPayload(t, d, post, hash)
		if _, err := e.client.VerifyAndConsume(ctx, signEnvelope(t, d, first, false), expectComment(d, post, hash)); err != nil {
			t.Fatalf("%s: first verify: %v", st, err)
		}
		if _, err := e.pool.Exec(ctx, `UPDATE credentials SET status = $2,
		        revoked_at = CASE WHEN $2 = 'REVOKED' THEN now() END
		      WHERE id = (SELECT credential_id FROM action_assertions WHERE target_id = $1)`,
			post, st); err != nil {
			t.Fatal(err)
		}
		// Cache is on: the stale ACTIVE status is still served.
		if _, err := e.client.IssueChallenges(ctx, ChallengeRequest{UserID: d.user, CredentialID: d.cred,
			ActionType: "COMMENT_CREATE", Count: 1}); err != nil {
			t.Fatalf("%s: expected cached status before invalidation, got %v", st, err)
		}
		if err := e.client.InvalidateCredential(ctx, d.cred); err != nil {
			t.Fatalf("invalidate: %v", err)
		}
		_, err := e.client.IssueChallenges(ctx, ChallengeRequest{UserID: d.user, CredentialID: d.cred,
			ActionType: "COMMENT_CREATE", Count: 1})
		wantCode(t, err, "CREDENTIAL_REVOKED")
		_, err = e.client.VerifyAndConsume(ctx, signEnvelope(t, d, second, false), expectComment(d, post, hash))
		wantCode(t, err, "CREDENTIAL_REVOKED")
		var n int
		if err := e.pool.QueryRow(ctx, `SELECT count(*) FROM action_assertions WHERE target_id = $1`, post).Scan(&n); err != nil || n != 1 {
			t.Fatalf("%s: rows = %d (%v)", st, n, err)
		}
	}
}
