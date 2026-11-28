package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"pulse/services/internal/ids"
	"pulse/services/internal/jcs"
	"pulse/simdriver"
)

func tokens(m map[string]any) (string, string) {
	t, ok := m["tokens"].(map[string]any)
	if !ok {
		t = m // /v1/sessions/refresh answers with the token pair itself
	}
	at, _ := t["access_token"].(string)
	rt, _ := t["refresh_token"].(string)
	return at, rt
}

// create runs the FIRST flow on a fresh simulated Android device and makes
// the credential ACTIVE (dev shortcut, see package doc).
func (c *client) create(name, display, phone string) error {
	if _, err := c.dev.Init("android", "Dev primary (pulse-sim)"); err != nil {
		return err
	}
	c.st.Phone = phone
	if c.st.Phone == "" {
		c.st.Phone = fmt.Sprintf("+1555%07d", 1_000_000+rand.IntN(8_999_999))
	}
	account := map[string]any{}
	switch {
	case name != "":
		// An explicit username (tests, scripted demos).
		c.st.Username = strings.ToLower(name)
		account["handle"] = c.st.Username
		if display == "" {
			display = name
		}
	case display != "":
		// The server generates the @username from the display name.
	default:
		// A placeholder, replaced by a name-based username on the account's
		// first display-name save (e.g. by the web sign-up).
		c.st.Username = fmt.Sprintf("devprimary%x", rand.Uint32())
		account["handle"] = c.st.Username
		display = c.st.Username
	}
	account["display_name"] = display
	st, err := c.do("POST", "/v1/onboarding/sessions", map[string]any{"handle": c.st.Phone}, "", 201)
	if err != nil {
		return err
	}
	oid, _ := st["onboarding_id"].(string)
	code, err := c.lastOTP(c.st.Phone)
	if err != nil {
		return err
	}
	v, err := c.do("POST", "/v1/onboarding/"+oid+"/otp/verify", map[string]any{"code": code}, "", 200)
	if err != nil {
		return err
	}
	at, _ := tokens(v)
	o, err := c.do("POST", "/v1/devices/enrollment/options", map[string]any{"platform": "android_keystore"}, at, 200)
	if err != nil {
		return err
	}
	c.dev.NowMs = c.now()
	m, err := c.dev.EnrollMaterial(o["challenge"].(string), "genuine", true)
	if err != nil {
		return err
	}
	r, err := c.do("POST", "/v1/devices/enrollment/verify", map[string]any{
		"challenge_id": o["challenge_id"], "binding": m.Binding, "binding_signature": m.BindingSignature,
		"identity_xsig": m.IdentityXsig, "attestation": m.Attestation,
		"account": account,
	}, at, 201)
	if err != nil {
		return err
	}
	c.st.UserID, _ = r["user_id"].(string)
	c.st.DeviceID, _ = r["device_id"].(string)
	c.st.CredentialID, _ = r["credential_id"].(string)
	c.st.AT, c.st.RT = tokens(r)
	if c.st.Username == "" && c.st.AT != "" {
		if me, err := c.do("GET", "/v1/me", nil, c.st.AT, 200); err == nil {
			c.st.Username, _ = me["username"].(string)
		}
	}
	if c.st.AT == "" {
		// The first-device enrollment hands off to a session via /complete.
		done, err := c.do("POST", "/v1/onboarding/"+oid+"/complete", map[string]any{}, at, 200)
		if err != nil {
			return err
		}
		c.st.AT, c.st.RT = tokens(done)
	}
	if _, err := c.dev.Bind(c.st.UserID, c.st.CredentialID, c.st.DeviceID); err != nil {
		return err
	}
	if err := c.activate(); err != nil {
		return err
	}
	return c.save()
}

// activate ends the dev primary's probation in the dev database and waits
// out the BAV credential-status cache (≤ 5 s).
func (c *client) activate() error {
	dsn := os.Getenv("PULSE_DATABASE_URL")
	if dsn == "" {
		return fmt.Errorf("PULSE_DATABASE_URL is required (source .dev/env)")
	}
	cred, err := ids.ParseKind(c.st.CredentialID, ids.Credential)
	if err != nil {
		return err
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return err
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, `UPDATE credentials SET status = 'ACTIVE' WHERE id = $1 AND status = 'PROBATION'`, cred); err != nil {
		return err
	}
	time.Sleep(5200 * time.Millisecond)
	return nil
}

// refresh rotates the session tokens (access tokens last 15 minutes).
func (c *client) refresh() error {
	r, err := c.do("POST", "/v1/sessions/refresh", map[string]any{"refresh_token": c.st.RT}, "", 200)
	if err != nil {
		return err
	}
	c.st.AT, c.st.RT = tokens(r)
	return c.save()
}

func hashJCS(v any) (string, error) {
	raw, _ := json.Marshal(v)
	canon, err := jcs.Transform(raw)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(canon)
	return "sha256:" + hex.EncodeToString(h[:]), nil
}

// approve signs DEVICE_LINK for the browser's link session. The approval
// commits to the key hash shown in the QR payload, so the primary approves
// exactly the key it was shown.
func (c *client) approve(qr string) error {
	parts := strings.SplitN(strings.TrimSpace(qr), ":", 4)
	if len(parts) != 4 || parts[0] != "pulse-link" || parts[1] != "v1" {
		return fmt.Errorf("--qr must be pulse-link:v1:<link_session_id>:<key_hash>")
	}
	lw := parts[2]
	keyHash := parts[3]
	if !strings.HasPrefix(keyHash, "sha256") {
		keyHash = "sha256:" + keyHash
	}
	ch, err := hashJCS(map[string]any{"link_session_id": lw, "kind": "SIGNING", "role": "LINKED", "key_hash": keyHash})
	if err != nil {
		return err
	}
	cr, err := c.do("POST", "/v1/actions/challenge", map[string]any{"action_type": "DEVICE_LINK", "count": 1}, c.st.AT, 201)
	if err != nil {
		return err
	}
	chs, _ := cr["challenges"].([]any)
	if len(chs) != 1 {
		return fmt.Errorf("no challenge issued")
	}
	chal := chs[0].(map[string]any)
	c.dev.NowMs = c.now()
	sa, err := c.dev.SignMgmt(simdriver.SingleRequest{MgmtType: "DEVICE_LINK",
		Target: simdriver.Target{Type: "link_session", ID: lw}, ContentHash: ch,
		ChallengeID: chal["challenge_id"].(string), Challenge: chal["challenge"].(string)}, true)
	if err != nil {
		return err
	}
	_, err = c.do("POST", "/v1/devices/link-sessions/"+lw+"/approve",
		map[string]any{"action_assertion": sa.Envelope}, c.st.AT, 200)
	return err
}

// errNoPendingLink means no browser is waiting for approval yet.
var errNoPendingLink = fmt.Errorf("no browser is waiting to be linked")

// approvePending approves the newest open signing link session of this
// account without the QR text (dev review helper). A real phone shows the
// QR's key hash for the user to compare; the simulated phone reads the same
// link session from the dev database, so `make review` needs no copy-paste.
func (c *client) approvePending() error {
	dsn := os.Getenv("PULSE_DATABASE_URL")
	if dsn == "" {
		return fmt.Errorf("PULSE_DATABASE_URL is required (source .dev/env)")
	}
	user, err := ids.ParseKind(c.st.UserID, ids.User)
	if err != nil {
		return err
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return err
	}
	defer conn.Close(ctx)
	var id ids.UUID
	var keyHash []byte
	err = conn.QueryRow(ctx, `SELECT id, key_hash FROM link_sessions
		WHERE user_id = $1 AND state = 'OPEN' AND device_kind = 'SIGNING' AND expires_at > now()
		ORDER BY created_at DESC LIMIT 1`, user).Scan(&id, &keyHash)
	if err == pgx.ErrNoRows {
		return errNoPendingLink
	}
	if err != nil {
		return err
	}
	return c.approve("pulse-link:v1:" + ids.Wire(ids.LinkSession, id) + ":sha256:" + hex.EncodeToString(keyHash))
}
