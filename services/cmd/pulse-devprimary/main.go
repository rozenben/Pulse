// Command pulse-devprimary is DEV-ONLY tooling: a simulated phone (pulse-sim,
// software P-256 key under the dev test attestation root) that acts as an
// account's PRIMARY so a browser can be linked to it with flow A.
//
//	pulse-devprimary create  --url U --state F            new account (FIRST flow), made ACTIVE
//	pulse-devprimary approve --url U --state F --qr Q     sign DEVICE_LINK for a link-session QR
//	pulse-devprimary accept  --url U --state F --conversation C   accept a DIRECT conversation
//	pulse-devprimary serve   --url U --state F [--from usr_…] [--quick] [--once]   demo peer (make demo-peer)
//	pulse-devprimary client  --url U --state F -- <pulse-client args>  drive this device with pulse-client
//
// `create` skips the 7-day first-device probation by writing status ACTIVE
// directly to the dev database (PULSE_DATABASE_URL) — the same shortcut the
// integration tests use; there is no API that does this (INV-15). The tool
// refuses to run unless the server exposes the dev outbox (dev config).
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"pulse/services/internal/session"
	"pulse/simdriver"
)

type state struct {
	Phone        string `json:"phone"`
	Username     string `json:"username"`
	UserID       string `json:"user_id"`
	DeviceID     string `json:"device_id"`
	CredentialID string `json:"credential_id"`
	AT           string `json:"access_token"`
	RT           string `json:"refresh_token"`
}

type client struct {
	url string
	// htuOrigin overrides the DPoP htu origin when pulsed runs with
	// PULSE_PUBLIC_URL (public review mode) and is reached directly.
	htuOrigin string
	path      string
	dev       *simdriver.Device
	st        state
	clock     int64 // server clock offset (ms)
}

func die(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "pulse-devprimary: "+f+"\n", a...)
	os.Exit(1)
}

func main() {
	if len(os.Args) < 2 {
		die("usage: pulse-devprimary create|approve|accept [flags]")
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	url := fs.String("url", "http://127.0.0.1:8080", "pulsed base URL")
	statePath := fs.String("state", ".dev/devprimary/primary.json", "state file")
	qr := fs.String("qr", "", "link-session QR payload (pulse-link:v1:<id>:<key_hash>)")
	conv := fs.String("conversation", "", "conversation id")
	name := fs.String("name", "", "username for create (default random)")
	phone := fs.String("phone", "", "create: phone number (E.164) for the new account (default random +1555…)")
	from := fs.String("from", "", "serve: only accept conversations from this user id")
	quick := fs.Bool("quick", false, "serve: reply with quick-send (anchor + grace)")
	once := fs.Bool("once", false, "serve: one pass then exit")
	user := fs.String("user", "", "friend-request/friend-accept: the other user's usr_ id")
	text := fs.String("text", "", "post: text")
	audience := fs.String("audience", "FRIENDS", "post: audience (PUBLIC, FRIENDS, ...)")
	var rest []string
	if os.Args[1] == "client" {
		// client [flags] -- <pulse-client args>
		args := os.Args[2:]
		for i, a := range args {
			if a == "--" {
				rest = args[i+1:]
				args = args[:i]
				break
			}
		}
		_ = fs.Parse(args)
	} else {
		_ = fs.Parse(os.Args[2:])
	}
	c := &client{url: strings.TrimRight(*url, "/"), path: *statePath,
		htuOrigin: strings.TrimRight(os.Getenv("PULSE_DEVPRIMARY_HTU_ORIGIN"), "/")}
	if err := os.MkdirAll(filepath.Dir(c.path), 0o700); err != nil {
		die("%v", err)
	}
	c.dev = simdriver.New(c.path + ".device")
	c.syncClock()
	var err error
	switch os.Args[1] {
	case "create":
		err = c.create(*name, *phone)
	case "approve":
		err = c.load()
		if err == nil {
			err = c.approve(*qr)
		}
	case "approve-pending":
		err = c.load()
		if err == nil {
			err = c.approvePending()
		}
		if err == errNoPendingLink {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(3)
		}
	case "accept":
		err = c.load()
		if err == nil {
			_, err = c.do("POST", "/v1/conversations/"+*conv+"/accept", map[string]any{}, c.st.AT, 200)
		}
	case "friend-request", "friend-accept", "post":
		if err = c.load(); err == nil {
			switch os.Args[1] {
			case "friend-request":
				_, err = c.friendRequest(*user)
			case "friend-accept":
				_, err = c.friendAccept(*user)
			default:
				_, err = c.post(*text, *audience)
			}
		}
	case "client":
		if err = c.load(); err == nil {
			c.passthrough(rest)
		}
	case "serve":
		if _, serr := os.Stat(c.path); serr != nil {
			err = c.create(*name, *phone)
		} else {
			err = c.load()
		}
		if err == nil {
			out, _ := json.Marshal(map[string]any{"user_id": c.st.UserID, "username": c.st.Username})
			fmt.Println(string(out))
			err = c.serve(*from, *quick, *once)
		}
		if err == nil {
			return
		}
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		die("%v", err)
	}
	out, _ := json.Marshal(map[string]any{"phone": c.st.Phone, "username": c.st.Username, "user_id": c.st.UserID,
		"credential_id": c.st.CredentialID, "device_id": c.st.DeviceID})
	fmt.Println(string(out))
}

func (c *client) now() int64 { return time.Now().UnixMilli() + c.clock }

// syncClock follows the server's (possibly advanced) dev clock.
func (c *client) syncClock() {
	res, err := http.Get(c.url + "/v1/dev/clock")
	if err != nil {
		return
	}
	defer res.Body.Close()
	var b struct {
		NowMs int64 `json:"now_ms"`
	}
	if json.NewDecoder(res.Body).Decode(&b) == nil && b.NowMs > 0 {
		c.clock = b.NowMs - time.Now().UnixMilli()
	}
}

func (c *client) load() error {
	raw, err := os.ReadFile(c.path)
	if err != nil {
		return fmt.Errorf("no primary at %s (run create first): %w", c.path, err)
	}
	if err := json.Unmarshal(raw, &c.st); err != nil {
		return err
	}
	return c.refresh()
}

func (c *client) save() error {
	raw, _ := json.MarshalIndent(c.st, "", "  ")
	return os.WriteFile(c.path, raw, 0o600)
}

// do sends a DPoP-bound request and decodes the JSON response.
func (c *client) do(method, path string, body any, at string, want int) (map[string]any, error) {
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest(method, c.url+path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	ath := ""
	if at != "" {
		ath = session.AccessTokenHash(at)
		req.Header.Set("Authorization", "DPoP "+at)
	}
	c.dev.NowMs = c.now()
	origin := c.url
	if c.htuOrigin != "" {
		origin = c.htuOrigin
	}
	p, err := c.dev.DPoPProof(method, origin+path, ath, "")
	if err != nil {
		return nil, err
	}
	req.Header.Set("DPoP", p.DPoP)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(res.Body)
	var m map[string]any
	_ = json.Unmarshal(out, &m)
	if res.StatusCode != want {
		return m, fmt.Errorf("%s %s: %d %s", method, path, res.StatusCode, out)
	}
	return m, nil
}

func (c *client) lastOTP(handle string) (string, error) {
	res, err := http.Get(c.url + "/v1/dev/outbox?limit=500&recipient=" + strings.ReplaceAll(handle, "+", "%2B"))
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return "", errors.New("dev outbox not available: is pulsed running with PULSE_ENV=dev?")
	}
	var b struct {
		Entries []struct {
			Kind string          `json:"kind"`
			Body json.RawMessage `json:"body"`
		} `json:"entries"`
	}
	if err := json.NewDecoder(res.Body).Decode(&b); err != nil {
		return "", err
	}
	for i := len(b.Entries) - 1; i >= 0; i-- {
		if b.Entries[i].Kind == "otp" {
			var o struct{ Code string }
			_ = json.Unmarshal(b.Entries[i].Body, &o)
			return o.Code, nil
		}
	}
	return "", errors.New("no OTP in the dev outbox")
}
