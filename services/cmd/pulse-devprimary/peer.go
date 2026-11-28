package main

// Demo peer (`make demo-peer`): a simulated phone user that accepts DIRECT
// conversations from a web user and answers each verified message with a
// biometric-signed reply. Every protocol step (sealing, signing, capsules,
// §7.3 verification of incoming messages, acks) is done by the real
// pulse-client engine (crates/pulse-client) over this device's state file;
// this file only drives it. DEV-ONLY.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// clientBin locates the pulse-client binary.
func clientBin() string {
	if b := os.Getenv("PULSE_CLIENT_BIN"); b != "" {
		return b
	}
	if exe, err := os.Executable(); err == nil {
		// .dev/bin/pulse-devprimary → target/debug/pulse-client
		root := filepath.Dir(filepath.Dir(filepath.Dir(exe)))
		if p := filepath.Join(root, "target", "debug", "pulse-client"); fileExists(p) {
			return p
		}
	}
	return "pulse-client"
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

// clientArgs are the pulse-client global flags for this device.
func (c *client) clientArgs() []string {
	return []string{"--server", c.url, "--device", c.path + ".device", "--token", c.st.AT, "--db", c.path + ".db"}
}

// passthrough runs `pulse-client <args>` with this device's state and the
// caller's stdin/stdout, then exits with its status.
func (c *client) passthrough(args []string) {
	cmd := exec.Command(clientBin(), append(c.clientArgs(), args...)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			os.Exit(ee.ExitCode())
		}
		die("pulse-client: %v", err)
	}
	os.Exit(0)
}

// runClient runs one pulse-client command and decodes its JSON output.
func (c *client) runClient(args ...string) (map[string]any, error) {
	cmd := exec.Command(clientBin(), append(c.clientArgs(), args...)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	var m map[string]any
	if jerr := json.Unmarshal(bytes.TrimSpace(out), &m); jerr != nil {
		return nil, fmt.Errorf("pulse-client %s: %v %s %s", args[0], err, out, stderr.String())
	}
	if err != nil {
		return m, fmt.Errorf("pulse-client %s: %v", args[0], m)
	}
	return m, nil
}

func asList(v any) []map[string]any {
	raw, _ := v.([]any)
	out := make([]map[string]any, 0, len(raw))
	for _, r := range raw {
		if m, ok := r.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

// serve is the demo loop: accept conversation requests from `from` (a
// user id; empty accepts anyone), sync and verify incoming messages, and
// reply to each verified one. `quick` replies with two messages through
// quick-send (the second may go as grace, if the web user allows it).
func (c *client) serve(from string, quick bool, once bool) error {
	logf := func(f string, a ...any) { fmt.Fprintf(os.Stderr, "demo-peer: "+f+"\n", a...) }
	lastRefresh := time.Now()
	replied := map[string]bool{}
	for {
		if time.Since(lastRefresh) > 5*time.Minute {
			if err := c.refresh(); err != nil {
				return err
			}
			lastRefresh = time.Now()
		}
		convs, err := c.do("GET", "/v1/conversations", nil, c.st.AT, 200)
		if err != nil {
			return err
		}
		for _, cv := range asList(convs["conversations"]) {
			id, _ := cv["conversation_id"].(string)
			by, _ := cv["created_by"].(string)
			if cv["kind"] != "DIRECT" || cv["accepted"] == true || by == c.st.UserID {
				continue
			}
			if from != "" && by != from {
				continue
			}
			if _, err := c.do("POST", "/v1/conversations/"+id+"/accept", map[string]any{}, c.st.AT, 200); err != nil {
				logf("accept %s: %v", id, err)
				continue
			}
			logf("accepted conversation %s from %s", id, by)
		}
		sync, err := c.runClient("sync")
		if err != nil {
			logf("%v", err)
		}
		for _, it := range asList(sync["items"]) {
			if it["outcome"] == "dropped" {
				logf("dropped an unverifiable message: %v", it["report"])
				continue
			}
			if it["outcome"] != "accepted" {
				continue
			}
			mid, _ := it["message_id"].(string)
			if replied[mid] {
				continue
			}
			replied[mid] = true
			if err := c.reply(mid, from, quick); err != nil {
				logf("reply: %v", err)
			}
		}
		if once {
			return nil
		}
		time.Sleep(time.Second)
	}
}

// reply finds the verified message in the local store and answers it.
func (c *client) reply(messageID, from string, quick bool) error {
	convs, err := c.do("GET", "/v1/conversations", nil, c.st.AT, 200)
	if err != nil {
		return err
	}
	for _, cv := range asList(convs["conversations"]) {
		id, _ := cv["conversation_id"].(string)
		tl, err := c.runClient("timeline", "--conversation", id)
		if err != nil {
			continue
		}
		for _, e := range asList(tl["entries"]) {
			if e["message_id"] != messageID || e["direction"] != "IN" {
				continue
			}
			if from != "" && e["sender_user_id"] != from {
				return nil
			}
			text, _ := e["text"].(string)
			answer := "echo: " + strings.TrimSpace(text)
			if quick {
				_, err = c.runClient("quick-send", "--conversation", id, "--text", answer,
					"--text", "(quick-send follow-up)", "--biometric-ok")
			} else {
				_, err = c.runClient("send", "--conversation", id, "--text", answer, "--biometric-ok")
			}
			if err == nil {
				fmt.Fprintf(os.Stderr, "demo-peer: replied in %s\n", id)
			}
			return err
		}
	}
	return fmt.Errorf("message %s not in the local store", messageID)
}
