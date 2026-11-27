// Package simdriver drives the pulse-sim device simulator CLI from Go tests.
//
// Every method runs one CLI invocation against a state file, so a Device is
// a handle to a persisted software phone: an ASK behind a modelled biometric
// gate, a DPoP key, E2EE keys, a seq counter and an optional Grace Key. The
// simulator emits exactly the wire objects a real device would; the server
// under test cannot tell it from a phone except by attestation policy.
package simdriver

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
)

// SimError is a typed failure reported by the simulator (exit status 1 with
// {"error":{"code","message"}} on stdout).
type SimError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *SimError) Error() string { return "pulse-sim: " + e.Code + ": " + e.Message }

// IsCode reports whether err is a SimError with the given code.
func IsCode(err error, code string) bool {
	var se *SimError
	return errors.As(err, &se) && se.Code == code
}

// Device is a simulated phone persisted in State.
type Device struct {
	Bin     string // pulse-sim binary
	State   string // device state file
	RootDir string // directory with test-attestation-root.{key,crt}
	NowMs   int64  // device clock override; 0 = system time
}

// RepoRoot finds the repository root (the directory holding go.work).
func RepoRoot() string {
	_, file, _, _ := runtime.Caller(0)
	dir := filepath.Dir(file)
	for d := dir; d != filepath.Dir(d); d = filepath.Dir(d) {
		if _, err := os.Stat(filepath.Join(d, "go.work")); err == nil {
			return d
		}
	}
	return filepath.Join(dir, "..", "..")
}

// BinPath returns $PULSE_SIM_BIN or <repo>/target/debug/pulse-sim.
func BinPath() string {
	if b := os.Getenv("PULSE_SIM_BIN"); b != "" {
		return b
	}
	return filepath.Join(RepoRoot(), "target", "debug", "pulse-sim")
}

// DefaultRootDir returns $PULSE_TEST_ATTESTATION_DIR or <repo>/.dev/keys.
func DefaultRootDir() string {
	if d := os.Getenv("PULSE_TEST_ATTESTATION_DIR"); d != "" {
		return d
	}
	return filepath.Join(RepoRoot(), ".dev", "keys")
}

// New returns a handle for a device stored at statePath (not yet created).
func New(statePath string) *Device {
	return &Device{Bin: BinPath(), State: statePath, RootDir: DefaultRootDir()}
}

func (d *Device) run(stdin any, out any, args ...string) error {
	full := []string{"--state", d.State}
	if d.NowMs != 0 {
		full = append(full, "--now-ms", strconv.FormatInt(d.NowMs, 10))
	}
	full = append(full, args...)
	cmd := exec.Command(d.Bin, full...)
	if stdin != nil {
		b, err := json.Marshal(stdin)
		if err != nil {
			return fmt.Errorf("encode request: %w", err)
		}
		cmd.Stdin = bytes.NewReader(b)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	runErr := cmd.Run()
	if runErr != nil {
		var ee *exec.ExitError
		if errors.As(runErr, &ee) && ee.ExitCode() == 1 {
			var wrap struct {
				Error *SimError `json:"error"`
			}
			if json.Unmarshal(stdout.Bytes(), &wrap) == nil && wrap.Error != nil {
				return wrap.Error
			}
		}
		return fmt.Errorf("pulse-sim %v: %w (stderr: %s)", args, runErr, stderr.String())
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(stdout.Bytes(), out); err != nil {
		return fmt.Errorf("decode pulse-sim output: %w: %s", err, stdout.String())
	}
	return nil
}

// Init creates a fresh device ("android" or "ios"), overwriting any state.
func (d *Device) Init(platform, name string) (*Status, error) {
	args := []string{"init", "--platform", platform, "--force"}
	if name != "" {
		args = append(args, "--name", name)
	}
	var s Status
	return &s, d.run(nil, &s, args...)
}

// Bind records the server-assigned ids after enrollment.
func (d *Device) Bind(userID, credentialID, deviceID string) (*Status, error) {
	args := []string{"bind", "--user-id", userID, "--credential-id", credentialID}
	if deviceID != "" {
		args = append(args, "--device-id", deviceID)
	}
	var s Status
	return &s, d.run(nil, &s, args...)
}

// Status reports the ASK state, seq, lock and grace chain.
func (d *Device) Status() (*Status, error) {
	var s Status
	return &s, d.run(nil, &s, "status")
}

// EnrollMaterial produces attestation, binding signature and identity xsig.
// variant: genuine | software-key | untrusted-root | wrong-challenge |
// no-user-auth | unverified-boot | wrong-app.
func (d *Device) EnrollMaterial(challenge, variant string, biometricOK bool) (*EnrollmentMaterial, error) {
	if variant == "" {
		variant = "genuine"
	}
	var m EnrollmentMaterial
	return &m, d.run(nil, &m, "enroll-material", "--challenge="+challenge,
		"--variant", variant, "--biometric-ok", strconv.FormatBool(biometricOK),
		"--root-dir", d.RootDir)
}

// SignAction signs a gated action (biometric prompt modelled by biometricOK).
func (d *Device) SignAction(req SingleRequest, biometricOK bool) (*SignedAssertion, error) {
	var a SignedAssertion
	return &a, d.run(req, &a, "sign-action", "--biometric-ok", strconv.FormatBool(biometricOK))
}

// SignMgmt signs a management assertion.
func (d *Device) SignMgmt(req SingleRequest, biometricOK bool) (*SignedAssertion, error) {
	var a SignedAssertion
	return &a, d.run(req, &a, "sign-mgmt", "--biometric-ok", strconv.FormatBool(biometricOK))
}

// SignBatch signs a 1–10 item batch with one prompt.
func (d *Device) SignBatch(req BatchRequest, biometricOK bool) (*SignedAssertion, error) {
	var a SignedAssertion
	return &a, d.run(req, &a, "sign-batch", "--biometric-ok", strconv.FormatBool(biometricOK))
}

// SignGrace signs the next grace message with the Grace Key (no biometric).
func (d *Device) SignGrace(req GraceRequest) (*SignedGrace, error) {
	var g SignedGrace
	return &g, d.run(req, &g, "sign-grace")
}

// PregenGk pre-generates a Grace Key (chat opened).
func (d *Device) PregenGk() (*Status, error) { return d.simple("pregen-gk") }

// GraceEnd ends the chain and destroys the GK.
func (d *Device) GraceEnd() (*Status, error) { return d.simple("grace-end") }

// Background models the app going to the background (client chain ender).
func (d *Device) Background() (*Status, error) { return d.simple("background") }

// Lock locks the device.
func (d *Device) Lock() (*Status, error) { return d.simple("lock") }

// Unlock unlocks with the passcode (re-enables biometry; authorizes nothing).
func (d *Device) Unlock() (*Status, error) { return d.simple("unlock") }

// BiometricChange models a biometric-set change: the ASK is invalidated.
func (d *Device) BiometricChange() (*Status, error) { return d.simple("biometric-change") }

func (d *Device) simple(cmd string) (*Status, error) {
	var s Status
	return &s, d.run(nil, &s, cmd)
}

// DPoPProof returns an RFC 9449 proof JWT and the key's JWK thumbprint.
func (d *Device) DPoPProof(htm, htu, ath, nonce string) (*DPoPProof, error) {
	args := []string{"dpop-proof", "--htm", htm, "--htu", htu}
	if ath != "" {
		args = append(args, "--ath="+ath) // "=" form: b64url values may start with "-"
	}
	if nonce != "" {
		args = append(args, "--nonce="+nonce)
	}
	var p DPoPProof
	return &p, d.run(nil, &p, args...)
}

// OutboxQueue queues a sealed MESSAGE_SEND for the next offline batch and
// returns the queue length (the simulator refuses an 11th item).
func (d *Device) OutboxQueue(item OutboxItem) (int, error) {
	var out struct {
		Queued int `json:"queued"`
	}
	err := d.run(item, &out, "outbox-queue")
	return out.Queued, err
}

// OutboxFlush signs every queued item as one MESSAGE_SEND batch (one prompt).
func (d *Device) OutboxFlush(challengeID, challenge string, biometricOK bool) (*OutboxFlush, error) {
	var f OutboxFlush
	req := map[string]string{"challenge_id": challengeID, "challenge": challenge}
	return &f, d.run(req, &f, "outbox-flush", "--biometric-ok", strconv.FormatBool(biometricOK))
}
