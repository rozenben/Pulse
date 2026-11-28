package review

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// AccountLookup reports whether a phone number already has an account.
type AccountLookup func(ctx context.Context, phone string) (bool, error)

// DevPrimaries provisions simulated primaries (pulse-devprimary) for phone
// numbers with no account. Each provisioned number is bound to the review
// session (browser cookie) that triggered its creation; only link sessions
// created through the gate by that same review session are approved, and
// only the exact link session (its QR) returned to that browser. A number
// that already has an account the helper did not create for this browser
// is never auto-approved (normal flow A: the owner's primary must approve).
//
// Each binding also records the public origin it was made under. A passkey
// is bound to its origin (WebAuthn RP ID) and so is the review cookie, so
// when the public URL changes (a new Cloudflare quick tunnel on every run)
// nobody can ever use the old accounts again. Reconcile, run once at start,
// retires the helper-created accounts of a stale origin and releases their
// phone numbers; bindings of the current origin are never released that way.
type DevPrimaries struct {
	Bin      string // pulse-devprimary
	API      string // pulsed base URL (direct, not through the gate)
	StateDir string
	Origin   string // public origin (scheme://host[:port]) of this run
	Exists   AccountLookup
	// Retire soft-deletes the helper-created account userID (wire id) and
	// releases phone. It must not touch any other account.
	Retire func(ctx context.Context, phone, userID string) error
	// ResetBudget, if set, forgets the OTP sends counted against phone
	// (cmd/pulse-review). It runs only (a) right after the helper created
	// the primary for a number that had no account, so the helper's own code
	// request is not charged to the visitor, and (b) when Reconcile retires
	// the helper-created account of a number, so a released number starts
	// afresh. It never runs for a number the helper did not provision.
	ResetBudget func(ctx context.Context, phone string) error
	Env         []string
	Logf        func(string, ...any)
	// Run executes pulse-devprimary; nil means exec Bin (tests inject a stub).
	Run func(ctx context.Context, args ...string) (string, error)

	mu       sync.Mutex
	creating map[string]*sync.Mutex
}

func (d *DevPrimaries) statePath(phone string) string {
	s := sha256.Sum256([]byte(phone))
	return filepath.Join(d.StateDir, hex.EncodeToString(s[:8])+".json")
}

func (d *DevPrimaries) metaPath(phone string) string {
	return strings.TrimSuffix(d.statePath(phone), ".json") + ".meta"
}

// binding is the helper's record next to a simulated primary's state.
type binding struct {
	Phone  string `json:"phone"`
	Origin string `json:"origin"` // public origin the account was created under
	Owner  string `json:"owner"`  // sidTag of the creating review session
}

func readBinding(path string) (binding, bool) {
	var b binding
	raw, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(raw, &b) != nil {
		return binding{}, false
	}
	return b, true
}

func (d *DevPrimaries) lock(phone string) *sync.Mutex {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.creating == nil {
		d.creating = map[string]*sync.Mutex{}
	}
	m := d.creating[phone]
	if m == nil {
		m = &sync.Mutex{}
		d.creating[phone] = m
	}
	return m
}

func (d *DevPrimaries) run(ctx context.Context, args ...string) (string, error) {
	if d.Run != nil {
		return d.Run(ctx, args...)
	}
	cmd := exec.CommandContext(ctx, d.Bin, args...)
	cmd.Env = d.Env
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func sidTag(sid string) string {
	s := sha256.Sum256([]byte("PULSE-REVIEW-OWNER-v1\x00" + sid))
	return hex.EncodeToString(s[:])
}

// Owns reports whether review session sid created the primary for phone.
func (d *DevPrimaries) Owns(sid, phone string) bool {
	if sid == "" {
		return false
	}
	b, ok := readBinding(d.metaPath(phone))
	if !ok || b.Phone != phone || b.Origin == "" || b.Origin != d.Origin {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(b.Owner), []byte(sidTag(sid))) == 1
}

// Provisioned reports whether the helper holds a simulated primary for phone.
func (d *DevPrimaries) Provisioned(phone string) bool {
	_, err := os.Stat(d.statePath(phone))
	return err == nil
}

// Ensure creates the simulated primary for phone if the number has no
// account, binding it to sid. It never approves anything by itself.
func (d *DevPrimaries) Ensure(sid, phone string) error { return d.EnsureNamed(sid, phone, "") }

// EnsureNamed is Ensure with the account's display name (validated by
// pulsed); without one the primary gets a placeholder username that the
// first display-name save replaces.
func (d *DevPrimaries) EnsureNamed(sid, phone, displayName string) error {
	if sid == "" {
		return errors.New("review session required")
	}
	m := d.lock(phone)
	m.Lock()
	defer m.Unlock()
	st := d.statePath(phone)
	if _, err := os.Stat(st); err == nil {
		return nil // already provisioned (bound to whichever browser created it)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	exists, err := d.Exists(ctx, phone)
	if err != nil {
		return err
	}
	if exists {
		return nil // someone else's account: never auto-approve for it
	}
	if err := os.MkdirAll(d.StateDir, 0o700); err != nil {
		return err
	}
	args := []string{"create", "--url", d.API, "--state", st, "--phone", phone}
	if displayName != "" {
		args = append(args, "--display", displayName)
	}
	if out, err := d.run(ctx, args...); err != nil {
		removeState(st)
		return fmt.Errorf("pulse-devprimary create: %v: %s", err, out)
	}
	meta, _ := json.Marshal(binding{Phone: phone, Origin: d.Origin, Owner: sidTag(sid)})
	if err := os.WriteFile(d.metaPath(phone), meta, 0o600); err != nil {
		return err
	}
	d.resetBudget(ctx, phone)
	d.Logf("review: created a simulated primary for %s", mask(phone))
	return nil
}

// Reconcile runs once at start, before the gate serves. It retires every
// helper-created account whose binding was made under a different public
// origin (or all of them when resetAll is set: the explicit
// PULSE_REVIEW_RESET=1), releasing those phone numbers so they can sign up
// again. Accounts bound under the current origin are kept and stay bound to
// the browser that created them. Accounts the helper did not create are
// never touched. It returns the number of retired accounts.
func (d *DevPrimaries) Reconcile(ctx context.Context, resetAll bool) (int, error) {
	if d.Origin == "" {
		return 0, errors.New("public origin required")
	}
	states, err := filepath.Glob(filepath.Join(d.StateDir, "*.json"))
	if err != nil {
		return 0, err
	}
	retired := 0
	var firstErr error
	for _, st := range states {
		base := strings.TrimSuffix(st, ".json")
		b, ok := readBinding(base + ".meta")
		if ok && b.Origin == d.Origin && !resetAll {
			continue
		}
		// The simulated primary's own state names the account it created.
		var prim struct {
			Phone  string `json:"phone"`
			UserID string `json:"user_id"`
		}
		if raw, err := os.ReadFile(st); err == nil {
			_ = json.Unmarshal(raw, &prim)
		}
		if prim.Phone == "" {
			prim.Phone = b.Phone
		}
		if prim.Phone != "" && prim.UserID != "" {
			if d.Retire == nil {
				return retired, errors.New("no Retire hook configured")
			}
			if err := d.Retire(ctx, prim.Phone, prim.UserID); err != nil {
				// Keep the files: the number stays unowned (Owns is false for a
				// stale origin) and the next start retries.
				d.Logf("review: could not retire the account for %s: %v", mask(prim.Phone), err)
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			d.resetBudget(ctx, prim.Phone)
			retired++
		}
		if err := removeState(st); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return retired, firstErr
}

func (d *DevPrimaries) resetBudget(ctx context.Context, phone string) {
	if d.ResetBudget == nil {
		return
	}
	if err := d.ResetBudget(ctx, phone); err != nil {
		d.Logf("review: resetting the code budget for %s: %v", mask(phone), err)
	}
}

// removeState deletes a simulated primary's files: its state, its device
// keys (pulse-devprimary writes <state>.device) and the helper's binding.
func removeState(st string) error {
	base := strings.TrimSuffix(st, ".json")
	var first error
	for _, f := range []string{st, st + ".device", base + ".meta", base + ".owner"} {
		if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) && first == nil {
			first = err
		}
	}
	return first
}

// Approve signs DEVICE_LINK for exactly the link session qr, and only when
// sid owns phone's simulated primary.
func (d *DevPrimaries) Approve(sid, phone, qr string) error {
	if !d.Owns(sid, phone) {
		return ErrNotOwner
	}
	if !strings.HasPrefix(qr, "pulse-link:v1:") {
		return errors.New("bad link QR")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out, err := d.run(ctx, "approve", "--url", d.API, "--state", d.statePath(phone), "--qr", qr)
	if err != nil {
		return fmt.Errorf("pulse-devprimary approve: %v: %s", err, lastLine(out))
	}
	d.Logf("review: approved the browser for %s", mask(phone))
	return nil
}

// ErrNotOwner: the review session did not create this number's primary.
var ErrNotOwner = errors.New("this browser did not create the simulated primary for that number")

func lastLine(s string) string {
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		return s[i+1:]
	}
	return s
}

// mask keeps logs free of full phone numbers.
func mask(p string) string {
	if len(p) < 6 {
		return "***"
	}
	return p[:3] + strings.Repeat("•", len(p)-5) + p[len(p)-2:]
}
