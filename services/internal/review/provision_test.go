package review

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type stubRunner struct {
	mu       sync.Mutex
	calls    []string
	created  int
	accounts map[string]string // phone -> user id ("the database"), if set
}

func (s *stubRunner) run(_ context.Context, args ...string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, strings.Join(args, " "))
	if args[0] == "create" {
		// Like pulse-devprimary: the state names the account it created.
		var state, phone string
		for i, a := range args {
			switch a {
			case "--state":
				state = args[i+1]
			case "--phone":
				phone = args[i+1]
			}
		}
		s.created++
		uid := fmt.Sprintf("usr_%d", s.created)
		_ = os.WriteFile(state, []byte(fmt.Sprintf(`{"phone":%q,"user_id":%q}`, phone, uid)), 0o600)
		_ = os.WriteFile(state+".device", []byte("device keys"), 0o600)
		if s.accounts != nil {
			s.accounts[phone] = uid
		}
	}
	return "", nil
}

func (s *stubRunner) count(prefix string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, c := range s.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func newDP(t *testing.T, existing map[string]bool) (*DevPrimaries, *stubRunner) {
	r := &stubRunner{}
	return &DevPrimaries{API: "http://api", StateDir: t.TempDir(), Origin: "https://one.example", Run: r.run, Logf: t.Logf,
		Exists: func(_ context.Context, p string) (bool, error) { return existing[p], nil }}, r
}

const qr = "pulse-link:v1:lnk_x:sha256:00"

func TestEnsureSkipsAccountsNotCreatedByHelper(t *testing.T) {
	d, r := newDP(t, map[string]bool{"+15550001111": true})
	if err := d.Ensure("sidA", "+15550001111"); err != nil {
		t.Fatal(err)
	}
	if d.Owns("sidA", "+15550001111") {
		t.Fatal("helper claims ownership of a foreign account")
	}
	if err := d.Approve("sidA", "+15550001111", qr); err != ErrNotOwner {
		t.Fatalf("approve on foreign account: %v", err)
	}
	if len(r.calls) != 0 {
		t.Fatalf("runner invoked for foreign account: %v", r.calls)
	}
}

func TestApprovalBoundToCreatingBrowser(t *testing.T) {
	d, r := newDP(t, map[string]bool{})
	ph := "+15550002222"
	if err := d.Ensure("sidA", ph); err != nil {
		t.Fatal(err)
	}
	if r.count("create") != 1 || !d.Owns("sidA", ph) {
		t.Fatalf("create: %v", r.calls)
	}
	// A second browser typing the same number: no create, no ownership, no approval.
	if err := d.Ensure("sidB", ph); err != nil {
		t.Fatal(err)
	}
	if r.count("create") != 1 || d.Owns("sidB", ph) || d.Owns("", ph) {
		t.Fatalf("second browser gained ownership: %v", r.calls)
	}
	if err := d.Approve("sidB", ph, qr); err != ErrNotOwner {
		t.Fatalf("approve from other browser: %v", err)
	}
	if r.count("approve") != 0 {
		t.Fatalf("approve ran: %v", r.calls)
	}
	// The owner approves exactly the given QR, never "newest pending".
	if err := d.Approve("sidA", ph, qr); err != nil {
		t.Fatal(err)
	}
	if r.count("approve --url http://api --state") != 1 || !strings.HasSuffix(r.calls[len(r.calls)-1], "--qr "+qr) {
		t.Fatalf("approve calls: %v", r.calls)
	}
	if r.count("approve-pending") != 0 {
		t.Fatal("approve-pending must never be used by the helper")
	}
	if err := d.Approve("sidA", ph, "garbage"); err == nil {
		t.Fatal("bad qr accepted")
	}
}

// world is a tiny stand-in for pulsed's users table plus the helper's
// on-disk state, shared by successive DevPrimaries ("restarts").
type world struct {
	dir     string
	r       *stubRunner
	retired []string
	fresh   []string // numbers whose OTP send budget was reset
	failRet bool
}

func newWorld(t *testing.T) *world {
	return &world{dir: t.TempDir(), r: &stubRunner{accounts: map[string]string{}}}
}

func (w *world) start(t *testing.T, origin string) *DevPrimaries {
	return &DevPrimaries{API: "http://api", StateDir: w.dir, Origin: origin, Run: w.r.run, Logf: t.Logf,
		ResetBudget: func(_ context.Context, p string) error { w.fresh = append(w.fresh, p); return nil },
		Exists: func(_ context.Context, p string) (bool, error) {
			w.r.mu.Lock()
			defer w.r.mu.Unlock()
			_, ok := w.r.accounts[p]
			return ok, nil
		},
		Retire: func(_ context.Context, phone, uid string) error {
			if w.failRet {
				return errors.New("db down")
			}
			w.r.mu.Lock()
			defer w.r.mu.Unlock()
			if w.r.accounts[phone] == uid { // only the helper-created account
				delete(w.r.accounts, phone)
			}
			w.retired = append(w.retired, phone+"|"+uid)
			return nil
		}}
}

func TestReconcileKeepsSameOriginAndReleasesStaleOrigin(t *testing.T) {
	w := newWorld(t)
	const ph, other = "+15550003333", "+15550004444"
	w.r.accounts[other] = "usr_external" // an account the helper did not create
	d1 := w.start(t, "https://one.example")
	if n, err := d1.Reconcile(context.Background(), false); n != 0 || err != nil {
		t.Fatalf("empty reconcile: %d %v", n, err)
	}
	if err := d1.Ensure("sidA", ph); err != nil || !d1.Owns("sidA", ph) {
		t.Fatalf("ensure: %v", err)
	}
	_ = d1.Ensure("sidA", other)

	// Restart on the SAME origin: nothing is released; ownership is kept and
	// no other browser can claim the live account.
	d2 := w.start(t, "https://one.example")
	if n, err := d2.Reconcile(context.Background(), false); n != 0 || err != nil || len(w.retired) != 0 {
		t.Fatalf("same-origin reconcile retired accounts: %d %v %v", n, err, w.retired)
	}
	if !d2.Owns("sidA", ph) || d2.Owns("sidB", ph) {
		t.Fatal("ownership changed across a same-origin restart")
	}
	if err := d2.Ensure("sidB", ph); err != nil || d2.Owns("sidB", ph) || w.r.count("create") != 1 {
		t.Fatalf("another browser claimed a live account on the same origin: %v", w.r.calls)
	}

	// Restart on a NEW origin, with the database unreachable for the reset:
	// nobody owns the number (not even the old cookie), nothing is created.
	w.failRet = true
	d3 := w.start(t, "https://two.example")
	if n, err := d3.Reconcile(context.Background(), false); n != 0 || err == nil {
		t.Fatalf("failed retire: %d %v", n, err)
	}
	if d3.Owns("sidA", ph) || d3.Ensure("sidC", ph) != nil || d3.Owns("sidC", ph) || w.r.count("create") != 1 {
		t.Fatal("stale binding honoured or re-created while the old account still holds the number")
	}

	// The next start retries: the helper-created account is retired, its
	// number released; the external account is untouched.
	w.failRet = false
	d4 := w.start(t, "https://two.example")
	if n, err := d4.Reconcile(context.Background(), false); n != 1 || err != nil {
		t.Fatalf("stale-origin reconcile: %d %v", n, err)
	}
	if len(w.retired) != 1 || w.retired[0] != ph+"|usr_1" || w.r.accounts[other] != "usr_external" {
		t.Fatalf("retired: %v accounts: %v", w.retired, w.r.accounts)
	}
	if left, _ := filepath.Glob(filepath.Join(w.dir, "*")); len(left) != 0 {
		t.Fatalf("stale helper state left behind: %v", left)
	}
	// Now a brand-new browser can sign up with the same number again.
	if d4.Owns("sidA", ph) {
		t.Fatal("old browser owns the released number")
	}
	if err := d4.Ensure("sidD", ph); err != nil || !d4.Owns("sidD", ph) || w.r.count("create") != 2 {
		t.Fatalf("re-sign-up after release: %v %v", err, w.r.calls)
	}
	// The code budget is reset once per account the helper creates and once
	// when it retires one; never for a number it did not provision (the
	// external account), a repeated sign-up or another browser's attempt.
	if len(w.fresh) != 3 || w.fresh[0] != ph || w.fresh[1] != ph || w.fresh[2] != ph {
		t.Fatalf("budget resets: %v", w.fresh)
	}
	if err := d4.Approve("sidD", ph, qr); err != nil {
		t.Fatal(err)
	}
	if d4.Approve("sidA", ph, qr) != ErrNotOwner {
		t.Fatal("old browser approved on the new origin")
	}
}

func TestExplicitResetAndLegacyState(t *testing.T) {
	w := newWorld(t)
	const ph, legacy = "+15550005555", "+15550006666"
	d := w.start(t, "https://one.example")
	if err := d.Ensure("sidA", ph); err != nil {
		t.Fatal(err)
	}
	// State written before origins were recorded (a bare .owner file): its
	// origin is unknown, so it is treated as stale.
	if err := d.Ensure("sidL", legacy); err != nil {
		t.Fatal(err)
	}
	base := strings.TrimSuffix(d.statePath(legacy), ".json")
	_ = os.Remove(base + ".meta")
	_ = os.WriteFile(base+".owner", []byte(sidTag("sidL")), 0o600)
	if d.Owns("sidL", legacy) {
		t.Fatal("binding without a recorded origin honoured")
	}
	d2 := w.start(t, "https://one.example")
	if n, err := d2.Reconcile(context.Background(), false); n != 1 || err != nil || w.retired[0] != legacy+"|usr_2" {
		t.Fatalf("legacy reconcile: %d %v %v", n, err, w.retired)
	}
	if !d2.Owns("sidA", ph) {
		t.Fatal("current-origin binding lost")
	}
	// PULSE_REVIEW_RESET=1: everything the helper created is released.
	d3 := w.start(t, "https://one.example")
	if n, err := d3.Reconcile(context.Background(), true); n != 1 || err != nil || d3.Owns("sidA", ph) {
		t.Fatalf("explicit reset: %d %v", n, err)
	}
	if err := d3.Ensure("sidZ", ph); err != nil || !d3.Owns("sidZ", ph) {
		t.Fatalf("sign-up after reset: %v", err)
	}
}
