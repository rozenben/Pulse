// Package bavtest starts the real Rust BAV binary (crates/pulse-bav) for Go
// integration tests, against a given scratch database.
//
// The binary is $PULSE_BAV_BIN or <repo>/target/debug/pulse-bav. If it is
// missing the test is skipped, unless PULSE_REQUIRE_BAV=1 (set by the
// Makefile targets that build it), in which case it fails.
package bavtest

import (
	"context"
	"encoding/hex"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"pulse/services/internal/bavclient"
	"pulse/services/internal/config"
	"pulse/services/internal/testenv"
)

// Binary returns the BAV binary path or skips/fails the test.
func Binary(t testing.TB) string {
	t.Helper()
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

func freePort(t testing.TB) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// Start runs the BAV against pool's database and Redis DB redisDB, and
// returns a healthy client. extraEnv entries override the defaults.
func Start(t testing.TB, pool *pgxpool.Pool, redisDB int, extraEnv ...string) *bavclient.Client {
	t.Helper()
	bin := Binary(t)
	cfg := testenv.Config(t)
	u, err := url.Parse(cfg.TestDatabaseURL)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + pool.Config().ConnConfig.Database
	ru, err := url.Parse(cfg.TestRedisURL)
	if err != nil {
		t.Fatal(err)
	}
	ru.Path = "/" + strconv.Itoa(redisDB)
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
	cmd.Env = append(cmd.Env, extraEnv...)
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
	vt, err := bavclient.LoadVTokenKey(cfg.KeyDir)
	if err != nil {
		t.Fatal(err)
	}
	c, err := bavclient.New(bavclient.Options{BaseURL: "http://" + addr, Caller: "pulsed", Key: key, VTokenKey: vt})
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		if err = c.Health(context.Background()); err == nil {
			return c
		}
		if time.Now().After(deadline) {
			t.Fatalf("bav did not become healthy: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
