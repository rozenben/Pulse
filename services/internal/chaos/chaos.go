// Package chaos provides fault-injection helpers for integration tests:
// a private, stoppable redis-server (so stopping Redis never disturbs the
// shared dev instance) and a generic stoppable process handle used for the
// BAV (bavtest.StartProc).
package chaos

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

// FreePort returns an unused 127.0.0.1 TCP port.
func FreePort(t testing.TB) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// Redis is a private redis-server on a fixed port that can be stopped and
// restarted (same port, empty data).
type Redis struct {
	t    testing.TB
	Port int
	dir  string

	mu  sync.Mutex
	cmd *exec.Cmd
}

// StartRedis launches a private redis-server; it is stopped at cleanup.
// The test is skipped if redis-server is not installed, unless
// PULSE_REQUIRE_INFRA=1.
func StartRedis(t testing.TB) *Redis {
	t.Helper()
	if _, err := exec.LookPath("redis-server"); err != nil {
		if os.Getenv("PULSE_REQUIRE_INFRA") == "1" {
			t.Fatal("redis-server not installed")
		}
		t.Skip("redis-server not installed")
	}
	r := &Redis{t: t, Port: FreePort(t), dir: t.TempDir()}
	r.Start()
	t.Cleanup(r.Stop)
	return r
}

// URL is the redis:// URL of database db.
func (r *Redis) URL(db int) string {
	return fmt.Sprintf("redis://127.0.0.1:%d/%d", r.Port, db)
}

// Client returns a go-redis client for database db (closed at cleanup).
func (r *Redis) Client(db int) *redis.Client {
	c := redis.NewClient(&redis.Options{Addr: "127.0.0.1:" + strconv.Itoa(r.Port), DB: db,
		DialTimeout: 500 * time.Millisecond, ReadTimeout: 500 * time.Millisecond,
		WriteTimeout: 500 * time.Millisecond, MaxRetries: -1})
	r.t.Cleanup(func() { _ = c.Close() })
	return c
}

// Start (re)starts the server and waits until it answers PING.
func (r *Redis) Start() {
	r.t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cmd != nil {
		return
	}
	logf, err := os.OpenFile(filepath.Join(r.dir, "redis.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		r.t.Fatal(err)
	}
	cmd := exec.Command("redis-server", "--port", strconv.Itoa(r.Port), "--bind", "127.0.0.1",
		"--save", "", "--appendonly", "no", "--dir", r.dir, "--daemonize", "no")
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		r.t.Fatal(err)
	}
	r.cmd = cmd
	c := redis.NewClient(&redis.Options{Addr: "127.0.0.1:" + strconv.Itoa(r.Port)})
	defer c.Close()
	deadline := time.Now().Add(10 * time.Second)
	for c.Ping(context.Background()).Err() != nil {
		if time.Now().After(deadline) {
			r.t.Fatal("private redis-server did not start")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Stop kills the server (idempotent).
func (r *Redis) Stop() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cmd == nil {
		return
	}
	_ = r.cmd.Process.Kill()
	_, _ = r.cmd.Process.Wait()
	r.cmd = nil
}

// Proc is a restartable child process.
type Proc struct {
	t     testing.TB
	build func() *exec.Cmd
	ready func() error

	mu  sync.Mutex
	cmd *exec.Cmd
}

// StartProc starts build() and waits for ready; it is killed at cleanup.
func StartProc(t testing.TB, build func() *exec.Cmd, ready func() error) *Proc {
	t.Helper()
	p := &Proc{t: t, build: build, ready: ready}
	p.Start()
	t.Cleanup(p.Stop)
	return p
}

// Start (re)starts the process and waits until ready returns nil.
func (p *Proc) Start() {
	p.t.Helper()
	p.mu.Lock()
	if p.cmd != nil {
		p.mu.Unlock()
		return
	}
	cmd := p.build()
	if err := cmd.Start(); err != nil {
		p.mu.Unlock()
		p.t.Fatal(err)
	}
	p.cmd = cmd
	p.mu.Unlock()
	deadline := time.Now().Add(15 * time.Second)
	for {
		err := p.ready()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			p.t.Fatalf("process did not become ready: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// Stop kills the process (idempotent).
func (p *Proc) Stop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cmd == nil {
		return
	}
	_ = p.cmd.Process.Kill()
	_, _ = p.cmd.Process.Wait()
	p.cmd = nil
}
