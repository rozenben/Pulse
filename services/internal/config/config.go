// Package config loads Pulse service configuration from the environment,
// falling back to the .dev/env file written by scripts/dev-up.sh.
package config

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Env names the deployment environment. Only Dev and Test trust the
// dev "test attestation root" (INV-13); Production never does.
type Env string

const (
	EnvDev        Env = "dev"
	EnvTest       Env = "test"
	EnvProduction Env = "production"
)

// Config is the minimal process configuration shared by all services.
type Config struct {
	Env             Env
	DatabaseURL     string
	TestDatabaseURL string
	RedisURL        string
	TestRedisURL    string
	KeyDir          string
	// HTTPAddr is the listen address of cmd/pulsed (PULSE_HTTP_ADDR).
	HTTPAddr string
	// PublicURL, if set, is the externally visible base URL (scheme://host)
	// used as the DPoP `htu` origin. Empty means "derive from the request".
	PublicURL string
	// BAVURL is the base URL of the BAV RPC (PULSE_BAV_URL). Empty means no
	// BAV is configured: every verification fails closed (503).
	BAVURL string
	// BAVCaller is the BAV caller name (PULSE_BAV_CALLER, default "pulsed");
	// its HMAC key is the keystore secret bav-caller-<name>.
	BAVCaller string
	// BlobDir is the filesystem blob store root (PULSE_BLOB_DIR; S3/CDN
	// stand-in). Default: "blobs" next to KeyDir.
	BlobDir string
}

// DevEndpoints reports whether dev-only HTTP endpoints (clock advance, dev
// outbox) may be mounted. Production never mounts them.
func (c Config) DevEndpoints() bool {
	return c.Env == EnvDev || c.Env == EnvTest
}

// TrustsTestAttestationRoot reports whether this environment may trust the
// dev-generated test attestation root. Production must never return true.
func (c Config) TrustsTestAttestationRoot() bool {
	return c.Env == EnvDev || c.Env == EnvTest
}

// ParseEnvFile parses KEY=VALUE lines, ignoring blanks and # comments.
func ParseEnvFile(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := map[string]string{}
	sc := bufio.NewScanner(f)
	line := 0
	for sc.Scan() {
		line++
		s := strings.TrimSpace(sc.Text())
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		k, v, ok := strings.Cut(s, "=")
		if !ok || strings.TrimSpace(k) == "" {
			return nil, fmt.Errorf("%s:%d: malformed line", path, line)
		}
		out[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return out, sc.Err()
}

// FindRepoRoot walks up from dir looking for go.work.
func FindRepoRoot(dir string) (string, error) {
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.work")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("repository root (go.work) not found")
		}
		dir = parent
	}
}

// Load builds a Config. Process environment variables take precedence over
// values in .dev/env (located via PULSE_DEV_ENV or the repository root).
func Load() (Config, error) {
	file := map[string]string{}
	path := os.Getenv("PULSE_DEV_ENV")
	if path == "" {
		if wd, err := os.Getwd(); err == nil {
			if root, err := FindRepoRoot(wd); err == nil {
				path = filepath.Join(root, ".dev", "env")
			}
		}
	}
	if path != "" {
		if m, err := ParseEnvFile(path); err == nil {
			file = m
		} else if !errors.Is(err, os.ErrNotExist) {
			return Config{}, err
		}
	}
	get := func(k string) string {
		if v, ok := os.LookupEnv(k); ok {
			return v
		}
		return file[k]
	}
	c := Config{
		Env:             Env(get("PULSE_ENV")),
		DatabaseURL:     get("PULSE_DATABASE_URL"),
		TestDatabaseURL: get("PULSE_TEST_DATABASE_URL"),
		RedisURL:        get("PULSE_REDIS_URL"),
		TestRedisURL:    get("PULSE_TEST_REDIS_URL"),
		KeyDir:          get("PULSE_KEY_DIR"),
		HTTPAddr:        get("PULSE_HTTP_ADDR"),
		PublicURL:       strings.TrimRight(get("PULSE_PUBLIC_URL"), "/"),
		BAVURL:          strings.TrimRight(get("PULSE_BAV_URL"), "/"),
		BAVCaller:       get("PULSE_BAV_CALLER"),
		BlobDir:         get("PULSE_BLOB_DIR"),
	}
	if c.BlobDir == "" && c.KeyDir != "" {
		c.BlobDir = filepath.Join(filepath.Dir(filepath.Clean(c.KeyDir)), "blobs")
	}
	if c.BAVCaller == "" {
		c.BAVCaller = "pulsed"
	}
	if c.HTTPAddr == "" {
		c.HTTPAddr = "127.0.0.1:8080"
	}
	if c.Env == "" {
		// Stricter default: an unconfigured process is production and
		// trusts nothing dev-only.
		c.Env = EnvProduction
	}
	switch c.Env {
	case EnvDev, EnvTest, EnvProduction:
	default:
		return Config{}, fmt.Errorf("unknown PULSE_ENV %q", c.Env)
	}
	return c, nil
}
