package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseEnvFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "env")
	if err := os.WriteFile(p, []byte("# c\n\nA=1\nB = two=2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := ParseEnvFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if m["A"] != "1" || m["B"] != "two=2" {
		t.Fatalf("unexpected %v", m)
	}
}

func TestParseEnvFileMalformed(t *testing.T) {
	p := filepath.Join(t.TempDir(), "env")
	_ = os.WriteFile(p, []byte("garbage\n"), 0o600)
	if _, err := ParseEnvFile(p); err == nil {
		t.Fatal("expected error for malformed line")
	}
}

func TestDefaultEnvIsProductionAndDistrustsTestRoot(t *testing.T) {
	t.Setenv("PULSE_DEV_ENV", filepath.Join(t.TempDir(), "missing"))
	t.Setenv("PULSE_ENV", "")
	os.Unsetenv("PULSE_ENV")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.Env != EnvProduction || c.TrustsTestAttestationRoot() {
		t.Fatalf("unconfigured process must be production and distrust the test root: %+v", c)
	}
}

func TestUnknownEnvRejected(t *testing.T) {
	t.Setenv("PULSE_DEV_ENV", filepath.Join(t.TempDir(), "missing"))
	t.Setenv("PULSE_ENV", "staging-ish")
	if _, err := Load(); err == nil {
		t.Fatal("expected unknown env to be rejected")
	}
}

func TestDevTrustsTestRoot(t *testing.T) {
	t.Setenv("PULSE_DEV_ENV", filepath.Join(t.TempDir(), "missing"))
	t.Setenv("PULSE_ENV", "dev")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if !c.TrustsTestAttestationRoot() {
		t.Fatal("dev should trust the test attestation root")
	}
}

func TestDevEndpointsOnlyOutsideProduction(t *testing.T) {
	for env, want := range map[Env]bool{EnvDev: true, EnvTest: true, EnvProduction: false} {
		if got := (Config{Env: env}).DevEndpoints(); got != want {
			t.Errorf("%s: DevEndpoints=%v", env, got)
		}
	}
}
