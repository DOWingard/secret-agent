package config

import (
	"encoding/base64"
	"strings"
	"testing"
)

// validEnv returns a complete, valid environment map for the broker.
func validEnv() map[string]string {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	return map[string]string{
		"SECRET_AGENT_MASTER_KEY":  base64.StdEncoding.EncodeToString(key),
		"SECRET_AGENT_ADMIN_TOKEN": "admin-token-value",
		"SECRET_AGENT_KNOWN_HOSTS": "/etc/secret-agent/known_hosts",
	}
}

// setEnv installs the given map as the process environment for the test and
// clears every SECRET_AGENT_* variable first so tests do not leak into each other.
func setEnv(t *testing.T, env map[string]string) {
	t.Helper()
	for _, k := range []string{
		"SECRET_AGENT_MASTER_KEY", "SECRET_AGENT_ADMIN_TOKEN", "SECRET_AGENT_KNOWN_HOSTS",
		"SECRET_AGENT_STORE_PATH", "SECRET_AGENT_AUDIT_PATH", "SECRET_AGENT_EGRESS_ADDR",
		"SECRET_AGENT_SSH_SOCKET", "SECRET_AGENT_ADMIN_SOCKET",
	} {
		t.Setenv(k, "")
	}
	for k, v := range env {
		t.Setenv(k, v)
	}
}

func TestConfig_Load_Valid(t *testing.T) {
	setEnv(t, validEnv())
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() with valid env returned error: %v", err)
	}
	if len(cfg.MasterKey) != 32 {
		t.Errorf("MasterKey length = %d, want 32", len(cfg.MasterKey))
	}
	if cfg.AdminToken != "admin-token-value" {
		t.Errorf("AdminToken = %q", cfg.AdminToken)
	}
	if cfg.KnownHosts != "/etc/secret-agent/known_hosts" {
		t.Errorf("KnownHosts = %q", cfg.KnownHosts)
	}
}

// AC7: missing any required variable fails fast and the error names the variable.
func TestConfig_FailFast(t *testing.T) {
	required := []string{
		"SECRET_AGENT_MASTER_KEY",
		"SECRET_AGENT_ADMIN_TOKEN",
		"SECRET_AGENT_KNOWN_HOSTS",
	}
	for _, missing := range required {
		t.Run(missing, func(t *testing.T) {
			env := validEnv()
			delete(env, missing)
			setEnv(t, env)
			cfg, err := Load()
			if err == nil {
				t.Fatalf("Load() with %s missing returned nil error (cfg=%+v); want fail-fast", missing, cfg)
			}
			if !strings.Contains(err.Error(), missing) {
				t.Errorf("error %q does not name the missing variable %q", err.Error(), missing)
			}
		})
	}
}

// AC7: a non-base64 or wrong-length master key is rejected (no silent acceptance).
func TestConfig_MasterKeyValidation(t *testing.T) {
	cases := map[string]string{
		"not-base64":       "@@@not base64@@@",
		"too-short-16byte": base64.StdEncoding.EncodeToString(make([]byte, 16)),
		"too-long-64byte":  base64.StdEncoding.EncodeToString(make([]byte, 64)),
	}
	for name, badKey := range cases {
		t.Run(name, func(t *testing.T) {
			env := validEnv()
			env["SECRET_AGENT_MASTER_KEY"] = badKey
			setEnv(t, env)
			if _, err := Load(); err == nil {
				t.Fatalf("Load() accepted invalid master key %q", name)
			}
		})
	}
}

// Defaults are applied for the non-secret path/address variables only.
func TestConfig_Defaults(t *testing.T) {
	setEnv(t, validEnv())
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	checks := map[string]string{
		"StorePath":   cfg.StorePath,
		"AuditPath":   cfg.AuditPath,
		"EgressAddr":  cfg.EgressAddr,
		"SSHSocket":   cfg.SSHSocket,
		"AdminSocket": cfg.AdminSocket,
	}
	wants := map[string]string{
		"StorePath":   "data/store.enc",
		"AuditPath":   "data/audit.log",
		"EgressAddr":  "127.0.0.1:8080",
		"SSHSocket":   "run/ssh.sock",
		"AdminSocket": "run/admin.sock",
	}
	for field, got := range checks {
		if got != wants[field] {
			t.Errorf("%s default = %q, want %q", field, got, wants[field])
		}
	}
}

// Overrides for non-secret variables take effect.
func TestConfig_Overrides(t *testing.T) {
	env := validEnv()
	env["SECRET_AGENT_STORE_PATH"] = "/custom/store.enc"
	env["SECRET_AGENT_EGRESS_ADDR"] = "127.0.0.1:9999"
	setEnv(t, env)
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.StorePath != "/custom/store.enc" {
		t.Errorf("StorePath override = %q", cfg.StorePath)
	}
	if cfg.EgressAddr != "127.0.0.1:9999" {
		t.Errorf("EgressAddr override = %q", cfg.EgressAddr)
	}
}
