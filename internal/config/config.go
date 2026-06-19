// Package config loads the broker's runtime configuration strictly from the
// environment. Required secrets and keys have no defaults: a missing value is a
// fatal startup error naming the variable, so the broker never runs in a
// silently-degraded state.
package config

import (
	"encoding/base64"
	"fmt"
	"os"
)

// Config is the fully-resolved broker configuration. Secret-bearing fields
// (MasterKey, AdminToken) are required; path/address fields have safe defaults.
type Config struct {
	MasterKey   []byte // SECRET_AGENT_MASTER_KEY  (base64, 32 bytes)  REQUIRED
	AdminToken  string // SECRET_AGENT_ADMIN_TOKEN                     REQUIRED
	KnownHosts  string // SECRET_AGENT_KNOWN_HOSTS (path)              REQUIRED for SSH
	StorePath   string // SECRET_AGENT_STORE_PATH   default data/store.enc
	AuditPath   string // SECRET_AGENT_AUDIT_PATH   default data/audit.log
	EgressAddr  string // SECRET_AGENT_EGRESS_ADDR  default 127.0.0.1:8080
	SSHSocket   string // SECRET_AGENT_SSH_SOCKET   default run/ssh.sock
	AdminSocket string // SECRET_AGENT_ADMIN_SOCKET default run/admin.sock
}

const masterKeyLen = 32

// Load reads and validates the configuration from the environment. It returns
// an error naming the first missing or invalid required variable; it never
// substitutes a default for a secret or key.
func Load() (*Config, error) {
	masterB64, err := requireEnv("SECRET_AGENT_MASTER_KEY")
	if err != nil {
		return nil, err
	}
	masterKey, err := base64.StdEncoding.DecodeString(masterB64)
	if err != nil {
		return nil, fmt.Errorf("SECRET_AGENT_MASTER_KEY is not valid base64: %w", err)
	}
	if len(masterKey) != masterKeyLen {
		return nil, fmt.Errorf("SECRET_AGENT_MASTER_KEY must decode to %d bytes, got %d", masterKeyLen, len(masterKey))
	}

	adminToken, err := requireEnv("SECRET_AGENT_ADMIN_TOKEN")
	if err != nil {
		return nil, err
	}

	knownHosts, err := requireEnv("SECRET_AGENT_KNOWN_HOSTS")
	if err != nil {
		return nil, err
	}

	return &Config{
		MasterKey:   masterKey,
		AdminToken:  adminToken,
		KnownHosts:  knownHosts,
		StorePath:   envOr("SECRET_AGENT_STORE_PATH", "data/store.enc"),
		AuditPath:   envOr("SECRET_AGENT_AUDIT_PATH", "data/audit.log"),
		EgressAddr:  envOr("SECRET_AGENT_EGRESS_ADDR", "127.0.0.1:8080"),
		SSHSocket:   envOr("SECRET_AGENT_SSH_SOCKET", "run/ssh.sock"),
		AdminSocket: envOr("SECRET_AGENT_ADMIN_SOCKET", "run/admin.sock"),
	}, nil
}

// requireEnv returns the value of name, or an error naming it if it is unset or
// empty. An empty value is treated as missing so a blank export cannot pass.
func requireEnv(name string) (string, error) {
	v := os.Getenv(name)
	if v == "" {
		return "", fmt.Errorf("required environment variable %s is not set", name)
	}
	return v, nil
}

// envOr returns the value of name, or def if it is unset or empty.
func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}
