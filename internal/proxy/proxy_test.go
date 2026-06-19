package proxy

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/derekwingard/secret-agent/internal/crypto"
	"github.com/derekwingard/secret-agent/internal/policy"
	"github.com/derekwingard/secret-agent/internal/store"
)

func testMaster() []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = byte(255 - i)
	}
	return k
}

const realKey = "sk-live-PROXY-TEST-abc123"

// newStoreWithSecret returns an open store seeded with one API secret + agent.
func newStoreWithSecret(t *testing.T) *store.Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "store.enc")
	s, err := store.Open(path, testMaster())
	if err != nil {
		t.Fatal(err)
	}
	err = s.Write(func(db *store.DB) error {
		db.Secrets["sec-1"] = store.Secret{
			ID: "sec-1", Type: store.SecretAPIKey, Value: []byte(realKey),
			HeaderName: "Authorization", HeaderTmpl: "Bearer %s",
			TargetBase: "https://api.example.com", UpdatedAt: time.Now(),
		}
		db.Agents["agent-1"] = store.Agent{ID: "agent-1", TokenHash: crypto.HashToken("atok")}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func defaultPolicy() policy.Policy {
	return policy.Policy{AllowedMethods: []string{"GET"}, AllowedPaths: []string{"/v1/"}}
}

func TestIssue_StoresHashNotToken(t *testing.T) {
	s := newStoreWithSecret(t)
	token, id, err := Issue(s, IssueParams{
		AgentID: "agent-1", SecretID: "sec-1", Type: store.SecretAPIKey,
		Policy: defaultPolicy(), TTL: time.Hour,
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if token == "" || id == "" {
		t.Fatal("Issue returned empty token or id")
	}
	// The raw token must never be persisted; only its hash.
	_ = s.Read(func(db *store.DB) error {
		px, ok := db.Proxies[id]
		if !ok {
			t.Fatal("proxy not stored")
		}
		if px.TokenHash == token {
			t.Fatal("raw token stored instead of hash")
		}
		if px.TokenHash != crypto.HashToken(token) {
			t.Fatal("stored hash does not match token hash")
		}
		if strings.Contains(px.TokenHash, token) {
			t.Fatal("stored hash contains the raw token")
		}
		if px.SecretID != "sec-1" || px.AgentID != "agent-1" {
			t.Fatalf("proxy bindings wrong: %+v", px)
		}
		return nil
	})
}

func TestResolve_Success(t *testing.T) {
	s := newStoreWithSecret(t)
	token, id, _ := Issue(s, IssueParams{AgentID: "agent-1", SecretID: "sec-1", Type: store.SecretAPIKey, Policy: defaultPolicy(), TTL: time.Hour})
	px, sec, err := Resolve(s, token)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if px.ID != id {
		t.Fatalf("resolved proxy id = %q want %q", px.ID, id)
	}
	if string(sec.Value) != realKey {
		t.Fatalf("resolved secret value = %q", sec.Value)
	}
}

// AC10 / fail-closed: unknown token resolves to an error and no secret.
func TestResolve_UnknownTokenFailsClosed(t *testing.T) {
	s := newStoreWithSecret(t)
	if _, _, err := Resolve(s, "never-issued-token"); err == nil {
		t.Fatal("Resolve accepted an unknown token")
	}
	// An empty token must also fail closed.
	if _, _, err := Resolve(s, ""); err == nil {
		t.Fatal("Resolve accepted an empty token")
	}
}

// AC5: revoked proxy fails closed; underlying secret untouched.
func TestResolve_RevokedFailsClosed(t *testing.T) {
	s := newStoreWithSecret(t)
	token, id, _ := Issue(s, IssueParams{AgentID: "agent-1", SecretID: "sec-1", Type: store.SecretAPIKey, Policy: defaultPolicy(), TTL: time.Hour})
	if err := Revoke(s, id); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if _, _, err := Resolve(s, token); err == nil {
		t.Fatal("Resolve accepted a revoked proxy")
	}
	// The underlying secret is unchanged.
	_ = s.Read(func(db *store.DB) error {
		if string(db.Secrets["sec-1"].Value) != realKey {
			t.Fatal("revocation altered the underlying secret")
		}
		return nil
	})
}

func TestResolve_ExpiredFailsClosed(t *testing.T) {
	s := newStoreWithSecret(t)
	token, _, err := Issue(s, IssueParams{AgentID: "agent-1", SecretID: "sec-1", Type: store.SecretAPIKey, Policy: defaultPolicy(), TTL: -time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Resolve(s, token); err == nil {
		t.Fatal("Resolve accepted an expired proxy")
	}
}

func TestResolve_MissingSecretFailsClosed(t *testing.T) {
	s := newStoreWithSecret(t)
	token, _, _ := Issue(s, IssueParams{AgentID: "agent-1", SecretID: "sec-1", Type: store.SecretAPIKey, Policy: defaultPolicy(), TTL: time.Hour})
	// Delete the underlying secret out from under the proxy.
	_ = s.Write(func(db *store.DB) error { delete(db.Secrets, "sec-1"); return nil })
	if _, _, err := Resolve(s, token); err == nil {
		t.Fatal("Resolve succeeded with a missing underlying secret")
	}
}

// AC6: rotating the secret keeps the proxy id/token working unchanged.
func TestRotateSecret_ProxyUnchanged(t *testing.T) {
	s := newStoreWithSecret(t)
	token, id, _ := Issue(s, IssueParams{AgentID: "agent-1", SecretID: "sec-1", Type: store.SecretAPIKey, Policy: defaultPolicy(), TTL: time.Hour})

	const rotated = "sk-live-ROTATED-xyz789"
	if err := RotateSecret(s, "sec-1", []byte(rotated)); err != nil {
		t.Fatalf("RotateSecret: %v", err)
	}

	// Same token still resolves; the proxy id is unchanged; the value is new.
	px, sec, err := Resolve(s, token)
	if err != nil {
		t.Fatalf("Resolve after rotation: %v", err)
	}
	if px.ID != id {
		t.Fatal("rotation changed the proxy id")
	}
	if px.TokenHash != crypto.HashToken(token) {
		t.Fatal("rotation changed the proxy token hash")
	}
	if string(sec.Value) != rotated {
		t.Fatalf("resolved value after rotation = %q, want rotated key", sec.Value)
	}
}

func TestRevoke_Unknown(t *testing.T) {
	s := newStoreWithSecret(t)
	if err := Revoke(s, "no-such-proxy"); err == nil {
		t.Fatal("Revoke of unknown proxy returned nil")
	}
}

func TestRotate_UnknownSecret(t *testing.T) {
	s := newStoreWithSecret(t)
	if err := RotateSecret(s, "no-such-secret", []byte("x")); err == nil {
		t.Fatal("RotateSecret of unknown secret returned nil")
	}
}
