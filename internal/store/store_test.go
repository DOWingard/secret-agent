package store

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/derekwingard/secret-agent/internal/policy"
)

func testMaster() []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = byte(i * 7)
	}
	return k
}

func tmpStore(t *testing.T) (string, *Store) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "store.enc")
	s, err := Open(path, testMaster())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return path, s
}

const realAPIKey = "sk-live-SUPER-SECRET-7f3a9c"
const realSSHKey = "-----BEGIN OPENSSH PRIVATE KEY-----\nMOCKPRIVATEKEYBYTES\n-----END OPENSSH PRIVATE KEY-----"

func seedSecrets(t *testing.T, s *Store) {
	t.Helper()
	err := s.Write(func(db *DB) error {
		db.Secrets["sec-api"] = Secret{
			ID: "sec-api", Type: SecretAPIKey, Value: []byte(realAPIKey),
			HeaderName: "Authorization", HeaderTmpl: "Bearer %s",
			TargetBase: "https://api.example.com", UpdatedAt: time.Now(),
		}
		db.Secrets["sec-ssh"] = Secret{
			ID: "sec-ssh", Type: SecretSSHKey, Value: []byte(realSSHKey),
			SSHUser: "deploy", UpdatedAt: time.Now(),
		}
		db.Agents["agent-1"] = Agent{ID: "agent-1", TokenHash: "deadbeef"}
		db.Proxies["px-1"] = Proxy{
			ID: "px-1", AgentID: "agent-1", SecretID: "sec-api",
			TokenHash: "cafebabe", Type: SecretAPIKey,
			Policy:    policy.Policy{AllowedMethods: []string{"GET"}, AllowedPaths: []string{"/v1/"}},
			ExpiresAt: time.Now().Add(time.Hour),
		}
		return nil
	})
	if err != nil {
		t.Fatalf("seed Write: %v", err)
	}
}

func TestStore_WriteReopenRoundTrip(t *testing.T) {
	path, s := tmpStore(t)
	seedSecrets(t, s)

	// Reopen from disk with the same master key.
	s2, err := Open(path, testMaster())
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	err = s2.Read(func(db *DB) error {
		got := db.Secrets["sec-api"]
		if string(got.Value) != realAPIKey {
			t.Fatalf("api value = %q after reopen", got.Value)
		}
		if got.TargetBase != "https://api.example.com" {
			t.Fatalf("api TargetBase = %q", got.TargetBase)
		}
		if string(db.Secrets["sec-ssh"].Value) != realSSHKey {
			t.Fatal("ssh key not preserved")
		}
		px := db.Proxies["px-1"]
		if px.SecretID != "sec-api" || len(px.Policy.AllowedMethods) != 1 {
			t.Fatalf("proxy not preserved: %+v", px)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// AC8: the on-disk file yields no recoverable plaintext key without the master key.
func TestStore_AtRest_NoPlaintext(t *testing.T) {
	path, s := tmpStore(t)
	seedSecrets(t, s)

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// The secrets must not appear in any trivially-recoverable encoding. JSON
	// marshals []byte as base64, so an unencrypted-but-serialized store would
	// hide the raw bytes while still leaking via base64 — both forms are
	// checked, plus the JSON field/marker names that a plaintext dump exposes.
	leaks := [][]byte{
		[]byte(realAPIKey),
		[]byte(realSSHKey),
		[]byte(base64.StdEncoding.EncodeToString([]byte(realAPIKey))),
		[]byte(base64.StdEncoding.EncodeToString([]byte(realSSHKey))),
		[]byte("sk-live"),
		[]byte("BEGIN OPENSSH PRIVATE KEY"),
		[]byte(`"Secrets"`), // a structural marker of an unencrypted DB dump
	}
	for _, l := range leaks {
		if bytes.Contains(raw, l) {
			t.Fatalf("recoverable artifact %q found in store file on disk", l)
		}
	}

	// A wrong master key cannot open it.
	wrong := make([]byte, 32)
	if _, err := Open(path, wrong); err == nil {
		t.Fatal("store opened under the wrong master key")
	}
}

// File layout: salt(16) || nonce(12) || ciphertext(>=16 tag). Tampering breaks it.
func TestStore_TamperDetected(t *testing.T) {
	path, s := tmpStore(t)
	seedSecrets(t, s)
	raw, _ := os.ReadFile(path)
	raw[len(raw)-1] ^= 0xFF
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path, testMaster()); err == nil {
		t.Fatal("tampered store opened without error")
	}
}

// Write rolls back (does not persist) when the closure returns an error.
func TestStore_WriteRollbackOnError(t *testing.T) {
	path, s := tmpStore(t)
	seedSecrets(t, s)

	sentinel := bytes.NewBufferString("boom").String()
	wErr := s.Write(func(db *DB) error {
		db.Secrets["sec-api"] = Secret{ID: "sec-api", Value: []byte("MUTATED")}
		return &stringErr{sentinel}
	})
	if wErr == nil {
		t.Fatal("Write returned nil for an erroring closure")
	}

	// Reopen: the mutation must not have been persisted.
	s2, _ := Open(path, testMaster())
	_ = s2.Read(func(db *DB) error {
		if string(db.Secrets["sec-api"].Value) != realAPIKey {
			t.Fatalf("erroring Write persisted its mutation: %q", db.Secrets["sec-api"].Value)
		}
		return nil
	})
}

func TestStore_PersistIsAtomic_NoTempLeftBehind(t *testing.T) {
	path, s := tmpStore(t)
	seedSecrets(t, s)
	dir := filepath.Dir(path)
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if e.Name() != filepath.Base(path) {
			t.Fatalf("unexpected leftover file after atomic write: %q", e.Name())
		}
	}
}

func TestStore_ConcurrentReadWrite(t *testing.T) {
	_, s := tmpStore(t)
	seedSecrets(t, s)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = s.Read(func(db *DB) error { _ = db.Secrets["sec-api"]; return nil })
		}()
		go func(n int) {
			defer wg.Done()
			_ = s.Write(func(db *DB) error {
				a := db.Agents["agent-1"]
				a.TokenHash = "h"
				db.Agents["agent-1"] = a
				return nil
			})
		}(i)
	}
	wg.Wait() // race detector asserts no data race
}

type stringErr struct{ s string }

func (e *stringErr) Error() string { return e.s }
