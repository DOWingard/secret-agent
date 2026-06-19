// Package store is the encrypted, transactional home for all broker state:
// secrets, proxies, and agents. It exposes only two closure-based methods,
// Read and Write, which hide encryption, atomic persistence, and locking. The
// entire persisted schema is the DB struct. On disk the file is
// salt(16) || nonce(12) || AES-256-GCM ciphertext.
package store

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/derekwingard/secret-agent/internal/crypto"
	"github.com/derekwingard/secret-agent/internal/policy"
)

// SecretType distinguishes the two MVP credential kinds.
type SecretType string

const (
	SecretAPIKey SecretType = "api_key"
	SecretSSHKey SecretType = "ssh_key"
)

// saltLen is the per-file HKDF salt length in bytes.
const saltLen = 16

// storeInfo is the HKDF domain-separation label for the store's data key.
const storeInfo = "secret-agent-store-v1"

// Secret is a real credential plus its injection/use metadata. Value holds
// plaintext only while in broker memory; on disk it lives inside the GCM blob.
type Secret struct {
	ID         string
	Type       SecretType
	Value      []byte // API: key bytes; SSH: PEM private key
	HeaderName string // API injection target, e.g. "Authorization"
	HeaderTmpl string // API, e.g. "Bearer %s"
	TargetBase string // API upstream base URL
	SSHUser    string // SSH login user
	UpdatedAt  time.Time
}

// Proxy is an agent-facing stand-in bound to one secret by id. Only the token
// hash is ever persisted; the token itself never reaches disk.
type Proxy struct {
	ID        string
	AgentID   string
	SecretID  string
	TokenHash string
	Type      SecretType
	Policy    policy.Policy
	ExpiresAt time.Time
	Revoked   bool
}

// Agent is a registered agent identity; only its token hash is stored.
type Agent struct {
	ID        string
	TokenHash string
}

// DB is the complete persisted schema in one place.
type DB struct {
	Secrets map[string]Secret
	Proxies map[string]Proxy
	Agents  map[string]Agent
}

func newDB() *DB {
	return &DB{
		Secrets: make(map[string]Secret),
		Proxies: make(map[string]Proxy),
		Agents:  make(map[string]Agent),
	}
}

// Store is a thread-safe handle to the encrypted file. Construct it with Open.
type Store struct {
	path   string
	master []byte
	mu     sync.RWMutex
	db     *DB
}

// Open derives the store key from master and loads the encrypted file at path.
// If the file does not exist, an empty store is initialized in memory (it is
// persisted on the first successful Write).
func Open(path string, master []byte) (*Store, error) {
	if len(master) != crypto.KeyLen {
		return nil, fmt.Errorf("store: master key must be %d bytes", crypto.KeyLen)
	}
	s := &Store{path: path, master: append([]byte(nil), master...)}

	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		s.db = newDB()
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("store: read %s: %w", path, err)
	}
	if len(raw) < saltLen {
		return nil, fmt.Errorf("store: file %s is truncated", path)
	}
	salt, blob := raw[:saltLen], raw[saltLen:]
	key := crypto.DeriveKey(s.master, salt, storeInfo)
	plain, err := crypto.Open(key, blob)
	if err != nil {
		return nil, fmt.Errorf("store: cannot decrypt %s (wrong key or corrupt file)", path)
	}
	db := newDB()
	if err := json.Unmarshal(plain, db); err != nil {
		return nil, fmt.Errorf("store: decode: %w", err)
	}
	ensureMaps(db)
	s.db = db
	return s, nil
}

// Read runs fn under a read lock with a view of the current database. fn must
// not retain the *DB beyond the call.
func (s *Store) Read(fn func(*DB) error) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return fn(s.db)
}

// Write runs fn under a write lock against a private copy of the database. If
// fn returns nil, the copy is re-encrypted and atomically persisted, then
// becomes the live database. If fn returns an error, nothing is mutated or
// written (transactional rollback).
func (s *Store) Write(fn func(*DB) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	working := cloneDB(s.db)
	if err := fn(working); err != nil {
		return err
	}
	if err := s.persist(working); err != nil {
		return err
	}
	s.db = working
	return nil
}

// persist encrypts db and writes it atomically: a fresh salt, GCM-seal, write
// to a temp file in the same directory, fsync, then rename over the target.
func (s *Store) persist(db *DB) error {
	plain, err := json.Marshal(db)
	if err != nil {
		return fmt.Errorf("store: encode: %w", err)
	}
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return fmt.Errorf("store: salt: %w", err)
	}
	key := crypto.DeriveKey(s.master, salt, storeInfo)
	blob, err := crypto.Seal(key, plain)
	if err != nil {
		return err
	}
	out := make([]byte, 0, len(salt)+len(blob))
	out = append(out, salt...)
	out = append(out, blob...)

	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("store: mkdir %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".store-*.tmp")
	if err != nil {
		return fmt.Errorf("store: temp file: %w", err)
	}
	tmpName := tmp.Name()
	// Best-effort cleanup if we bail before the rename succeeds.
	defer os.Remove(tmpName)

	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("store: chmod temp: %w", err)
	}
	if _, err := tmp.Write(out); err != nil {
		tmp.Close()
		return fmt.Errorf("store: write temp: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("store: fsync temp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("store: close temp: %w", err)
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		return fmt.Errorf("store: rename: %w", err)
	}
	return nil
}

// cloneDB returns a deep copy so an erroring Write closure cannot corrupt the
// live database (maps and the Value/Policy slices are copied).
func cloneDB(src *DB) *DB {
	dst := newDB()
	for k, v := range src.Secrets {
		v.Value = append([]byte(nil), v.Value...)
		dst.Secrets[k] = v
	}
	for k, v := range src.Proxies {
		v.Policy = clonePolicy(v.Policy)
		dst.Proxies[k] = v
	}
	for k, v := range src.Agents {
		dst.Agents[k] = v
	}
	return dst
}

func clonePolicy(p policy.Policy) policy.Policy {
	cp := func(s []string) []string {
		if s == nil {
			return nil
		}
		return append([]string(nil), s...)
	}
	p.AllowedMethods = cp(p.AllowedMethods)
	p.AllowedPaths = cp(p.AllowedPaths)
	p.AllowedHosts = cp(p.AllowedHosts)
	p.AllowedPrincipals = cp(p.AllowedPrincipals)
	return p
}

func ensureMaps(db *DB) {
	if db.Secrets == nil {
		db.Secrets = make(map[string]Secret)
	}
	if db.Proxies == nil {
		db.Proxies = make(map[string]Proxy)
	}
	if db.Agents == nil {
		db.Agents = make(map[string]Agent)
	}
}
