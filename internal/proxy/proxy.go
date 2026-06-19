// Package proxy issues, resolves, revokes, and rotates proxy credentials over
// the encrypted store. A proxy references its secret by id, so rotating the
// underlying secret never disturbs the proxy. Resolve fails closed on every
// abnormal condition: unknown token, expiry, revocation, or a missing secret.
package proxy

import (
	"errors"
	"fmt"
	"time"

	"github.com/derekwingard/secret-agent/internal/crypto"
	"github.com/derekwingard/secret-agent/internal/policy"
	"github.com/derekwingard/secret-agent/internal/store"
)

// tokenBytes is the entropy of a proxy token in bytes.
const tokenBytes = 32

// ErrNotResolvable is returned by Resolve for any token that cannot be turned
// into a live (secret, proxy) pair. The message is deliberately generic so it
// reveals nothing about why, and it never contains secret material.
var ErrNotResolvable = errors.New("proxy: token not resolvable")

// IssueParams describes a proxy to mint.
type IssueParams struct {
	AgentID, SecretID string
	Type              store.SecretType
	Policy            policy.Policy
	TTL               time.Duration
}

// Issue mints a new proxy bound to an agent and a secret, persisting only the
// SHA-256 hash of the generated token. It returns the raw token (shown to the
// caller once) and the proxy id. The referenced agent and secret must exist.
func Issue(s *store.Store, p IssueParams) (token, id string, err error) {
	token, err = crypto.RandomToken(tokenBytes)
	if err != nil {
		return "", "", err
	}
	id, err = crypto.RandomToken(12)
	if err != nil {
		return "", "", err
	}
	idLocal := "px-" + id

	werr := s.Write(func(db *store.DB) error {
		if _, ok := db.Agents[p.AgentID]; !ok {
			return fmt.Errorf("proxy: unknown agent %q", p.AgentID)
		}
		if _, ok := db.Secrets[p.SecretID]; !ok {
			return fmt.Errorf("proxy: unknown secret %q", p.SecretID)
		}
		db.Proxies[idLocal] = store.Proxy{
			ID:        idLocal,
			AgentID:   p.AgentID,
			SecretID:  p.SecretID,
			TokenHash: crypto.HashToken(token),
			Type:      p.Type,
			Policy:    p.Policy,
			ExpiresAt: time.Now().Add(p.TTL),
			Revoked:   false,
		}
		return nil
	})
	if werr != nil {
		return "", "", werr
	}
	return token, idLocal, nil
}

// Resolve turns a raw token into its live proxy and underlying secret. It fails
// closed (ErrNotResolvable) on an unknown token, an expired or revoked proxy, or
// a secret that no longer exists.
func Resolve(s *store.Store, token string) (store.Proxy, store.Secret, error) {
	if token == "" {
		return store.Proxy{}, store.Secret{}, ErrNotResolvable
	}
	hash := crypto.HashToken(token)

	var px store.Proxy
	var sec store.Secret
	err := s.Read(func(db *store.DB) error {
		found := false
		for _, p := range db.Proxies {
			if crypto.ConstantTimeEqualHex(p.TokenHash, hash) {
				px = p
				found = true
				break
			}
		}
		if !found {
			return ErrNotResolvable
		}
		if px.Revoked {
			return ErrNotResolvable
		}
		if time.Now().After(px.ExpiresAt) {
			return ErrNotResolvable
		}
		s, ok := db.Secrets[px.SecretID]
		if !ok {
			return ErrNotResolvable
		}
		sec = s
		return nil
	})
	if err != nil {
		return store.Proxy{}, store.Secret{}, err
	}
	return px, sec, nil
}

// Revoke marks a proxy revoked. Subsequent Resolve calls fail closed. The
// underlying secret is untouched.
func Revoke(s *store.Store, id string) error {
	return s.Write(func(db *store.DB) error {
		px, ok := db.Proxies[id]
		if !ok {
			return fmt.Errorf("proxy: unknown proxy %q", id)
		}
		px.Revoked = true
		db.Proxies[id] = px
		return nil
	})
}

// RotateSecret replaces the value of an existing secret in place. Because
// proxies reference the secret by id, every proxy keeps working without reissue.
func RotateSecret(s *store.Store, secretID string, newValue []byte) error {
	return s.Write(func(db *store.DB) error {
		sec, ok := db.Secrets[secretID]
		if !ok {
			return fmt.Errorf("proxy: unknown secret %q", secretID)
		}
		sec.Value = append([]byte(nil), newValue...)
		sec.UpdatedAt = time.Now()
		db.Secrets[secretID] = sec
		return nil
	})
}
