// Package crypto is a deep, narrow wrapper over the standard library's vetted
// primitives: AES-256-GCM authenticated encryption, HKDF-SHA256 key derivation,
// and crypto/rand token generation. Callers never touch nonces, GCM, or HKDF
// internals, and no cryptography is hand-rolled here.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
)

// KeyLen is the AES-256 key length in bytes.
const KeyLen = 32

// nonceLen is the standard GCM nonce length in bytes.
const nonceLen = 12

// DeriveKey deterministically derives a 32-byte key from a master key, a salt,
// and a domain-separation info string using HKDF-SHA256.
func DeriveKey(master, salt []byte, info string) []byte {
	key, err := hkdf.Key(sha256.New, master, salt, info, KeyLen)
	if err != nil {
		// hkdf.Key only errors on absurd key lengths; KeyLen is a fixed 32.
		panic(fmt.Sprintf("crypto: DeriveKey: %v", err))
	}
	return key
}

// Seal encrypts plaintext with AES-256-GCM under key and returns
// nonce || ciphertext. A fresh random nonce is generated for every call.
func Seal(key, plaintext []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("crypto: nonce: %w", err)
	}
	// Seal appends ciphertext+tag to its first argument (the nonce), yielding
	// nonce || ciphertext in a single allocation.
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

// Open authenticates and decrypts a nonce || ciphertext blob produced by Seal.
// It returns an error if the blob is too short, the key is wrong, or the
// ciphertext has been tampered with.
func Open(key, blob []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	if len(blob) < nonceLen {
		return nil, errors.New("crypto: blob shorter than nonce")
	}
	nonce, ciphertext := blob[:nonceLen], blob[nonceLen:]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		// Do not wrap with %v on any secret-bearing value; the GCM error is
		// generic ("message authentication failed") and carries no plaintext.
		return nil, errors.New("crypto: authentication failed")
	}
	return plaintext, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != KeyLen {
		return nil, fmt.Errorf("crypto: key must be %d bytes, got %d", KeyLen, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("crypto: aes cipher: %w", err)
	}
	return cipher.NewGCM(block)
}

// RandomToken returns a base64url (unpadded) encoding of nBytes of
// cryptographically random data.
func RandomToken(nBytes int) (string, error) {
	if nBytes <= 0 {
		return "", fmt.Errorf("crypto: token size must be positive, got %d", nBytes)
	}
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("crypto: random token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// HashToken returns the lowercase hex SHA-256 of token. Persisted in place of
// the token itself so the raw token never reaches disk.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// ConstantTimeEqualHex reports whether two hex strings are equal using a
// constant-time comparison, defeating timing side channels on token checks.
func ConstantTimeEqualHex(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
