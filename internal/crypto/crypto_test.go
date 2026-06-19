package crypto

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

func testKey() []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = byte(i + 1)
	}
	return k
}

func TestSealOpen_RoundTrip(t *testing.T) {
	key := testKey()
	plaintext := []byte("the real api key: sk-live-12345")
	blob, err := Seal(key, plaintext)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if bytes.Contains(blob, plaintext) {
		t.Fatal("sealed blob contains the plaintext")
	}
	got, err := Open(key, blob)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("round-trip mismatch: got %q want %q", got, plaintext)
	}
}

// Each Seal of identical input must use a fresh nonce, so two ciphertexts of the
// same plaintext differ. Catches a hardcoded/reused nonce.
func TestSeal_FreshNonce(t *testing.T) {
	key := testKey()
	pt := []byte("same plaintext")
	a, err := Seal(key, pt)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Seal(key, pt)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a, b) {
		t.Fatal("two seals of identical plaintext are byte-identical; nonce is not random")
	}
}

func TestOpen_TamperedFailsAuth(t *testing.T) {
	key := testKey()
	blob, err := Seal(key, []byte("authentic payload"))
	if err != nil {
		t.Fatal(err)
	}
	// Flip a bit in the ciphertext body (past nonce + a few bytes).
	tampered := append([]byte(nil), blob...)
	tampered[len(tampered)-1] ^= 0x01
	if _, err := Open(key, tampered); err == nil {
		t.Fatal("Open accepted a tampered blob; authentication not enforced")
	}
}

func TestOpen_WrongKeyFails(t *testing.T) {
	blob, err := Seal(testKey(), []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	wrong := make([]byte, 32) // all zeros
	if _, err := Open(wrong, blob); err == nil {
		t.Fatal("Open accepted decryption under the wrong key")
	}
}

func TestOpen_ShortBlobFails(t *testing.T) {
	if _, err := Open(testKey(), []byte("tiny")); err == nil {
		t.Fatal("Open accepted a blob shorter than the nonce")
	}
}

func TestDeriveKey_DeterministicAndDistinct(t *testing.T) {
	master := testKey()
	salt := []byte("0123456789abcdef")
	a := DeriveKey(master, salt, "store-v1")
	b := DeriveKey(master, salt, "store-v1")
	if !bytes.Equal(a, b) {
		t.Fatal("DeriveKey is not deterministic for identical inputs")
	}
	if len(a) != 32 {
		t.Fatalf("derived key length = %d, want 32", len(a))
	}
	// Different info → different key.
	c := DeriveKey(master, salt, "other-info")
	if bytes.Equal(a, c) {
		t.Fatal("DeriveKey ignored the info parameter")
	}
	// Different salt → different key.
	d := DeriveKey(master, []byte("fedcba9876543210"), "store-v1")
	if bytes.Equal(a, d) {
		t.Fatal("DeriveKey ignored the salt parameter")
	}
	// A derived key must actually round-trip a Seal/Open.
	blob, err := Seal(a, []byte("works"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(a, blob); err != nil {
		t.Fatalf("derived key failed Seal/Open round-trip: %v", err)
	}
}

func TestRandomToken_LengthAndEntropy(t *testing.T) {
	const n = 32
	seen := map[string]bool{}
	var lastDecodedLen int
	for i := 0; i < 1000; i++ {
		tok, err := RandomToken(n)
		if err != nil {
			t.Fatal(err)
		}
		if seen[tok] {
			t.Fatal("RandomToken produced a duplicate within 1000 draws")
		}
		seen[tok] = true
		raw, err := base64.RawURLEncoding.DecodeString(tok)
		if err != nil {
			t.Fatalf("token %q is not base64url: %v", tok, err)
		}
		if len(raw) != n {
			t.Fatalf("decoded token length = %d, want %d", len(raw), n)
		}
		lastDecodedLen = len(raw)
	}
	if lastDecodedLen != n {
		t.Fatalf("decoded length = %d", lastDecodedLen)
	}
}

func TestHashToken(t *testing.T) {
	h1 := HashToken("token-abc")
	h2 := HashToken("token-abc")
	if h1 != h2 {
		t.Fatal("HashToken not deterministic")
	}
	if h1 == HashToken("token-abd") {
		t.Fatal("HashToken collided on distinct inputs")
	}
	if len(h1) != 64 { // sha256 hex
		t.Fatalf("hash length = %d, want 64 hex chars", len(h1))
	}
	if strings.Contains(h1, "token-abc") {
		t.Fatal("hash leaks the input token")
	}
}

func TestConstantTimeEqualHex(t *testing.T) {
	a := HashToken("x")
	if !ConstantTimeEqualHex(a, a) {
		t.Fatal("equal hex strings reported unequal")
	}
	if ConstantTimeEqualHex(a, HashToken("y")) {
		t.Fatal("distinct hex strings reported equal")
	}
	if ConstantTimeEqualHex(a, a[:len(a)-2]) {
		t.Fatal("different-length strings reported equal")
	}
}
