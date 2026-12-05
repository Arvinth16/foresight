// Package sign makes domain-separated Ed25519 signatures over canonical JSON.
package sign

import (
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"

	"foresight/src/canon"
)

// Version 2 signs RFC 8785 canonical JSON, so other languages can reproduce the bytes exactly.
const prefix = "foresight/v2/"

func msg(kind string, v any) ([]byte, bool) {
	b, err := canon.Marshal(v)
	return append([]byte(prefix+kind+"\n"), b...), err == nil
}

// Sign returns "" for a value with no canonical form, or when the signer fails; an empty signature
// never verifies. k is a local key (ed25519.PrivateKey) or a key manager that signs remotely (vault.Key).
func Sign(k crypto.Signer, kind string, v any) string {
	m, ok := msg(kind, v)
	if !ok || k == nil {
		return ""
	}
	s, err := k.Sign(nil, m, crypto.Hash(0)) // Ed25519 signs the message itself, not a digest
	if err != nil || len(s) != ed25519.SignatureSize {
		return ""
	}
	return base64.StdEncoding.EncodeToString(s)
}

func Verify(pub Key, kind string, v any, sig string) bool {
	s, err := base64.StdEncoding.DecodeString(sig)
	m, ok := msg(kind, v)
	return ok && err == nil && len(s) == ed25519.SignatureSize && len(pub) == ed25519.PublicKeySize && ed25519.Verify(ed25519.PublicKey(pub), m, s)
}

// Digest of a value with no canonical form is "", which matches nothing real.
func Digest(kind string, v any) string {
	m, ok := msg(kind, v)
	if !ok {
		return ""
	}
	h := sha256.Sum256(m)
	return hex.EncodeToString(h[:])
}

// Key is a public key that reads and writes as base64.
type Key []byte

func (k Key) MarshalText() ([]byte, error) { return []byte(base64.StdEncoding.EncodeToString(k)), nil }

func (k *Key) UnmarshalText(b []byte) error {
	d, err := base64.StdEncoding.DecodeString(string(b))
	if err != nil || len(d) != ed25519.PublicKeySize {
		return errors.New("bad public key")
	}
	*k = d
	return nil
}

// Seed turns 64 hex characters into a private key.
func Seed(s string) (ed25519.PrivateKey, error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != ed25519.SeedSize {
		return nil, errors.New("signing seed must be 64 hex characters")
	}
	return ed25519.NewKeyFromSeed(b), nil
}

// Public is the signer's public key, or nil if it is not an Ed25519 key.
func Public(k crypto.Signer) Key {
	p, _ := k.Public().(ed25519.PublicKey)
	return Key(p)
}

func (k Key) Equal(o Key) bool { return len(k) > 0 && string(k) == string(o) }
