// Package vault signs with an Ed25519 key held in HashiCorp Vault's transit engine. The private key
// never leaves Vault: a service holds only a token that may sign with its own key, and a stolen
// token stops working when it is revoked, unlike a copied key file.
package vault

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Key is a crypto.Signer backed by one transit key.
type Key struct {
	Addr, Token, Name string
	HTTP              *http.Client
	pub               ed25519.PublicKey
}

// Open reads the key's public half, so a signature can be checked locally before it is used.
func Open(ctx context.Context, addr, token, name string, h *http.Client) (*Key, error) {
	if h == nil {
		h = &http.Client{Timeout: 5 * time.Second}
	}
	k := &Key{Addr: strings.TrimRight(addr, "/"), Token: token, Name: name, HTTP: h}
	var out struct {
		Data struct {
			Type   string `json:"type"`
			Latest int    `json:"latest_version"`
			Keys   map[string]struct {
				Public string `json:"public_key"`
			} `json:"keys"`
		} `json:"data"`
	}
	if err := k.call(ctx, "GET", "/v1/transit/keys/"+name, nil, &out); err != nil {
		return nil, err
	}
	if out.Data.Type != "ed25519" {
		return nil, fmt.Errorf("vault key %s is %q, not ed25519", name, out.Data.Type)
	}
	p, err := base64.StdEncoding.DecodeString(out.Data.Keys[strconv.Itoa(out.Data.Latest)].Public)
	if err != nil || len(p) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("vault key %s has no usable public key", name)
	}
	k.pub = p
	return k, nil
}

func (k *Key) Public() crypto.PublicKey { return k.pub }

// Sign asks Vault to sign msg. Ed25519 signs the message itself, so opts must be crypto.Hash(0).
// Vault's answer is checked against the public key before it is returned.
func (k *Key) Sign(_ io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts.HashFunc() != 0 {
		return nil, errors.New("vault: ed25519 signs the whole message")
	}
	ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	var out struct {
		Data struct {
			Signature string `json:"signature"`
		} `json:"data"`
	}
	if err := k.call(ctx, "POST", "/v1/transit/sign/"+k.Name, map[string]string{"input": base64.StdEncoding.EncodeToString(msg)}, &out); err != nil {
		return nil, err
	}
	parts := strings.Split(out.Data.Signature, ":") // vault:v<n>:<base64>
	if len(parts) != 3 || parts[0] != "vault" {
		return nil, errors.New("vault: unexpected signature format")
	}
	s, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil || !ed25519.Verify(k.pub, msg, s) {
		return nil, errors.New("vault: signature does not verify")
	}
	return s, nil
}

func (k *Key) call(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, k.Addr+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("X-Vault-Token", k.Token)
	res, err := k.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("vault: %s %s: %s", method, path, res.Status)
	}
	return json.NewDecoder(io.LimitReader(res.Body, 1<<16)).Decode(out)
}
