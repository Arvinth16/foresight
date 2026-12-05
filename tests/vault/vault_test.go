package vault_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"foresight/src/sign"
	"foresight/src/vault"
)

// fake answers the two transit calls the way Vault does; lie makes it return someone else's signature.
func fake(t *testing.T, lie *bool) (*httptest.Server, ed25519.PublicKey) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	_, other, _ := ed25519.GenerateKey(nil)
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != "tok" {
			http.Error(w, "permission denied", http.StatusForbidden)
			return
		}
		switch {
		case r.Method == "GET" && r.URL.Path == "/v1/transit/keys/policy":
			json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"type": "ed25519", "latest_version": 1,
				"keys": map[string]any{"1": map[string]string{"public_key": base64.StdEncoding.EncodeToString(pub)}}}})
		case r.Method == "POST" && r.URL.Path == "/v1/transit/sign/policy":
			var in struct{ Input string }
			json.NewDecoder(r.Body).Decode(&in)
			m, _ := base64.StdEncoding.DecodeString(in.Input)
			k := priv
			if *lie {
				k = other
			}
			json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"signature": "vault:v1:" + base64.StdEncoding.EncodeToString(ed25519.Sign(k, m))}})
		default:
			http.NotFound(w, r)
		}
	})), pub
}

func TestVaultSigns(t *testing.T) {
	lie := false
	srv, pub := fake(t, &lie)
	defer srv.Close()
	k, err := vault.Open(context.Background(), srv.URL, "tok", "policy", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !sign.Public(k).Equal(sign.Key(pub)) {
		t.Fatal("wrong public key")
	}
	v := map[string]string{"a": "b"}
	s := sign.Sign(k, "ruling", v)
	if !sign.Verify(sign.Public(k), "ruling", v, s) || sign.Verify(sign.Public(k), "seal", v, s) {
		t.Fatal("vault signature is not a domain-separated Ed25519 signature")
	}
	lie = true // a compromised or confused Vault: its answer is checked before use
	if sign.Sign(k, "ruling", v) != "" {
		t.Fatal("a signature that does not verify was used")
	}
	if _, err := vault.Open(context.Background(), srv.URL, "wrong", "policy", nil); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("a bad token opened the key: %v", err)
	}
}
