package registry_test

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"foresight/src/registry"
	"foresight/src/sign"
)

func key() (ed25519.PrivateKey, sign.Key) {
	_, k, _ := ed25519.GenerateKey(nil)
	return k, sign.Public(k)
}

// A registry is used only if the pinned administrator signed exactly this content.
func TestOnlyTheSignedRegistryLoads(t *testing.T) {
	admin, adminPub := key()
	_, other := key()
	pub := func() sign.Key { _, p := key(); return p }
	r := registry.Registry{Principals: map[string]sign.Key{"treasury": pub()}, Agents: map[string]sign.Key{"bot": pub()},
		Sources: map[string]registry.Source{"po": {Key: pub(), Domains: []string{"buyer"}}},
		Admin:   adminPub, Policy: pub(), Executor: pub(), Sealer: pub(),
		Limits: registry.Limits{AgentDay: 1, AccountDay: 1, TotalDay: 1, CountDay: 1, HighAmount: 1}}
	dir := t.TempDir()
	write := func(r registry.Registry) string {
		b, _ := json.Marshal(r)
		p := filepath.Join(dir, "r.json")
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if _, err := registry.LoadSigned(write(r), adminPub); err == nil {
		t.Fatal("an unsigned registry loaded")
	}
	r.Sig = sign.Sign(admin, "registry", r.Body())
	if _, err := registry.LoadSigned(write(r), adminPub); err != nil {
		t.Fatalf("the signed registry was refused: %v", err)
	}
	if _, err := registry.LoadSigned(write(r), other); err == nil {
		t.Fatal("loaded under a different pinned administrator")
	}
	r.Agents["evil"] = pub() // an edit after signing
	if _, err := registry.LoadSigned(write(r), adminPub); err == nil {
		t.Fatal("an edited registry loaded")
	}
	delete(r.Agents, "evil")
	r.Trusted = []string{"vendor"} // trusting a domain is an edit like any other
	if _, err := registry.LoadSigned(write(r), adminPub); err == nil {
		t.Fatal("a registry with an unsigned trusted domain loaded")
	}
	r.Trusted = nil
	mallory, _ := key() // swapping in a new administrator who signs it themselves
	r.Admin = sign.Public(mallory)
	r.Sig = sign.Sign(mallory, "registry", r.Body())
	if _, err := registry.LoadSigned(write(r), adminPub); err == nil {
		t.Fatal("a registry re-signed by a new administrator loaded")
	}
}
