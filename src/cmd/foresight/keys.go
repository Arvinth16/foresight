package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"foresight/src/approve"
	"foresight/src/contract"
	"foresight/src/engine"
	"foresight/src/evidence"
	"foresight/src/policy"
	"foresight/src/registry"
	"foresight/src/sandbox"
	"foresight/src/sign"
)

// makeKeys writes one private seed per identity (mode 0600) and the public registry.
func makeKeys(dir string) error {
	if _, err := os.Stat(filepath.Join(dir, "registry.json")); err == nil {
		return errors.New("already set up")
	}
	if err := os.MkdirAll(filepath.Join(dir, "seeds"), 0o700); err != nil {
		return err
	}
	mk := func(n string) (sign.Key, error) {
		b := make([]byte, 32)
		rand.Read(b)
		k, err := sign.Seed(hex.EncodeToString(b))
		if err != nil {
			return nil, err
		}
		return sign.Public(k), os.WriteFile(filepath.Join(dir, "seeds", n), []byte(hex.EncodeToString(b)), 0o600)
	}
	r := registry.Registry{Principals: map[string]sign.Key{}, Agents: map[string]sign.Key{}, Sources: map[string]registry.Source{},
		Limits: registry.Limits{AgentDay: 100_000_000, AccountDay: 100_000_000, TotalDay: 500_000_000, CountDay: 100_000, HighAmount: 1_000_000},
		RPID:   "localhost", Origins: []string{"http://localhost:8090"}, // kind_up adds https://localhost:8090 with CONSOLE_TLS=1
		// A recently changed trusted account, or a large payment, needs two people; paying a payee soon after
		// its details changed needs two people; five refusals in an hour suspend an agent for that hour.
		Thresholds: []registry.Threshold{{Class: "money", FreshSecs: 7 * 24 * 3600, Approvals: 2, CoolSecs: 3600}, {Class: "money", Above: 500_000, Approvals: 2}},
		Sequences:  []registry.Sequence{{After: "update_payee", Then: "pay_invoice", Same: "payee_id", WithinSecs: 3 * 24 * 3600, Approvals: 2}},
		Suspend:    registry.Suspend{Denials: 5, WindowSecs: 3600}}
	var errs []error
	get := func(n string) sign.Key { k, err := mk(n); errs = append(errs, err); return k }
	r.Admin, r.Policy, r.Executor, r.Sealer = get("admin"), get("policy"), get("executor"), get("sealer")
	r.Principals["treasury"] = get("treasury")
	r.Agents["bot"] = get("bot")
	for s, d := range map[string]string{"po": "buyer", "vendor": "vendor", "bankcheck": "bank"} {
		r.Sources[s] = registry.Source{Key: get(s), Domains: []string{d}}
	}
	if err := errors.Join(append(errs, r.Validate())...); err != nil {
		return err
	}
	pub, _ := r.Admin.MarshalText()
	if err := os.WriteFile(filepath.Join(dir, "admin.pub"), pub, 0o644); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(r, "", " ")
	if err := os.WriteFile(filepath.Join(dir, "registry.json"), b, 0o644); err != nil {
		return err
	}
	return signRegistry(filepath.Join(dir, "seeds", "admin"), filepath.Join(dir, "registry.json"))
}

// signRegistry signs the whole registry with the administrator's seed. Every edit must be signed again.
func signRegistry(seedFile, regFile string) error {
	b, err := os.ReadFile(seedFile)
	if err != nil {
		return err
	}
	k, err := sign.Seed(strings.TrimSpace(string(b)))
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(regFile)
	if err != nil {
		return err
	}
	var r registry.Registry
	if err := json.Unmarshal(raw, &r); err != nil {
		return err
	}
	if !bytes.Equal(sign.Public(k), r.Admin) {
		return errors.New("that seed is not the registry's administrator")
	}
	if err := r.Validate(); err != nil {
		return err
	}
	r.Sig = sign.Sign(k, "registry", r.Body())
	out, _ := json.MarshalIndent(r, "", " ")
	return os.WriteFile(regFile, out, 0o644)
}

func signFile(kind, seedFile string, in []byte) error {
	b, err := os.ReadFile(seedFile)
	if err != nil {
		return err
	}
	k, err := sign.Seed(strings.TrimSpace(string(b)))
	if err != nil {
		return err
	}
	var out any
	switch kind {
	case "mandate":
		var v contract.Contract
		err = json.Unmarshal(in, &v)
		v.Sig = sign.Sign(k, kind, v.Body())
		out = v
	case "evidence":
		var v evidence.Attestation
		err = json.Unmarshal(in, &v)
		v.Sig = sign.Sign(k, kind, v.Body())
		out = v
	case "anchor":
		var v evidence.Anchor
		err = json.Unmarshal(in, &v)
		v.Sig = sign.Sign(k, kind, v.Body())
		out = v
	case "passkey":
		var v approve.Passkey
		err = json.Unmarshal(in, &v)
		v.Sig = sign.Sign(k, kind, v.Body())
		out = v
	case "deposit":
		var v engine.Deposit
		err = json.Unmarshal(in, &v)
		v.Sig = sign.Sign(k, kind, v.Body())
		out = v
	case "record":
		var v engine.RecordPut
		err = json.Unmarshal(in, &v)
		v.Sig = sign.Sign(k, kind, v.Body())
		out = v
	case "resume":
		var v policy.Switch
		err = json.Unmarshal(in, &v)
		v.Sig = sign.Sign(k, kind, v.Body())
		out = v
	default:
		return fmt.Errorf("unknown kind %q", kind)
	}
	if err != nil {
		return err
	}
	return show(out)
}

// pinGuest signs the embedded sandbox tool's hash with the administrator's seed and records it.
func pinGuest(seedFile, regFile string) error {
	b, err := os.ReadFile(seedFile)
	if err != nil {
		return err
	}
	k, err := sign.Seed(strings.TrimSpace(string(b)))
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(regFile)
	if err != nil {
		return err
	}
	var r registry.Registry
	if err := json.Unmarshal(raw, &r); err != nil {
		return err
	}
	if !bytes.Equal(sign.Public(k), r.Admin) {
		return errors.New("that seed is not the registry's administrator")
	}
	d := sandbox.Digest()
	r.Guest = registry.Guest{SHA256: d, Sig: sign.Sign(k, "guest", registry.GuestPin{SHA256: d})}
	out, _ := json.MarshalIndent(r, "", " ")
	fmt.Println("pinned sandbox tool", d)
	if err := os.WriteFile(regFile, out, 0o644); err != nil {
		return err
	}
	return signRegistry(seedFile, regFile) // the pin changed the registry, so it is signed again
}
