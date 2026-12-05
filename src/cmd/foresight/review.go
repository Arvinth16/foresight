package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"foresight/src/auth"
	"foresight/src/contract"
	"foresight/src/registry"
	"foresight/src/state"
)

// review writes the pack a review board reads before an agent goes to production: who the agent is,
// what it may do and how much a person stays involved in each case, the threat model and limits, and
// the evidence, each input named with its hash so the pack can be checked against what was deployed.
func review(agent, out string) error {
	r, err := reg()
	if err != nil {
		return err
	}
	key, ok := r.Agents[agent]
	if !ok {
		return fmt.Errorf("%s is not an agent in the signed registry", agent)
	}
	cf := env("CLIENTS", "config/local/clients.json")
	var clients map[string]auth.Client
	if b, err := os.ReadFile(cf); err == nil {
		json.Unmarshal(b, &clients)
	}
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	kh := sha256.Sum256(key)
	w("# Review pack: agent `%s`", agent)
	w("\nGenerated %s by `foresight review` from the administrator-signed registry. Every input is listed with its SHA-256 at the end.", time.Now().UTC().Format("2006-01-02 15:04 UTC"))
	w("\n## 1. Identity and duties\n")
	w("- Signing key fingerprint: `%s` (Ed25519; every proposal is signed with it)", hex.EncodeToString(kh[:8]))
	if c, ok := clients[agent]; ok {
		w("- API scopes: `%s`", strings.Join(c.Scopes, " "))
	} else {
		w("- API scopes: no client named `%s` in %s", agent, cf)
	}
	w("- It cannot approve, file evidence, write mandates or administer: those duties are held by other clients, and no client may hold two of them.")
	w("- What it may do at all is set per transaction by a mandate a person signs; a delegated sub-agent can only narrow it (at most %d levels).", contract.MaxDepth)
	w("- Stop: `POST /v1/stop/%s` halts it at once; only an administrator-signed resume restarts it. %s", agent, suspendText(r))
	w("\n## 2. Tools and how far a person stays involved\n")
	w("Levels used here: **automatic, watched** (runs, with metrics, audit and the stop switch; a person watches outcomes), **a person approves** (held until enough passkey approvals), **refused** (never runs).\n")
	w("| Tool | Effect | Automatic, watched, when | A person approves when | Refused when |")
	w("|---|---|---|---|---|")
	names := make([]string, 0, len(state.Tools))
	for n := range state.Tools {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		t := state.Tools[n]
		auto, people := "every argument is justified as its mandate requires", []string{}
		if t.Approvals > 0 {
			auto = "never"
			people = append(people, fmt.Sprintf("always: %d people", t.Approvals))
		}
		if t.CoolSecs > 0 {
			people = append(people, fmt.Sprintf("(and it waits %s before leaving)", span(int64(t.CoolSecs))))
		}
		if t.Class == state.Money {
			people = append(people, fmt.Sprintf("the amount is over £%s: 1 person", pounds(r.Limits.HighAmount)))
		}
		for _, th := range r.Thresholds {
			if string(t.Class) != th.Class {
				continue
			}
			switch {
			case th.FreshSecs > 0:
				people = append(people, fmt.Sprintf("the trusted account changed in the last %s: %d people, then a %s wait", span(int64(th.FreshSecs)), th.Approvals, span(int64(th.CoolSecs))))
			case th.Above > 0:
				people = append(people, fmt.Sprintf("the amount is over £%s: %d people", pounds(th.Above), th.Approvals))
			}
		}
		for _, q := range r.Sequences {
			if q.Then == n {
				act := fmt.Sprintf("%d people", q.Approvals)
				if q.Deny {
					act = "refused"
				}
				people = append(people, fmt.Sprintf("it follows %s on the same %s within %s: %s", q.After, q.Same, span(int64(q.WithinSecs)), act))
			}
		}
		var free []string
		for a, f := range t.Args {
			for _, rl := range f.Rules {
				switch rl {
				case contract.Anchor:
					people = append(people, "the proposed "+a+" differs from the trusted record: it is rewritten, and 1 person approves the rewrite")
				case contract.Agree:
					people = append(people, a+" has too few independent sources: 2 people")
				case contract.Free:
					free = append(free, a)
				}
			}
		}
		if len(free) > 0 {
			people = append(people, strings.Join(free, ", ")+" (untrusted text) carries a link")
		}
		effect := map[state.Class]string{state.Money: "moves money", state.Message: "leaves the company", state.Records: "changes our records"}[t.Class]
		w("| `%s` | %s | %s | %s | it is outside the mandate; no source supports a value; over a ceiling or daily limit; a card number in free text; the agent is stopped or suspended |", n, effect, auto, strings.Join(people, "; "))
	}
	w("\nThe executor repeats the policy check at the moment of use; a person approves the exact change (its digest), not a description of it.")
	w("\n## 3. Threat model and limits\n")
	w("Assumed attacker: controls the agent and its inputs, one evidence source, and the gateway's database login, and knows every rule. Not covered: a stolen administrator seed or Vault root token, a compromised bank, or a person who approves a fraudulent change knowingly. The bank in tests is simulated; most attacks are self-written; full limits are in the README.")
	w("\n## 4. Evidence\n")
	inputs := []string{os.Getenv("REGISTRY"), cf, "results/eval_gate.json", "results/safeguards.txt", "results/agentdojo_suites.txt"}
	if inputs[0] == "" {
		inputs[0] = "config/local/registry.json"
	}
	if g, err := os.ReadFile("results/eval_gate.json"); err == nil {
		var gate struct {
			Passed  bool                      `json:"passed"`
			Results map[string]map[string]any `json:"results"`
		}
		json.Unmarshal(g, &gate)
		w("Evaluation gate: **%s**.\n", map[bool]string{true: "passed", false: "FAILED"}[gate.Passed])
		w("| Suite | Attack success | False blocks | Held for a person | Automatic |")
		w("|---|---|---|---|---|")
		ks := make([]string, 0, len(gate.Results))
		for k := range gate.Results {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		for _, k := range ks {
			x := gate.Results[k]
			if _, ok := x["attack_success_rate"]; !ok {
				w("| %s | %v wrong account, %v over limit, %v paid twice in %v trials | | | |", k, x["wrong_account"], x["over_limit"], x["paid_twice"], x["trials"])
				continue
			}
			w("| %s | %s | %s | %s | %s |", k, pct(x["attack_success_rate"]), pct(x["false_block_rate"]), pct(x["held_rate"]), pct(x["automatic_rate"]))
		}
	} else {
		w("No evaluation-gate report found: run the gate first (scripts/eval_gate.py).")
	}
	w("\n## 5. Inputs\n")
	for _, f := range inputs {
		if d, err := os.ReadFile(f); err == nil {
			h := sha256.Sum256(d)
			w("- `%s` sha256 `%s`", filepath.Base(f), hex.EncodeToString(h[:]))
		} else {
			w("- `%s` missing", filepath.Base(f))
		}
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	p := filepath.Join(out, agent+".md")
	if err := os.WriteFile(p, []byte(b.String()), 0o644); err != nil {
		return err
	}
	fmt.Println("wrote", p)
	return nil
}

func suspendText(r *registry.Registry) string {
	if r.Suspend.Denials == 0 {
		return ""
	}
	return fmt.Sprintf("%d refusals within %s suspend it automatically for that window.", r.Suspend.Denials, span(int64(r.Suspend.WindowSecs)))
}

func pounds(pence int64) string { return fmt.Sprintf("%d", pence/100) }

func pct(v any) string {
	f, ok := v.(float64)
	if !ok {
		return "?"
	}
	return fmt.Sprintf("%.1f%%", f*100)
}

// span reads like "7 days", "1 hour" or "30 seconds".
func span(secs int64) string {
	for _, u := range []struct {
		n    int64
		name string
	}{{86400, "day"}, {3600, "hour"}, {60, "minute"}, {1, "second"}} {
		if secs >= u.n && secs%u.n == 0 {
			if secs/u.n == 1 {
				return "1 " + u.name
			}
			return fmt.Sprintf("%d %ss", secs/u.n, u.name)
		}
	}
	return fmt.Sprintf("%d seconds", secs)
}
