package policy

import (
	"errors"
	"fmt"

	"foresight/src/ap2"
	"foresight/src/contract"
	"foresight/src/evidence"
	"foresight/src/registry"
	"foresight/src/sign"
	"foresight/src/state"
)

// Recent is an action that a sequence rule may refer to.
type Recent struct {
	ID   string            `json:"id" bson:"_id"`
	Tool string            `json:"tool" bson:"tool"`
	Args map[string]string `json:"args" bson:"args"`
	At   int64             `json:"at" bson:"at"` // Unix seconds
}

// Suspended is the field name on a suspension denial, so suspensions do not count towards themselves.
const Suspended = "suspended"

// Halted is the field name on a denial made while payments are stopped. The agent did nothing wrong, so
// these do not count towards its suspension either; otherwise lifting a stop would leave it suspended.
const Halted = "stopped"

// mandate checks the signature chain and returns the root mandate's id. A delegated mandate is signed
// by its parent's agent and must narrow the parent; the root is signed by a principal.
func mandate(reg *registry.Registry, c contract.Contract, chain []contract.Contract) (string, error) {
	cur := c
	for i := 0; ; i++ {
		if cur.Parent == "" && cur.AP2 != "" { // an AP2 mandate: valid only if it derives to exactly this contract
			if err := ap2.Matches(reg, cur); err != nil {
				return "", err
			}
			return cur.ID, nil
		}
		if cur.Parent == "" {
			if !sign.Verify(reg.Principals[cur.Principal], "mandate", cur.Body(), cur.Sig) {
				return "", errors.New("mandate signature is invalid")
			}
			return cur.ID, nil
		}
		if i >= len(chain) || i >= contract.MaxDepth {
			return "", errors.New("delegation chain is missing or too deep")
		}
		p := chain[i]
		if p.ID != cur.Parent {
			return "", errors.New("delegation chain is out of order")
		}
		if err := cur.Within(p); err != nil {
			return "", err
		}
		if !sign.Verify(reg.Agents[p.Agent], "delegate", cur.Body(), cur.Sig) {
			return "", errors.New("delegation signature is invalid")
		}
		cur = p
	}
}

// strictest applies thresholds and sequence rules. It only ever adds approvals, delay or a denial.
func strictest(reg *registry.Registry, r *Ruling, tool state.Tool, f Facts, at map[string]int64, now int64) {
	a := r.Action
	_, amount := tool.Escrow(a.Args)
	fresh := int64(-1) // age of the youngest trusted record this action relies on
	for n, fl := range f.Contract.Fields {
		if fl.Rule != contract.Anchor {
			continue
		}
		if t, ok := at[n+"/"+a.Args[fl.AnchorKey]]; ok && (fresh < 0 || now-t < fresh) {
			fresh = max(now-t, 0)
		}
	}
	raise := func(approvals, cool int, why string) {
		if approvals > r.Approvals || cool > r.CoolSecs {
			r.Why = append(r.Why, why)
		}
		r.Approvals, r.CoolSecs = max(r.Approvals, approvals), max(r.CoolSecs, cool)
	}
	for i, t := range reg.Thresholds {
		if t.Class != string(tool.Class) || amount < t.Above || (t.FreshSecs > 0 && (fresh < 0 || fresh >= t.FreshSecs)) {
			continue
		}
		raise(t.Approvals, t.CoolSecs, fmt.Sprintf("threshold %d (%s)", i, t.Class))
	}
	for i, q := range reg.Sequences {
		v := a.Args[q.Same]
		if q.Then != a.Tool || v == "" {
			continue
		}
		for _, x := range f.Recent {
			if x.ID == r.ActionID || x.Tool != q.After || x.Args[q.Same] != v || x.At < now-q.WithinSecs {
				continue
			}
			why := fmt.Sprintf("sequence %d: %s on %s %s within %ds", i, q.After, q.Same, v, q.WithinSecs)
			if q.Deny {
				r.Decision.Verdict = evidence.Deny
				r.Decision.Fields = append(r.Decision.Fields, evidence.FieldResult{Field: "sequence", Verdict: evidence.Deny, Reason: why})
			} else {
				raise(q.Approvals, 0, why)
			}
			break
		}
	}
}
