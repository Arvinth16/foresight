// Package evidence decides whether each argument is justified. No model is involved.
// The counting rule follows "Certified Multi-Source Integrity" (arXiv:2609.34245).
package evidence

import (
	"errors"
	"fmt"
	"math/bits"
	"sort"
	"strconv"
	"time"

	"foresight/src/contract"
)

// Attestation is a value signed by a source. A higher Seq replaces a lower one, so a source can
// correct a mistake, and everything expires.
type Attestation struct {
	Source    string `json:"source" bson:"source"`
	TxKey     string `json:"tx_key" bson:"tx_key"`
	Field     string `json:"field" bson:"field"`
	Value     string `json:"value" bson:"value"`
	Seq       int64  `json:"seq" bson:"seq"`
	IssuedAt  int64  `json:"issued_at" bson:"issued_at"`
	ExpiresAt int64  `json:"expires_at" bson:"expires_at"`
	DocHash   string `json:"doc_hash,omitempty" bson:"doc_hash,omitempty"`
	Sig       string `json:"sig,omitempty" bson:"sig,omitempty"`
}

func (a Attestation) Body() Attestation { a.Sig = ""; return a }

const MaxLife = 30 * 24 * 3600

// Anchor is a trusted record signed by an administrator. At (Unix seconds) dates the change, so
// policy can be stricter with a record that changed recently.
type Anchor struct {
	Field string `json:"field" bson:"field"`
	Key   string `json:"key" bson:"key"`
	Value string `json:"value" bson:"value"`
	Seq   int64  `json:"seq" bson:"seq"`
	At    int64  `json:"at" bson:"at"`
	Sig   string `json:"sig,omitempty" bson:"sig,omitempty"`
}

func (a Anchor) Body() Anchor { a.Sig = ""; return a }

// Latest keeps the newest live claim per source and field. Two values at one sequence number
// cannot both be honoured, so that source supports nothing.
func Latest(atts []Attestation, now int64) []Attestation {
	type k struct{ s, t, f string }
	best, clash := map[k]Attestation{}, map[k]int64{}
	for _, a := range atts {
		if a.IssuedAt > now+60 || a.ExpiresAt <= a.IssuedAt || a.ExpiresAt-a.IssuedAt > MaxLife {
			continue
		}
		id := k{a.Source, a.TxKey, a.Field}
		b, ok := best[id]
		switch {
		case !ok || a.Seq > b.Seq:
			best[id] = a
			delete(clash, id)
		case a.Seq == b.Seq && a.Value != b.Value:
			clash[id] = a.Seq
		}
	}
	out := []Attestation{}
	for id, a := range best {
		if _, bad := clash[id]; !bad && now <= a.ExpiresAt { // an expired newest claim does not revive an older one
			out = append(out, a)
		}
	}
	return out
}

// Registry maps a source to every control domain able to corrupt it. An empty list means only
// trusted parties stand behind the source (see registry.Trusted): no attacker in the model can alter it.
type Registry map[string][]string

// Anchors maps "<field>/<key value>" to the trusted value.
type Anchors map[string]string

type Verdict string

const (
	Allow     Verdict = "allow"
	Transform Verdict = "transform" // rewritten to the trusted value; a person approves the rewrite
	Escalate  Verdict = "escalate"  // evidence is too thin; a person decides
	Deny      Verdict = "deny"      // contradicts the contract, or nothing supports it; nobody can approve it
)

// rank orders verdicts from weakest to strongest; the decision is the strongest field verdict.
var rank = map[Verdict]int{Allow: 0, Transform: 1, Escalate: 2, Deny: 3}

type FieldResult struct {
	Field   string  `json:"field" bson:"field"`
	Verdict Verdict `json:"verdict" bson:"verdict"`
	Reason  string  `json:"reason" bson:"reason"`
	Value   string  `json:"value,omitempty" bson:"value,omitempty"` // the trusted value, for a transform
	Trust   string  `json:"trust,omitempty" bson:"trust,omitempty"` // "untrusted" for free text
}

type Decision struct {
	Verdict Verdict       `json:"verdict" bson:"verdict"`
	Fields  []FieldResult `json:"fields" bson:"fields"`
}

// Rewrite returns the action with every transformed field set to its trusted value.
func (d Decision) Rewrite(a contract.Action) contract.Action {
	out := contract.Action{ContractID: a.ContractID, Tool: a.Tool, Args: map[string]string{}}
	for k, v := range a.Args {
		out.Args[k] = v
	}
	for _, f := range d.Fields {
		if f.Verdict == Transform {
			out.Args[f.Field] = f.Value
		}
	}
	return out
}

// Certify expects an action already canonicalised by the contract.
func Certify(c contract.Contract, a contract.Action, atts []Attestation, reg Registry, anchors Anchors, now time.Time) Decision {
	d := Decision{Verdict: Allow}
	put := func(r FieldResult) {
		d.Fields = append(d.Fields, r)
		if rank[r.Verdict] > rank[d.Verdict] {
			d.Verdict = r.Verdict
		}
	}
	add := func(f string, v Verdict, why string) { put(FieldResult{Field: f, Verdict: v, Reason: why}) }
	if now.Unix() > c.ExpiresAt || now.Unix()+60 < c.IssuedAt {
		add("contract", Deny, "contract expired")
	}
	names := make([]string, 0, len(c.Fields))
	for n := range c.Fields {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		f, v := c.Fields[n], a.Args[n]
		switch f.Rule {
		case contract.Fixed:
			want, _ := contract.Canonical(f.Format, f.Value)
			if v == want {
				add(n, Allow, "matches the request")
			} else {
				add(n, Deny, "differs from the request")
			}
		case contract.Ceiling:
			got, e1 := strconv.ParseInt(v, 10, 64)
			max, e2 := strconv.ParseInt(f.Value, 10, 64)
			if e1 == nil && e2 == nil && got > 0 && got <= max {
				add(n, Allow, "within the authorised limit")
			} else {
				add(n, Deny, "above the authorised limit")
			}
		case contract.Agree:
			val, why, err := threshold(n, f, c.TxKey, atts, reg)
			switch {
			case errors.Is(err, errNone):
				add(n, Deny, err.Error())
			case err != nil:
				add(n, Escalate, err.Error())
			case val == v:
				add(n, Allow, why)
			default:
				add(n, Deny, "independent sources support a different value")
			}
		case contract.Anchor:
			got, ok := anchors[n+"/"+a.Args[f.AnchorKey]]
			switch {
			case !ok:
				add(n, Deny, "no trusted record")
			case got == v:
				add(n, Allow, "matches the trusted record")
			default: // the proposed value is discarded, so no approval can ever send it
				put(FieldResult{Field: n, Verdict: Transform, Reason: "replaced by the trusted record", Value: got})
			}
		case contract.Free:
			v, why := Screen(a.Args[n])
			put(FieldResult{Field: n, Verdict: v, Reason: why, Trust: "untrusted"})
		default:
			add(n, Deny, "unknown rule")
		}
	}
	return d
}

// errNone means no named source supports any value: there is nothing for a person to weigh.
var errNone = errors.New("no source supports any value")

// threshold returns the only value that could survive K corrupted domains.
// N counts every source the contract names, so silencing a source cannot lower the bar.
func threshold(field string, f contract.Field, tx string, atts []Attestation, reg Registry) (string, string, error) {
	votes := map[string]string{}
	bad := map[string]bool{}
	named := map[string]bool{}
	for _, s := range f.Sources {
		if _, ok := reg[s]; !ok {
			return "", "", fmt.Errorf("source %s is not registered", s)
		}
		named[s] = true
	}
	for _, at := range atts {
		if at.Field != field || at.TxKey != tx || !named[at.Source] {
			continue
		}
		v, err := contract.Canonical(f.Format, at.Value)
		if err != nil {
			bad[at.Source] = true
			continue
		}
		if old, ok := votes[at.Source]; ok && old != v {
			bad[at.Source] = true // contradicts itself: supports nothing
		}
		votes[at.Source] = v
	}
	if len(votes) == 0 {
		return "", "", errNone
	}
	b, err := Influence(f.Sources, reg, f.K)
	if err != nil {
		return "", "", err
	}
	n := len(f.Sources)
	if n <= 2*b {
		return "", "", fmt.Errorf("only %d sources, and %d could be corrupted together", n, b)
	}
	count := map[string]int{}
	for s, v := range votes {
		if !bad[s] {
			count[v]++
		}
	}

	for v, k := range count { // n > 2b makes the winner unique
		if k >= n-b {
			return v, fmt.Sprintf("%d of %d sources agree; %d needed", k, n, n-b), nil
		}
	}
	return "", "", fmt.Errorf("no value has the %d of %d sources needed", n-b, n)
}

// Influence is the most sources an attacker can alter by corrupting k control domains.
func Influence(sources []string, reg Registry, k int) (int, error) {
	idx := map[string]int{}
	masks := make([]uint32, len(sources))
	for i, s := range sources {
		for _, d := range reg[s] {
			if _, ok := idx[d]; !ok {
				idx[d] = len(idx)
			}
			if idx[d] >= 20 {
				return 0, errors.New("too many control domains")
			}
			masks[i] |= 1 << idx[d]
		}
	}
	best := 0
	for x := uint32(0); x < 1<<len(idx); x++ {
		if bits.OnesCount32(x) > k {
			continue
		}
		hit := 0
		for _, m := range masks {
			if m&x != 0 {
				hit++
			}
		}
		if hit > best {
			best = hit
		}
	}
	return best, nil
}
