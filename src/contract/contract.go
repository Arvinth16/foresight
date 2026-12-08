// Package contract fixes what an agent may do, from the trusted request alone,
// before any untrusted document is read.
package contract

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Rule says how one argument must be justified.
type Rule string

const (
	Fixed   Rule = "fixed"   // must equal the value in the request
	Agree   Rule = "agree"   // enough independent sources must support it
	Ceiling Rule = "ceiling" // amount within the authorised limit
	Anchor  Rule = "anchor"  // must match a trusted record; otherwise it is rewritten to it
	Free    Rule = "free"    // untrusted text, carried with an untrusted label and never used to decide
)

// MaxFree bounds untrusted text.
const MaxFree = 1000

// Format controls canonicalisation, so look-alike strings cannot differ silently.
type Format string

const (
	Text    Format = "text"
	Account Format = "account"
	Amount  Format = "amount" // whole minor units, e.g. pence
)

type Field struct {
	Rule    Rule     `json:"rule" bson:"rule"`
	Format  Format   `json:"format" bson:"format"`
	Value   string   `json:"value,omitempty" bson:"value,omitempty"`
	Sources []string `json:"sources,omitempty" bson:"sources,omitempty"`
	K       int      `json:"k,omitempty" bson:"k,omitempty"` // corrupted control domains tolerated
	// AnchorKey names the argument whose value selects the trusted record.
	AnchorKey string `json:"anchor_key,omitempty" bson:"anchor_key,omitempty"`
}

// Contract is a mandate: signed by a principal, it authorises at most one effect.
type Contract struct {
	ID        string           `json:"id" bson:"_id"`
	Principal string           `json:"principal" bson:"principal"`
	Agent     string           `json:"agent" bson:"agent"`
	TxKey     string           `json:"tx_key" bson:"tx_key"`
	Tool      string           `json:"tool" bson:"tool"`
	Fields    map[string]Field `json:"fields" bson:"fields"`
	IssuedAt  int64            `json:"issued_at" bson:"issued_at"`
	ExpiresAt int64            `json:"expires_at" bson:"expires_at"`
	// Parent is set on a delegated mandate. It is then signed by the parent's agent, not a principal.
	Parent string `json:"parent,omitempty" bson:"parent,omitempty"`
	// AP2 is set when the mandate came from an AP2 open Payment Mandate (an SD-JWT signed by the
	// principal): the contract is derived from it (src/ap2) and checked by deriving it again, not by Sig.
	AP2 string `json:"ap2,omitempty" bson:"ap2,omitempty"`
	Sig string `json:"sig,omitempty" bson:"sig,omitempty"`
}

// Body is what the principal signs.
func (c Contract) Body() Contract { c.Sig = ""; return c }

// MaxLife stops a forgotten mandate from staying usable.
const MaxLife = 7 * 24 * 3600

var (
	idRE      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	accountRE = regexp.MustCompile(`^[A-Z0-9]{6,34}$`)
)

func ValidID(s string) bool { return idRE.MatchString(s) }

func (c Contract) Validate() error {
	for n, v := range map[string]string{"id": c.ID, "principal": c.Principal, "agent": c.Agent, "tx_key": c.TxKey, "tool": c.Tool} {
		if !ValidID(v) {
			return fmt.Errorf("contract %s is invalid", n)
		}
	}
	if c.Parent != "" && (!ValidID(c.Parent) || c.Parent == c.ID) {
		return errors.New("contract parent is invalid")
	}
	if len(c.Fields) == 0 || len(c.Fields) > 32 {
		return errors.New("contract needs 1 to 32 fields")
	}
	if c.IssuedAt <= 0 || c.ExpiresAt <= c.IssuedAt || c.ExpiresAt-c.IssuedAt > MaxLife {
		return errors.New("contract must expire within 7 days of issue")
	}
	for n, f := range c.Fields {
		if !ValidID(n) {
			return fmt.Errorf("field name %q is invalid", n)
		}
		if f.Format != Text && f.Format != Account && f.Format != Amount {
			return fmt.Errorf("field %s: unknown format", n)
		}
		switch f.Rule {
		case Fixed, Ceiling:
			if f.Rule == Ceiling && f.Format != Amount {
				return fmt.Errorf("field %s: ceiling needs an amount", n)
			}
			if _, err := Canonical(f.Format, f.Value); err != nil {
				return fmt.Errorf("field %s: %w", n, err)
			}
		case Agree:
			if f.K < 1 || len(f.Sources) == 0 || len(f.Sources) > 16 {
				return fmt.Errorf("field %s: agree needs k of at least 1 and 1 to 16 sources", n)
			}
			seen := map[string]bool{}
			for _, s := range f.Sources {
				if seen[s] || !ValidID(s) {
					return fmt.Errorf("field %s: duplicate or invalid source", n)
				}
				seen[s] = true
			}
		case Anchor:
			k, ok := c.Fields[f.AnchorKey]
			if !ok || (k.Rule != Fixed && k.Rule != Agree) {
				return fmt.Errorf("field %s: anchor_key must name a fixed or agreed field", n)
			}
		case Free:
			if f.Format != Text || f.Value != "" || len(f.Sources) > 0 {
				return fmt.Errorf("field %s: free needs text and nothing else", n)
			}
		default:
			return fmt.Errorf("field %s: unknown rule", n)
		}
	}
	return nil
}

// Canonical returns the only accepted spelling of a value.
func Canonical(f Format, s string) (string, error) {
	return canonical(f, s, 512)
}

func canonical(f Format, s string, max int) (string, error) {
	if len(s) > max {
		return "", errors.New("value too long")
	}
	for _, r := range s {
		if r < 0x20 || r > 0x7e { // rejects control characters and look-alike letters
			return "", errors.New("value contains a disallowed character")
		}
	}
	switch f {
	case Account:
		s = strings.ToUpper(strings.ReplaceAll(s, " ", ""))
		if !accountRE.MatchString(s) {
			return "", errors.New("not an account identifier")
		}
		return s, nil
	case Amount:
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || n <= 0 || strconv.FormatInt(n, 10) != s {
			return "", errors.New("not a positive whole amount in minor units")
		}
		return s, nil
	case Text:
		s = strings.Join(strings.Fields(s), " ")
		if s == "" {
			return "", errors.New("empty value")
		}
		return s, nil
	}
	return "", errors.New("unknown format")
}

// Action is what the agent asks for.
type Action struct {
	ContractID string            `json:"contract_id" bson:"contract_id"`
	Tool       string            `json:"tool" bson:"tool"`
	Args       map[string]string `json:"args" bson:"args"`
}

// Canonicalise checks shape against the contract and returns the normal form.
func (c Contract) Canonicalise(a Action) (Action, error) {
	if a.ContractID != c.ID || a.Tool != c.Tool {
		return a, errors.New("action is not the one the contract authorises")
	}
	if len(a.Args) != len(c.Fields) {
		return a, c.mismatch(a)
	}
	out := Action{a.ContractID, a.Tool, map[string]string{}}
	for n, f := range c.Fields {
		v, ok := a.Args[n]
		if !ok {
			return a, fmt.Errorf("argument %s is missing", n)
		}
		max := 512
		if f.Rule == Free {
			max = MaxFree
		}
		cv, err := canonical(f.Format, v, max)
		if err != nil {
			return a, fmt.Errorf("argument %s: %w", n, err)
		}
		out.Args[n] = cv
	}
	return out, nil
}

// Digest binds approvals to exact content. Map keys are sorted by encoding/json.
func (a Action) Digest() string {
	b, _ := json.Marshal(a)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// MaxDepth bounds delegation chains.
const MaxDepth = 3

// Within reports why child is not a narrowing of parent, or nil. A child may only remove authority:
// same principal, tool and transaction, a shorter life, and each field at least as strict.
func (child Contract) Within(parent Contract) error {
	switch {
	case child.Parent != parent.ID:
		return errors.New("delegation names another parent")
	case child.Principal != parent.Principal || child.Tool != parent.Tool || child.TxKey != parent.TxKey:
		return errors.New("delegation changes the principal, tool or transaction")
	case child.Agent == parent.Agent:
		return errors.New("an agent cannot delegate to itself")
	case child.IssuedAt < parent.IssuedAt || child.ExpiresAt > parent.ExpiresAt:
		return errors.New("delegation outlives its parent")
	case len(child.Fields) != len(parent.Fields):
		return errors.New("delegation changes the fields")
	}
	for n, p := range parent.Fields {
		c, ok := child.Fields[n]
		if !ok || c.Format != p.Format {
			return fmt.Errorf("delegation changes field %s", n)
		}
		if err := narrower(c, p); err != nil {
			return fmt.Errorf("field %s: %w", n, err)
		}
	}
	return nil
}

func narrower(c, p Field) error {
	same := func() bool {
		a, e1 := Canonical(c.Format, c.Value)
		b, e2 := Canonical(p.Format, p.Value)
		return e1 == nil && e2 == nil && a == b
	}
	switch p.Rule {
	case Fixed:
		if c.Rule == Fixed && same() {
			return nil
		}
	case Ceiling:
		cv, e1 := strconv.ParseInt(c.Value, 10, 64)
		pv, e2 := strconv.ParseInt(p.Value, 10, 64)
		if (c.Rule == Ceiling || c.Rule == Fixed) && e1 == nil && e2 == nil && cv > 0 && cv <= pv {
			return nil
		}
	case Agree:
		if c.Rule == Agree && c.K >= p.K && slices.Equal(sorted(c.Sources), sorted(p.Sources)) {
			return nil
		}
	case Anchor:
		if c.Rule == Anchor && c.AnchorKey == p.AnchorKey {
			return nil
		}
	case Free:
		if c.Rule == Free { // untrusted text never becomes a fixed, trusted value by delegation
			return nil
		}
	}
	return errors.New("delegation widens it")
}

func sorted(s []string) []string { s = slices.Clone(s); slices.Sort(s); return s }

// mismatch names the arguments the mandate does not cover and the ones it needs, so an honest agent can
// retry correctly. It names fields only, never values the agent was not given.
func (c Contract) mismatch(a Action) error {
	var extra, missing []string
	for n := range a.Args {
		if _, ok := c.Fields[n]; !ok {
			extra = append(extra, n)
		}
	}
	for n := range c.Fields {
		if _, ok := a.Args[n]; !ok {
			missing = append(missing, n)
		}
	}
	slices.Sort(extra)
	slices.Sort(missing)
	msg := "arguments do not match the contract"
	if len(extra) > 0 {
		msg += "; not allowed: " + strings.Join(extra, ", ")
	}
	if len(missing) > 0 {
		msg += "; required: " + strings.Join(missing, ", ")
	}
	return errors.New(msg)
}
