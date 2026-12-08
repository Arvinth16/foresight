// Package registry is the read-only list of who may sign what. It is configuration, not data:
// no running service can change it.
package registry

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"

	"foresight/src/sign"
)

type Source struct {
	Key     sign.Key `json:"key"`
	Domains []string `json:"domains"` // everything able to corrupt it
}

type Limits struct {
	AgentDay   int64 `json:"agent_day"`   // pence an agent may send per day
	AccountDay int64 `json:"account_day"` // pence one account may receive per day
	TotalDay   int64 `json:"total_day"`
	CountDay   int64 `json:"count_day"`   // payments per agent and per account per day
	HighAmount int64 `json:"high_amount"` // above this a person must approve
}

// Threshold raises the approvals or delay for one class of effect on one kind of resource.
// Every matching row applies, and the strictest wins.
type Threshold struct {
	Class     string `json:"class"`      // record, message or money
	Above     int64  `json:"above"`      // amount in pence; 0 matches any amount
	FreshSecs int64  `json:"fresh_secs"` // if set, matches only when a trusted record changed this recently
	Approvals int    `json:"approvals"`
	CoolSecs  int    `json:"cool_secs"`
}

// Sequence makes one tool stricter soon after another touched the same thing, by any agent.
type Sequence struct {
	After      string `json:"after"`
	Then       string `json:"then"`
	Same       string `json:"same"` // argument both tools share, e.g. payee_id
	WithinSecs int64  `json:"within_secs"`
	Approvals  int    `json:"approvals"`
	Deny       bool   `json:"deny"`
}

// Suspend refuses an agent while it has this many denials inside the window. 0 turns it off.
type Suspend struct {
	Denials    int   `json:"denials"`
	WindowSecs int64 `json:"window_secs"`
}

// Guest pins the sandbox's WebAssembly tool: its hash, signed by the administrator.
type Guest struct {
	SHA256 string `json:"sha256"`
	Sig    string `json:"sig"`
}

var domainRE = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)

// GuestPin is what the administrator signs.
type GuestPin struct {
	SHA256 string `json:"sha256"`
}

// JWK is an elliptic-curve public key as RFC 7517 writes it.
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type Registry struct {
	Principals map[string]sign.Key `json:"principals"`
	Agents     map[string]sign.Key `json:"agents"`
	Sources    map[string]Source   `json:"sources"`
	Admin      sign.Key            `json:"admin"`
	Policy     sign.Key            `json:"policy"`
	Executor   sign.Key            `json:"executor"`
	Sealer     sign.Key            `json:"sealer"`
	Limits     Limits              `json:"limits"`
	RPID       string              `json:"rp_id"`
	Origins    []string            `json:"origins"`
	Thresholds []Threshold         `json:"thresholds,omitempty"`
	Sequences  []Sequence          `json:"sequences,omitempty"`
	Suspend    Suspend             `json:"suspend"`
	Guest      Guest               `json:"guest"`
	// Trusted lists control domains the threat model already trusts: the bank that executes payments
	// can misdirect money anyway, so a value only it signed adds no party to trust. Admin-signed with the rest.
	Trusted []string `json:"trusted,omitempty"`
	// AP2Issuers are principals who sign AP2 open Payment Mandates (Google's Agent Payments Protocol)
	// instead of Foresight mandates, by the P-256 key they sign with. AP2Agents binds each agent to the
	// RFC 7638 thumbprints of the keys AP2 mandates may name in "cnf".
	AP2Issuers map[string]JWK      `json:"ap2_issuers,omitempty"`
	AP2Agents  map[string][]string `json:"ap2_agents,omitempty"`
	// Sig is the administrator's signature over everything above (kind "registry").
	Sig string `json:"sig,omitempty"`
}

// CheckGuest refuses a sandbox tool the administrator did not sign.
func (r *Registry) CheckGuest(wasm []byte) error {
	h := sha256.Sum256(wasm)
	got := hex.EncodeToString(h[:])
	if got != r.Guest.SHA256 || !sign.Verify(r.Admin, "guest", GuestPin{got}, r.Guest.Sig) {
		return fmt.Errorf("sandbox tool %s is not the one the administrator signed", got[:12])
	}
	return nil
}

var classes = map[string]bool{"record": true, "message": true, "money": true}

// Body is what the administrator signs.
func (r Registry) Body() Registry { r.Sig = ""; return r }

// LoadSigned loads a registry only if the administrator whose public key is pinned outside it signed it.
// Without the pin, whoever could edit the file could also replace the administrator's key inside it.
func LoadSigned(path string, admin sign.Key) (*Registry, error) {
	r, err := Load(path)
	if err != nil {
		return nil, err
	}
	if !admin.Equal(r.Admin) {
		return nil, errors.New("the registry names a different administrator from the pinned key")
	}
	if !sign.Verify(admin, "registry", r.Body(), r.Sig) {
		return nil, errors.New("the registry is not signed by the administrator")
	}
	return r, nil
}

func Load(path string) (*Registry, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var r Registry
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	return &r, r.Validate()
}

func (r *Registry) Validate() error {
	seen := map[string]string{}
	use := func(who string, k sign.Key) error {
		if len(k) == 0 {
			return fmt.Errorf("%s has no key", who)
		}
		if o := seen[string(k)]; o != "" {
			return fmt.Errorf("%s and %s share a key", who, o)
		}
		seen[string(k)] = who
		return nil
	}
	var errs []error
	for n, k := range map[string]sign.Key{"admin": r.Admin, "policy": r.Policy, "executor": r.Executor, "sealer": r.Sealer} {
		errs = append(errs, use(n, k))
	}
	for n, k := range r.Principals {
		errs = append(errs, use("principal "+n, k))
	}
	for n, k := range r.Agents {
		errs = append(errs, use("agent "+n, k))
	}
	for n, s := range r.Sources {
		errs = append(errs, use("source "+n, s.Key))
		if len(s.Domains) == 0 {
			errs = append(errs, fmt.Errorf("source %s has no control domains", n))
		}
	}
	tseen := map[string]bool{}
	for _, d := range r.Trusted {
		if !domainRE.MatchString(d) || tseen[d] {
			errs = append(errs, fmt.Errorf("trusted domain %q is invalid or repeated", d))
		}
		tseen[d] = true
	}
	l := r.Limits
	if l.AgentDay <= 0 || l.AccountDay <= 0 || l.TotalDay <= 0 || l.CountDay <= 0 || l.HighAmount <= 0 {
		errs = append(errs, errors.New("every limit must be positive"))
	}
	for i, t := range r.Thresholds {
		if !classes[t.Class] || t.Above < 0 || t.FreshSecs < 0 || t.Approvals < 0 || t.Approvals > 3 || t.CoolSecs < 0 {
			errs = append(errs, fmt.Errorf("threshold %d is invalid", i))
		}
	}
	for i, q := range r.Sequences {
		if q.After == "" || q.Then == "" || q.Same == "" || q.WithinSecs <= 0 || q.WithinSecs > 30*24*3600 || q.Approvals < 0 || q.Approvals > 3 || (!q.Deny && q.Approvals == 0) {
			errs = append(errs, fmt.Errorf("sequence %d is invalid", i))
		}
	}
	if r.Suspend.Denials < 0 || (r.Suspend.Denials > 0 && r.Suspend.WindowSecs <= 0) {
		errs = append(errs, errors.New("suspend needs a positive window"))
	}
	return errors.Join(errs...)
}
