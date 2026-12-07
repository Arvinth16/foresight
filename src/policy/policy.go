// Package policy decides. It holds its own signing key, reads only signed facts, and cannot
// change records or send money.
package policy

import (
	"bytes"
	"context"
	"crypto"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"foresight/src/metrics"
	"foresight/src/telemetry"
	"go.opentelemetry.io/otel/attribute"
	"io"
	"net/http"
	"strconv"
	"time"

	"foresight/src/contract"
	"foresight/src/evidence"
	"foresight/src/registry"
	"foresight/src/sign"
	"foresight/src/state"
)

// Facts are read in one snapshot.
type Facts struct {
	Contract contract.Contract
	Chain    []contract.Contract // delegation parents, nearest first
	Revoked  bool                // this mandate or any parent
	Recent   []Recent            // actions that sequence rules name
	Denials  int                 // this agent's denials inside the suspension window
	Switches []Switch            // kill switch history
	Atts     []evidence.Attestation
	Anchors  []evidence.Anchor
	TxEpoch  int64
	Global   int64
}

// Switch is one entry in the append-only kill switch log. A resume carries an administrator's signature.
type Switch struct {
	Who    string `json:"who" bson:"who"`
	At     int64  `json:"at" bson:"at"` // Unix milliseconds
	Reason string `json:"reason,omitempty" bson:"reason,omitempty"`
	Sig    string `json:"sig,omitempty" bson:"sig,omitempty"`
}

func (s Switch) Body() Switch { s.Sig = ""; return s }

func (s Switch) Resumes(reg *registry.Registry) bool {
	return s.Reason == "" && s.At <= time.Now().UnixMilli()+1000 && sign.Verify(reg.Admin, "resume", s.Body(), s.Sig)
}

// Stopped gives the reason if any stop is newer than the last signed resume for the same target.
func Stopped(reg *registry.Registry, log []Switch) string {
	resumed := map[string]int64{}
	for _, s := range log {
		if s.Resumes(reg) && s.At > resumed[s.Who] {
			resumed[s.Who] = s.At
		}
	}
	for _, s := range log {
		if s.Sig == "" && s.At > resumed[s.Who] {
			return "stopped: " + s.Reason
		}
	}
	return ""
}

type Reader interface {
	Facts(ctx context.Context, agent string, a contract.Action) (Facts, error)
}

// Ask is signed by the agent, so nobody can propose in its name.
type Ask struct {
	ActionID string          `json:"action_id"`
	Agent    string          `json:"agent"`
	Action   contract.Action `json:"action"`
	AgentSig string          `json:"agent_sig"`
}

// Proposed is what the agent signs.
type Proposed struct {
	Agent  string          `json:"agent"`
	Action contract.Action `json:"action"`
}

type Ruling struct {
	ActionID   string            `json:"action_id" bson:"action_id"`
	Agent      string            `json:"agent" bson:"agent"`
	Digest     string            `json:"digest" bson:"digest"`
	ContractID string            `json:"contract_id" bson:"contract_id"`
	Root       string            `json:"root" bson:"root"` // the principal's mandate; it can be used once
	Action     contract.Action   `json:"action" bson:"action"`
	Decision   evidence.Decision `json:"decision" bson:"decision"`
	Approvals  int               `json:"approvals" bson:"approvals"`
	CoolSecs   int               `json:"cool_secs" bson:"cool_secs"`
	Why        []string          `json:"why,omitempty" bson:"why,omitempty"` // rules that raised approvals or delay
	TxKey      string            `json:"tx_key" bson:"tx_key"`
	TxEpoch    int64             `json:"tx_epoch" bson:"tx_epoch"`
	Global     int64             `json:"global" bson:"global"`
	ExpiresAt  int64             `json:"expires_at" bson:"expires_at"`
	Sig        string            `json:"sig,omitempty" bson:"sig,omitempty"`
}

func (r Ruling) Body() Ruling { r.Sig = ""; return r }

// ErrExpired means ask again; it is not a refusal.
var ErrExpired = errors.New("ruling expired")

// Life is how long a ruling may be used.
const Life = 30 * time.Second

func (r Ruling) Check(reg *registry.Registry, actionID, digest string) error {
	switch {
	case !sign.Verify(reg.Policy, "ruling", r.Body(), r.Sig):
		return errors.New("ruling signature is invalid")
	case r.ActionID != actionID || r.Digest != digest || r.Action.Digest() != digest:
		return errors.New("ruling is for something else")
	case time.Now().Unix() > r.ExpiresAt:
		return ErrExpired
	}
	return nil
}

type Service struct {
	Reg  *registry.Registry
	Key  crypto.Signer
	Read Reader
}

func (s *Service) Rule(ctx context.Context, q Ask) (Ruling, error) {
	f, err := s.Read.Facts(ctx, q.Agent, q.Action)
	if err != nil {
		return Ruling{}, err
	}
	now := time.Now()
	r := Ruling{ActionID: q.ActionID, Agent: q.Agent, ContractID: q.Action.ContractID, Action: q.Action, TxKey: f.Contract.TxKey,
		TxEpoch: f.TxEpoch, Global: f.Global, ExpiresAt: now.Add(Life).Unix()}
	deny := func(why string) {
		r.Decision = evidence.Decision{Verdict: evidence.Deny, Fields: append(r.Decision.Fields, evidence.FieldResult{Field: "mandate", Verdict: evidence.Deny, Reason: why})}
	}
	c := f.Contract
	can, shape := c.Canonicalise(q.Action)
	root, chain := mandate(s.Reg, c, f.Chain)
	r.Root = root
	sus := s.Reg.Suspend
	switch {
	case !sign.Verify(s.Reg.Agents[q.Agent], "propose", Proposed{q.Agent, q.Action}, q.AgentSig):
		deny("agent signature is invalid")
	case Stopped(s.Reg, f.Switches) != "":
		r.Decision = evidence.Decision{Verdict: evidence.Deny, Fields: []evidence.FieldResult{{Field: Halted, Verdict: evidence.Deny, Reason: Stopped(s.Reg, f.Switches)}}}
	case sus.Denials > 0 && f.Denials >= sus.Denials:
		r.Decision = evidence.Decision{Verdict: evidence.Deny, Fields: []evidence.FieldResult{{Field: Suspended, Verdict: evidence.Deny,
			Reason: fmt.Sprintf("agent suspended: %d denials in %ds", f.Denials, sus.WindowSecs)}}}
	case c.Agent != q.Agent:
		deny("mandate is for another agent")
	case chain != nil:
		deny(chain.Error())
	case f.Revoked:
		deny("mandate was revoked")
	case c.Validate() != nil:
		deny(c.Validate().Error())
	case state.CheckFloor(c) != nil:
		deny(state.CheckFloor(c).Error())
	case shape != nil:
		deny(shape.Error())
	default:
		tool := state.Tools[c.Tool]
		atts, reg := s.verified(c, f, now.Unix())
		anchors, at := s.anchors(f)
		r.Decision = evidence.Certify(c, can, atts, reg, anchors, now)
		r.Action = r.Decision.Rewrite(can) // a transform replaces the proposed value with the trusted one
		r.Approvals, r.CoolSecs = tool.Approvals, tool.CoolSecs
		if _, amt := tool.Escrow(r.Action.Args); amt > s.Reg.Limits.HighAmount && r.Approvals < 1 {
			r.Approvals = 1
		}
		strictest(s.Reg, &r, tool, f, at, now.Unix())
		switch r.Decision.Verdict {
		case evidence.Transform: // a person confirms the rewritten action, never the proposed one
			r.Approvals = max(r.Approvals, 1)
		case evidence.Escalate:
			r.Approvals = max(r.Approvals, 2)
		}
	}
	r.Digest = r.Action.Digest()
	if r.Sig = sign.Sign(s.Key, "ruling", r.Body()); r.Sig == "" {
		return Ruling{}, errors.New("could not sign the ruling") // Vault unreachable or sealed: unavailable, never an unsigned ruling
	}
	return r, nil
}

func (s *Service) verified(c contract.Contract, f Facts, now int64) ([]evidence.Attestation, evidence.Registry) {
	var ok []evidence.Attestation
	for _, a := range f.Atts {
		if src, known := s.Reg.Sources[a.Source]; known && sign.Verify(src.Key, "evidence", a.Body(), a.Sig) {
			ok = append(ok, a)
		}
	}
	trusted := map[string]bool{}
	for _, d := range s.Reg.Trusted {
		trusted[d] = true
	}
	reg := evidence.Registry{}
	for n, src := range s.Reg.Sources {
		ds := []string{} // only the domains able to corrupt this source; empty if every one is trusted
		for _, d := range src.Domains {
			if !trusted[d] {
				ds = append(ds, d)
			}
		}
		reg[n] = ds
	}
	return evidence.Latest(ok, now), reg
}

// anchors returns the newest trusted value per record, and when it was set. An undated anchor is ignored.
func (s *Service) anchors(f Facts) (evidence.Anchors, map[string]int64) {
	best, out, at := map[string]int64{}, evidence.Anchors{}, map[string]int64{}
	for _, a := range f.Anchors {
		k := a.Field + "/" + a.Key
		if a.Seq > best[k] && a.At > 0 && sign.Verify(s.Reg.Admin, "anchor", a.Body(), a.Sig) {
			best[k], at[k] = a.Seq, a.At
			if a.Value == "" { // a signed withdrawal
				delete(out, k)
			} else {
				out[k] = a.Value
			}
		}
	}
	return out, at
}

// Handler exposes the service to holders of the shared caller token, over TLS.
func (s *Service) Handler(token string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			fmt.Fprint(w, "ok")
			return
		}
		if r.URL.Path == "/metrics" { // counts only, no values
			metrics.Handler().ServeHTTP(w, r)
			return
		}
		if token == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) != 1 {
			http.Error(w, "unauthorised", http.StatusUnauthorized)
			return
		}
		var q Ask
		if r.Method != "POST" || json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&q) != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		t := time.Now()
		ctx, sp := telemetry.Start(telemetry.Extract(r), "policy.rule", attribute.String("action", q.ActionID), attribute.String("tool", q.Action.Tool), attribute.String("contract", q.Action.ContractID))
		defer sp.End()
		out, err := s.Rule(ctx, q)
		if err != nil {
			http.Error(w, "facts unavailable", http.StatusServiceUnavailable)
			return
		}
		metrics.RuleSeconds.Observe(time.Since(t).Seconds())
		metrics.Rulings.WithLabelValues(string(out.Decision.Verdict)).Inc()
		sp.SetAttributes(attribute.String("verdict", string(out.Decision.Verdict)), attribute.Int("approvals", out.Approvals))
		json.NewEncoder(w).Encode(out)
	})
}

// Client asks a remote policy service.
type Client struct {
	URL, Token string
	HTTP       *http.Client
}

func (c Client) Rule(ctx context.Context, q Ask) (r Ruling, err error) {
	b, _ := json.Marshal(q)
	req, err := http.NewRequestWithContext(ctx, "POST", c.URL+"/rule", bytes.NewReader(b))
	if err != nil {
		return r, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	telemetry.Inject(ctx, req.Header)
	res, err := c.HTTP.Do(req)
	if err != nil {
		return r, err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return r, errors.New("policy service answered " + strconv.Itoa(res.StatusCode))
	}
	return r, json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&r)
}
