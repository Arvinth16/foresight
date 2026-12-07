package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"foresight/src/audit"
	"foresight/src/contract"
	"foresight/src/evidence"
	"foresight/src/policy"
	"foresight/src/state"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// Runner executes a rehearsal somewhere isolated.
type Runner interface {
	Run(ctx context.Context, id string, r state.Rehearsal) (state.Outcome, error)
}

type Policy interface {
	Rule(ctx context.Context, q policy.Ask) (policy.Ruling, error)
}

// Intake is the gateway's half: it can propose and collect approvals, but cannot send anything.
type Intake struct {
	*Store
	Policy  Policy
	Runner  Runner // fast sandbox
	Strict  Runner // optional stronger sandbox for risky actions
	MaxHeld int64  // open approvals per agent
	Notify  func(id string)
}

var ErrBusy = errors.New("too many actions from this agent are waiting for people")

// ErrUnavailable means the policy service could not rule, even after retrying: nothing was filed, and the
// agent may propose again. Filing it as aborted would turn a database failover into lost payments.
var ErrUnavailable = errors.New("the policy service is unavailable; nothing was filed, try again")

func newID() string { b := make([]byte, 12); rand.Read(b); return "act_" + hex.EncodeToString(b) }

// Propose certifies and rehearses. Nothing real changes.
func (e *Intake) Propose(ctx context.Context, agent string, in contract.Action, agentSig, task string) (Action, error) {
	c, err := one[contract.Contract](ctx, e.c("contracts"), in.ContractID)
	if err != nil {
		return Action{}, err
	}
	if c.Agent != agent {
		return Action{}, ErrNotFound // do not reveal other agents' mandates
	}
	if n, err := e.c("actions").CountDocuments(ctx, bson.M{"agent": agent, "phase": Held}, options.Count().SetLimit(e.MaxHeld)); err != nil {
		return Action{}, err
	} else if n >= e.MaxHeld {
		return Action{}, ErrBusy
	}
	docs, err := e.read(ctx, agent, c.TxKey)
	if err != nil {
		return Action{}, err
	}
	a := Action{ID: newID(), Agent: agent, Action: in, Asked: in, AgentSig: agentSig, Phase: Proposed, Task: task, Context: docs, CreatedAt: time.Now().UTC()}
	// The action is filed once, already ruled and rehearsed: the gateway's login can insert it but never edit it.
	finish := func(p Phase, reason string) (Action, error) {
		a.Phase, a.Reason = p, reason
		ev := audit.New(a.ID, 1, string(p), agent, reason, "")
		a.AuditN, a.AuditHead = ev.N, ev.Hash
		if err := e.tx(ctx, func(ctx context.Context) error {
			if _, err := e.c("actions").InsertOne(ctx, a); err != nil {
				return err
			}
			_, err := e.c("audit").InsertOne(ctx, ev)
			return err
		}); err != nil {
			return a, err
		}
		if p == Ready && e.Notify != nil {
			e.Notify(a.ID)
		}
		return e.Action(ctx, a.ID)
	}
	var r policy.Ruling
	for wait := 500 * time.Millisecond; ; wait *= 2 { // rides out a failover of a few seconds
		if r, err = e.Policy.Rule(ctx, policy.Ask{ActionID: a.ID, Agent: agent, Action: in, AgentSig: agentSig}); err == nil {
			break
		}
		if wait > 2*time.Second || ctx.Err() != nil {
			return Action{}, ErrUnavailable
		}
		time.Sleep(wait)
	}
	if err := r.Check(e.Reg, a.ID, r.Digest); err != nil {
		return finish(Aborted, err.Error())
	}
	a.Ruling, a.Action, a.Digest = r, r.Action, r.Digest
	if r.Decision.Verdict == evidence.Deny {
		return finish(Denied, "contradicts the mandate or evidence")
	}
	if n, err := e.c("uses").CountDocuments(ctx, bson.M{"_id": r.Root}); err != nil || n > 0 || r.Root == "" {
		return finish(Denied, "mandate already used")
	}
	run := e.Runner
	if r.Approvals > 0 && e.Strict != nil {
		run = e.Strict
	}
	o, vs, err := e.rehearse(ctx, run, a.ID, r.Action)
	if err != nil {
		return finish(Aborted, "rehearsal could not run: "+err.Error())
	}
	if o.Error != "" {
		return finish(Denied, "rehearsal failed: "+o.Error)
	}
	a.Changes, a.Versions, a.DiffSum, a.NotBefore = o.Changes, vs, state.DiffDigest(o.Changes), time.Now()
	if r.Approvals > 0 {
		return finish(Held, fmt.Sprintf("needs %d approval(s)", r.Approvals))
	}
	return finish(Ready, "")
}

// read returns exactly the documents this gateway served the agent for this transaction.
func (e *Intake) read(ctx context.Context, agent, tx string) ([]Doc, error) {
	sv, err := many[struct {
		Doc string `bson:"doc"`
	}](ctx, e.c("served"), bson.M{"agent": agent, "tx_key": tx}, options.Find().SetLimit(64))
	if err != nil {
		return nil, err
	}
	ids := bson.A{}
	for _, s := range sv {
		ids = append(ids, s.Doc)
	}
	ds, err := many[Document](ctx, e.c("documents"), bson.M{"_id": bson.M{"$in": ids}}, options.Find().SetSort(bson.M{"_id": 1}))
	out := []Doc{}
	for _, d := range ds {
		out = append(out, Doc{d.ID, d.Text})
	}
	return out, err
}

func (s *Store) rehearse(ctx context.Context, run Runner, id string, a contract.Action) (o state.Outcome, vs map[string]int64, err error) {
	recs, err := s.records(ctx, a)
	if err != nil {
		return o, nil, err
	}
	vs = map[string]int64{}
	for _, r := range recs {
		vs[r.ID] = r.V
	}
	o, err = run.Run(ctx, id, state.Rehearsal{Tool: a.Tool, Args: a.Args, Records: recs})
	return
}

func (s *Store) records(ctx context.Context, a contract.Action) ([]state.Record, error) {
	t, ok := state.Tools[a.Tool]
	if !ok {
		return nil, errors.New("unknown tool")
	}
	ids := append(t.Writes(a.Args), t.Reads(a.Args)...)
	if len(ids) == 0 {
		return []state.Record{}, nil
	}
	var recs []state.Record
	err := s.tx(ctx, func(ctx context.Context) (err error) {
		recs, err = many[state.Record](ctx, s.c("records"), bson.M{"_id": bson.M{"$in": ids}})
		return
	})
	return recs, err
}

// Facts implements policy.Reader. Epochs are read in the same snapshot as everything else.
func (s *Store) Facts(ctx context.Context, agent string, act contract.Action) (f policy.Facts, err error) {
	contractID := act.ContractID
	err = s.tx(ctx, func(ctx context.Context) error {
		f = policy.Facts{}
		c, err := one[contract.Contract](ctx, s.c("contracts"), contractID)
		if err != nil {
			return err
		}
		f.Contract = c
		if f.Global, err = s.epoch(ctx, "global"); err != nil {
			return err
		}
		if f.TxEpoch, err = s.epoch(ctx, "tx/"+c.TxKey); err != nil {
			return err
		}
		if f.Chain, err = s.chain(ctx, c); err != nil {
			return err
		}
		ids := bson.A{contractID}
		for _, p := range f.Chain { // revoking a parent revokes every delegation under it
			ids = append(ids, p.ID)
		}
		n, err := s.c("revoked").CountDocuments(ctx, bson.M{"_id": bson.M{"$in": ids}})
		if err != nil {
			return err
		}
		f.Revoked = n > 0
		if f.Recent, err = s.recent(ctx, c.Tool); err != nil {
			return err
		}
		if f.Denials, err = s.denials(ctx, agent); err != nil {
			return err
		}
		if f.Switches, err = many[policy.Switch](ctx, s.c("stops"), bson.M{"who": bson.M{"$in": bson.A{"all", agent}}}); err != nil {
			return err
		}
		for field, rule := range c.Fields {
			for _, src := range rule.Sources { // bounded per source, so one source cannot crowd out others
				at, err := many[evidence.Attestation](ctx, s.c("evidence"), bson.M{"tx_key": c.TxKey, "source": src, "field": field},
					options.Find().SetSort(bson.M{"seq": -1}).SetLimit(2))
				if err != nil {
					return err
				}
				f.Atts = append(f.Atts, at...)
			}
			if rule.Rule == contract.Anchor {
				// Only the record the action names: the policy looks up "<field>/<canonical value of AnchorKey>".
				// Loading every record for the field grew with the number of payees and was cut off at 5,000.
				raw := act.Args[rule.AnchorKey]
				keys := bson.A{raw}
				if k, err := contract.Canonical(c.Fields[rule.AnchorKey].Format, raw); err == nil && k != raw {
					keys = append(keys, k)
				}
				an, err := many[evidence.Anchor](ctx, s.c("anchors"), bson.M{"field": field, "key": bson.M{"$in": keys}}, options.Find().SetSort(bson.M{"seq": -1}).SetLimit(100))
				if err != nil {
					return err
				}
				f.Anchors = append(f.Anchors, an...)
			}
		}
		return nil
	})
	return
}

// recent returns live and finished actions of the tools that sequence rules put before this one.
func (s *Store) recent(ctx context.Context, tool string) ([]policy.Recent, error) {
	var after []string
	var within int64
	for _, q := range s.Reg.Sequences {
		if q.Then == tool {
			after, within = append(after, q.After), max(within, q.WithinSecs)
		}
	}
	if len(after) == 0 {
		return nil, nil
	}
	rows, err := many[struct {
		ID     string          `bson:"_id"`
		Action contract.Action `bson:"action"`
		At     time.Time       `bson:"created_at"`
	}](ctx, s.c("actions"), bson.M{"action.tool": bson.M{"$in": after}, "phase": bson.M{"$nin": bson.A{Denied, Aborted, Proposed}},
		"created_at": bson.M{"$gte": time.Now().Add(-time.Duration(within) * time.Second)}},
		options.Find().SetProjection(bson.M{"action": 1, "created_at": 1}).SetSort(bson.M{"created_at": -1}).SetLimit(500))
	out := make([]policy.Recent, 0, len(rows))
	for _, r := range rows {
		out = append(out, policy.Recent{ID: r.ID, Tool: r.Action.Tool, Args: r.Action.Args, At: r.At.Unix()})
	}
	return out, err
}

// denials counts an agent's recent refusals, leaving out suspensions themselves.
func (s *Store) denials(ctx context.Context, agent string) (int, error) {
	sus := s.Reg.Suspend
	if sus.Denials == 0 {
		return 0, nil
	}
	n, err := s.c("actions").CountDocuments(ctx, bson.M{"agent": agent, "phase": Denied,
		"created_at":                   bson.M{"$gte": time.Now().Add(-time.Duration(sus.WindowSecs) * time.Second)},
		"ruling.decision.fields.field": bson.M{"$nin": bson.A{policy.Suspended, policy.Halted}}}, options.Count().SetLimit(int64(sus.Denials)))
	return int(n), err
}
