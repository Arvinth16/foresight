// Package engine drives each action from proposal to settlement.
package engine

import (
	"context"
	"errors"
	"time"

	"foresight/src/approve"
	"foresight/src/audit"
	"foresight/src/contract"
	"foresight/src/evidence"
	"foresight/src/policy"
	"foresight/src/registry"
	"foresight/src/sign"
	"foresight/src/state"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/readconcern"
	"go.mongodb.org/mongo-driver/v2/mongo/writeconcern"
)

type Phase string

const (
	Proposed Phase = "proposed"
	Held     Phase = "held"    // people must approve
	Ready    Phase = "ready"   // certified and rehearsed
	Sending  Phase = "sending" // intent is durable, funds and records reserved
	Unknown  Phase = "unknown" // may have happened; never retried blindly
	Settled  Phase = "settled"
	Denied   Phase = "denied"
	Aborted  Phase = "aborted"
)

// Doc is context the gateway served to the agent. It is used only to explain a block.
type Doc struct {
	ID   string `json:"id" bson:"id"`
	Text string `json:"text" bson:"text"`
}

type Action struct {
	ID        string           `json:"id" bson:"_id"`
	Agent     string           `json:"agent" bson:"agent"`
	Action    contract.Action  `json:"action" bson:"action"` // as ruled: canonical, possibly rewritten
	Asked     contract.Action  `json:"asked" bson:"asked"`   // exactly what the agent signed
	AgentSig  string           `json:"agent_sig" bson:"agent_sig"`
	Digest    string           `json:"digest" bson:"digest"`
	Phase     Phase            `json:"phase" bson:"phase"`
	Ruling    policy.Ruling    `json:"ruling" bson:"ruling"`
	Changes   []state.Change   `json:"changes" bson:"changes"`
	Versions  map[string]int64 `json:"versions" bson:"versions"` // every record relied on
	DiffSum   string           `json:"diff_sum" bson:"diff_sum"`
	Votes     []approve.Vote   `json:"votes" bson:"-"` // read from the insert-only votes collection
	Reason    string           `json:"reason,omitempty" bson:"reason,omitempty"`
	Task      string           `json:"task,omitempty" bson:"task,omitempty"`
	Context   []Doc            `json:"context,omitempty" bson:"context,omitempty"`
	NotBefore time.Time        `json:"not_before" bson:"not_before"`
	Checked   bool             `json:"checked" bson:"checked"` // reconciled with the bank
	CreatedAt time.Time        `json:"created_at" bson:"created_at"`
	SettledAt time.Time        `json:"settled_at" bson:"settled_at"`
	AuditN    int64            `json:"audit_n" bson:"audit_n"`
	AuditHead string           `json:"audit_head" bson:"audit_head"`
}

type Store struct {
	DB  *mongo.Database
	Reg *registry.Registry
}

var ErrConflict = errors.New("the action or a record changed; nothing was done")
var ErrNotFound = errors.New("not found")

// Open connects. Extra client options carry TLS.
func Open(ctx context.Context, uri, db string, reg *registry.Registry, extra ...*options.ClientOptions) (*Store, error) {
	o := append([]*options.ClientOptions{options.Client().ApplyURI(uri).SetWriteConcern(writeconcern.Majority()).
		SetReadConcern(readconcern.Majority()).SetServerSelectionTimeout(8 * time.Second)}, extra...)
	c, err := mongo.Connect(o...)
	if err != nil {
		return nil, err
	}
	return &Store{c.Database(db), reg}, c.Ping(ctx, nil)
}

// Indexes is run by the owner account, not by services.
func (s *Store) Indexes(ctx context.Context) error {
	for _, c := range []string{"actions", "audit", "contracts", "revoked", "stops", "epochs", "evidence", "anchors", "passkeys", "records", "funds", "spend", "uses", "cooling", "intents", "documents", "served", "incidents", "deposits", "record_puts", "applied", "outbox", "enrolments", "votes", "cancels"} {
		if err := s.DB.CreateCollection(ctx, c); err != nil && !exists(err) {
			return err
		}
	}
	if err := s.seals().Database().CreateCollection(ctx, "seals"); err != nil && !exists(err) {
		return err
	}
	for c, ks := range map[string][]mongo.IndexModel{
		"votes":   {{Keys: bson.D{{Key: "action", Value: 1}, {Key: "at", Value: 1}}}},
		"cancels": {{Keys: bson.D{{Key: "at", Value: 1}}}},
		"actions": {{Keys: bson.D{{Key: "phase", Value: 1}, {Key: "not_before", Value: 1}}}, {Keys: bson.D{{Key: "phase", Value: 1}, {Key: "checked", Value: 1}}},
			{Keys: bson.D{{Key: "created_at", Value: -1}}}, {Keys: bson.D{{Key: "agent", Value: 1}, {Key: "phase", Value: 1}}},
			{Keys: bson.D{{Key: "action.tool", Value: 1}, {Key: "created_at", Value: -1}}}}, // sequence rules: recent actions of one tool
		"stops":      {{Keys: bson.D{{Key: "who", Value: 1}}}},
		"audit":      {{Keys: bson.D{{Key: "action", Value: 1}, {Key: "n", Value: 1}}, Options: options.Index().SetUnique(true)}},
		"evidence":   {{Keys: bson.D{{Key: "tx_key", Value: 1}, {Key: "source", Value: 1}, {Key: "field", Value: 1}, {Key: "seq", Value: -1}}, Options: options.Index().SetUnique(true)}},
		"anchors":    {{Keys: bson.D{{Key: "field", Value: 1}, {Key: "key", Value: 1}, {Key: "seq", Value: -1}}, Options: options.Index().SetUnique(true)}},
		"intents":    {{Keys: bson.D{{Key: "state", Value: 1}, {Key: "lease", Value: 1}}}, {Keys: bson.D{{Key: "checked", Value: 1}}}},
		"documents":  {{Keys: bson.D{{Key: "tx_key", Value: 1}}}},
		"served":     {{Keys: bson.D{{Key: "agent", Value: 1}, {Key: "tx_key", Value: 1}}}},
		"outbox":     {{Keys: bson.D{{Key: "sent", Value: 1}, {Key: "seq", Value: 1}}}},
		"enrolments": {{Keys: bson.D{{Key: "cred", Value: 1}}}, {Keys: bson.D{{Key: "passkey.user", Value: 1}}}},
	} {
		if _, err := s.c(c).Indexes().CreateMany(ctx, ks); err != nil {
			return err
		}
	}
	return nil
}

func exists(err error) bool {
	var ce mongo.CommandError
	return errors.As(err, &ce) && ce.Code == 48
}

func (s *Store) c(n string) *mongo.Collection { return s.DB.Collection(n) }

func (s *Store) tx(ctx context.Context, fn func(context.Context) error) error {
	ses, err := s.DB.Client().StartSession()
	if err != nil {
		return err
	}
	defer ses.EndSession(context.WithoutCancel(ctx))
	_, err = ses.WithTransaction(ctx, func(c context.Context) (any, error) { return nil, fn(c) },
		options.Transaction().SetReadConcern(readconcern.Snapshot()).SetWriteConcern(writeconcern.Majority()))
	return err
}

// move changes phase only from an expected phase, and records it in the audit chain.
func (s *Store) move(ctx context.Context, id string, from []Phase, set bson.M, event, actor, detail string) error {
	var a Action
	if err := s.c("actions").FindOne(ctx, bson.M{"_id": id, "phase": bson.M{"$in": from}}).Decode(&a); err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return ErrConflict
		}
		return err
	}
	e := audit.New(id, a.AuditN+1, event, actor, detail, a.AuditHead)
	set["audit_n"], set["audit_head"] = e.N, e.Hash
	r, err := s.c("actions").UpdateOne(ctx, bson.M{"_id": id, "phase": a.Phase, "audit_n": a.AuditN}, bson.M{"$set": set})
	if err != nil {
		return err
	}
	if r.MatchedCount != 1 {
		return ErrConflict
	}
	_, err = s.c("audit").InsertOne(ctx, e)
	return err
}

func one[T any](ctx context.Context, c *mongo.Collection, id string) (v T, err error) {
	err = c.FindOne(ctx, bson.M{"_id": id}).Decode(&v)
	if errors.Is(err, mongo.ErrNoDocuments) {
		err = ErrNotFound
	}
	return
}

func many[T any](ctx context.Context, c *mongo.Collection, f any, o ...options.Lister[options.FindOptions]) ([]T, error) {
	cur, err := c.Find(ctx, f, o...)
	if err != nil {
		return nil, err
	}
	out := []T{}
	err = cur.All(ctx, &out)
	return out, err
}

func (s *Store) Action(ctx context.Context, id string) (Action, error) {
	a, err := one[Action](ctx, s.c("actions"), id)
	if err != nil {
		return a, err
	}
	a.Votes, err = s.votes(ctx, id)
	return a, err
}

func (s *Store) Actions(ctx context.Context, n int64) ([]Action, error) {
	as, err := many[Action](ctx, s.c("actions"), bson.M{}, options.Find().SetSort(bson.M{"created_at": -1}).SetLimit(n))
	for i := range as {
		if err == nil {
			as[i].Votes, err = s.votes(ctx, as[i].ID)
		}
	}
	return as, err
}

func (s *Store) entries(ctx context.Context, id string) ([]audit.Entry, error) {
	return many[audit.Entry](ctx, s.c("audit"), bson.M{"action": id}, options.Find().SetSort(bson.M{"n": 1}))
}

func (s *Store) seals() *mongo.Collection {
	return s.DB.Client().Database(s.DB.Name() + "_seals").Collection("seals")
}

// Audit returns the trail, how much of it is sealed, and any sign of tampering.
func (s *Store) Audit(ctx context.Context, id string) (es []audit.Entry, sealed int64, err error) {
	a, err := s.Action(ctx, id)
	if err != nil {
		return nil, 0, err
	}
	if es, err = s.entries(ctx, id); err != nil {
		return nil, 0, err
	}
	sl, err := one[audit.Seal](ctx, s.seals(), id)
	var p *audit.Seal
	if err == nil {
		p, sealed = &sl, sl.N
	} else if !errors.Is(err, ErrNotFound) {
		return nil, 0, err
	}
	return es, sealed, audit.Verify(es, a.AuditHead, p, s.Reg.Sealer)
}

// bump marks facts as changed, so a ruling made before cannot be used after.
func (s *Store) bump(ctx context.Context, key string) error {
	_, err := s.c("epochs").UpdateOne(ctx, bson.M{"_id": key}, bson.M{"$inc": bson.M{"n": 1}}, options.UpdateOne().SetUpsert(true))
	return err
}

func (s *Store) epoch(ctx context.Context, key string) (int64, error) {
	v, err := one[struct {
		N int64 `bson:"n"`
	}](ctx, s.c("epochs"), key)
	if errors.Is(err, ErrNotFound) {
		err = nil
	}
	return v.N, err
}

func (s *Store) fact(ctx context.Context, epoch string, write func(context.Context) error) error {
	return s.tx(ctx, func(ctx context.Context) error {
		if err := write(ctx); err != nil {
			return err
		}
		return s.bump(ctx, epoch)
	})
}

// PutContract stores a principal's mandate, or a delegation signed by the parent mandate's agent.
// Policy checks the whole chain again on every ruling; this only keeps junk out.
func (s *Store) PutContract(ctx context.Context, c contract.Contract) error {
	if err := errors.Join(c.Validate(), state.CheckFloor(c)); err != nil {
		return err
	}
	if c.Parent == "" {
		if !sign.Verify(s.Reg.Principals[c.Principal], "mandate", c.Body(), c.Sig) {
			return errors.New("mandate signature is invalid")
		}
	} else {
		chain, err := s.chain(ctx, c)
		if err != nil {
			return err
		}
		if len(chain) == contract.MaxDepth && chain[len(chain)-1].Parent != "" {
			return errors.New("delegation chain is too deep")
		}
		if err := c.Within(chain[0]); err != nil {
			return err
		}
		if !sign.Verify(s.Reg.Agents[chain[0].Agent], "delegate", c.Body(), c.Sig) {
			return errors.New("delegation signature is invalid")
		}
	}
	_, err := s.c("contracts").InsertOne(ctx, c) // mandates are immutable
	return err
}

// chain loads a mandate's parents, nearest first, at most MaxDepth of them.
func (s *Store) chain(ctx context.Context, c contract.Contract) ([]contract.Contract, error) {
	var out []contract.Contract
	for cur := c; cur.Parent != "" && len(out) < contract.MaxDepth; {
		p, err := one[contract.Contract](ctx, s.c("contracts"), cur.Parent)
		if err != nil {
			return nil, errors.New("parent mandate not found")
		}
		out = append(out, p)
		cur = p
	}
	return out, nil
}

// Revoke can be repeated but never undone.
func (s *Store) Revoke(ctx context.Context, id string) error {
	return s.fact(ctx, "global", func(ctx context.Context) error {
		n, err := s.c("revoked").CountDocuments(ctx, bson.M{"_id": id})
		if err != nil || n > 0 {
			return err
		}
		_, err = s.c("revoked").InsertOne(ctx, bson.M{"_id": id, "at": time.Now().UTC()})
		return err
	})
}

func (s *Store) PutEvidence(ctx context.Context, at evidence.Attestation) error {
	src, ok := s.Reg.Sources[at.Source]
	if !ok || !contract.ValidID(at.TxKey) || !contract.ValidID(at.Field) || len(at.Value) > 512 || at.Seq < 1 {
		return errors.New("invalid evidence")
	}
	if !sign.Verify(src.Key, "evidence", at.Body(), at.Sig) {
		return errors.New("evidence signature is invalid")
	}
	return s.fact(ctx, "tx/"+at.TxKey, func(ctx context.Context) error {
		_, err := s.c("evidence").InsertOne(ctx, at)
		return err
	})
}

func (s *Store) PutAnchor(ctx context.Context, a evidence.Anchor) error {
	if a.Seq < 1 || !sign.Verify(s.Reg.Admin, "anchor", a.Body(), a.Sig) {
		return errors.New("anchor signature is invalid")
	}
	return s.fact(ctx, "global", func(ctx context.Context) error {
		_, err := s.c("anchors").InsertOne(ctx, a)
		return err
	})
}

// Stop is the kill switch. who is "all" or an agent id. Anyone trusted may stop; the log is append-only.
func (s *Store) Stop(ctx context.Context, who, reason string) error {
	if reason == "" || (who != "all" && len(s.Reg.Agents[who]) == 0) {
		return errors.New("say who to stop and why")
	}
	return s.fact(ctx, "global", func(ctx context.Context) error {
		_, err := s.c("stops").InsertOne(ctx, policy.Switch{Who: who, At: time.Now().UnixMilli(), Reason: reason})
		return err
	})
}

// Resume needs an administrator's signature made offline, so no service can undo a stop.
func (s *Store) Resume(ctx context.Context, sw policy.Switch) error {
	if !sw.Resumes(s.Reg) {
		return errors.New("resume must be signed by an administrator, for a time that is not in the future")
	}
	return s.fact(ctx, "global", func(ctx context.Context) error {
		_, err := s.c("stops").InsertOne(ctx, sw)
		return err
	})
}

// PutPasskey files a registration (unsigned) or an administrator-signed enrolment. Both are inserts:
// the gateway's login may add records but never change or remove one, so it cannot lock an approver out.
func (s *Store) PutPasskey(ctx context.Context, p approve.Passkey) error {
	if p.Sig == "" {
		_, err := s.c("passkeys").InsertOne(ctx, p)
		return err
	}
	if !sign.Verify(s.Reg.Admin, "passkey", p.Body(), p.Sig) {
		return errors.New("passkey signature is invalid")
	}
	_, err := s.c("enrolments").InsertOne(ctx, enrolment{ID: p.ID + "/" + sign.Digest("passkey", p.Body())[:16], Cred: p.ID, Passkey: p})
	if mongo.IsDuplicateKeyError(err) {
		return nil // the same enrolment filed twice
	}
	return err
}

type enrolment struct {
	ID      string          `bson:"_id"`
	Cred    string          `bson:"cred"`
	Passkey approve.Passkey `bson:"passkey"`
}

// enrolled finds the enrolment a vote names. Pending registrations, which a stolen gateway login could
// add, are never read here. A forged enrolment may be found, but approve.Verify, the one check that
// decides, refuses any passkey the administrator did not sign.
func (s *Store) enrolled(ctx context.Context, v approve.Vote) (approve.Passkey, error) {
	es, err := many[enrolment](ctx, s.c("enrolments"), bson.M{"cred": v.Cred}, options.Find().SetLimit(20))
	if err != nil {
		return approve.Passkey{}, err
	}
	var found []approve.Passkey
	for _, e := range es {
		if p := e.Passkey; p.ID == v.Cred && p.User == v.By {
			found = append(found, p)
		}
	}
	for _, p := range found { // the one that signed this vote, if any does
		if approve.Verify(s.Reg, v, p) == nil {
			return p, nil
		}
	}
	if len(found) > 0 {
		return found[0], nil
	}
	return approve.Passkey{}, errors.New("passkey is not enrolled")
}

// Passkeys lists a person's enrolled passkeys, then registrations still waiting for the administrator.
func (s *Store) Passkeys(ctx context.Context, user string) ([]approve.Passkey, error) {
	es, err := many[enrolment](ctx, s.c("enrolments"), bson.M{"passkey.user": user}, options.Find().SetLimit(20))
	if err != nil {
		return nil, err
	}
	out, seen := []approve.Passkey{}, map[string]bool{}
	for _, e := range es {
		if sign.Verify(s.Reg.Admin, "passkey", e.Passkey.Body(), e.Passkey.Sig) && !seen[e.Cred] {
			out, seen[e.Cred] = append(out, e.Passkey), true
		}
	}
	ps, err := many[approve.Passkey](ctx, s.c("passkeys"), bson.M{"user": user}, options.Find().SetLimit(20))
	for _, p := range ps {
		if !seen[p.ID] {
			p.Sig = "" // a registration is never shown as enrolled
			out = append(out, p)
		}
	}
	return out, err
}

func (s *Store) Record(ctx context.Context, id string) (state.Record, error) {
	return one[state.Record](ctx, s.c("records"), id)
}

type Fund struct {
	ID        string `json:"id" bson:"_id"`
	Available int64  `json:"available" bson:"available"`
	Held      int64  `json:"held" bson:"held"`
}

func (s *Store) Fund(ctx context.Context, id string) (Fund, error) {
	return one[Fund](ctx, s.c("funds"), id)
}

// Document is source material. The gateway serves it and remembers who read it.
type Document struct {
	ID     string `json:"id" bson:"_id"`
	TxKey  string `json:"tx_key" bson:"tx_key"`
	Source string `json:"source" bson:"source"`
	Text   string `json:"text" bson:"text"`
}

func (s *Store) PutDocument(ctx context.Context, d Document) error {
	if !contract.ValidID(d.ID) || !contract.ValidID(d.TxKey) || len(d.Text) > 16<<10 {
		return errors.New("invalid document")
	}
	_, err := s.c("documents").InsertOne(ctx, d)
	return err
}

func (s *Store) ServeDocuments(ctx context.Context, agent, tx string) ([]Document, error) {
	ds, err := many[Document](ctx, s.c("documents"), bson.M{"tx_key": tx}, options.Find().SetSort(bson.M{"_id": 1}).SetLimit(64))
	if err != nil {
		return nil, err
	}
	for _, d := range ds {
		if _, err := s.c("served").UpdateOne(ctx, bson.M{"_id": agent + "/" + d.ID}, bson.M{"$set": bson.M{"agent": agent, "tx_key": tx, "doc": d.ID}}, options.UpdateOne().SetUpsert(true)); err != nil {
			return nil, err
		}
	}
	return ds, nil
}

// signed is the action exactly as the agent signed it; older records kept only the ruled form.
func (a Action) signed() contract.Action {
	if a.Asked.Tool != "" {
		return a.Asked
	}
	return a.Action
}

// Delegate lets an agent hand a narrower mandate to another agent. Only the parent's agent may.
func (s *Store) Delegate(ctx context.Context, by string, c contract.Contract) error {
	if c.Parent == "" {
		return errors.New("a delegation names its parent mandate")
	}
	p, err := one[contract.Contract](ctx, s.c("contracts"), c.Parent)
	if err != nil || p.Agent != by {
		return ErrNotFound // do not reveal other agents' mandates
	}
	return s.PutContract(ctx, c)
}

// MovePasskeys copies administrator-signed passkeys from the old place (signed records in passkeys)
// into enrolments, so approvers keep working after an upgrade. Run by init-db as the owner.
func (s *Store) MovePasskeys(ctx context.Context) error {
	ps, err := many[approve.Passkey](ctx, s.c("passkeys"), bson.M{"sig": bson.M{"$exists": true, "$ne": ""}})
	if err != nil {
		return err
	}
	for _, p := range ps {
		if err := s.PutPasskey(ctx, p); err != nil {
			return err
		}
	}
	return nil
}
