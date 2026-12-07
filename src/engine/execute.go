package engine

import (
	"context"
	"errors"
	"fmt"
	"foresight/src/metrics"
	"foresight/src/telemetry"
	"go.opentelemetry.io/otel/attribute"
	"log/slog"
	"sync"
	"time"

	"foresight/src/approve"
	"foresight/src/bank"
	"foresight/src/contract"
	"foresight/src/evidence"
	"foresight/src/policy"
	"foresight/src/state"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

type Sender interface {
	Send(ctx context.Context, provider, key string, payload map[string]string) error
	Known(ctx context.Context, key string) (bool, map[string]string, error)
}

// Executor is the only part able to instruct the bank. It trusts nothing the gateway stored: it asks
// the policy service again, verifies every passkey, and recomputes every change.
type Executor struct {
	*Store
	Policy      Policy
	Runner      Runner
	Sender      Sender
	SendTimeout time.Duration
	Workers     int
	// Crash is a test hook: returning true stops the worker at that point.
	Crash func(point string) bool
	// turn makes workers take turns on the shared limit counters instead of colliding in transactions.
	turn sync.Mutex
}

// Intent is the executor's own record of something it decided to do. No other login can write it, and
// nothing is ever sent, retried, settled or released except from here.
type Intent struct {
	ID       string           `bson:"_id"`
	Action   contract.Action  `bson:"action"`
	Digest   string           `bson:"digest"`
	Versions map[string]int64 `bson:"versions"`
	Changes  []state.Change   `bson:"changes"`
	DiffSum  string           `bson:"diff_sum"`
	Spend    []string         `bson:"spend"`
	Attempts int              `bson:"attempts"`
	Lease    time.Time        `bson:"lease"`
	State    string           `bson:"state"` // open, parked, settled, released
	Checked  bool             `bson:"checked"`
	At       time.Time        `bson:"at"`
}

// end closes an intent once; a second attempt changes nothing.
func (e *Executor) end(ctx context.Context, id, from, to string) error {
	u, err := e.c("intents").UpdateOne(ctx, bson.M{"_id": id, "state": from}, bson.M{"$set": bson.M{"state": to}})
	if err != nil {
		return err
	}
	if u.MatchedCount != 1 {
		return ErrConflict
	}
	return nil
}

var errCrash = errors.New("simulated crash")
var errBusy, errMoved = errors.New("record is busy"), errors.New("record moved")

const maxAttempts = 10

type denial struct{ error }

func no(f string, a ...any) error { return denial{fmt.Errorf(f, a...)} }

func (e *Executor) crash(p string) bool { return e.Crash != nil && e.Crash(p) }
func (e *Executor) lease() time.Time    { return time.Now().Add(3 * e.SendTimeout) }

// Dispatch makes the intent durable, sends, and settles. Safe to call from many workers.
func (e *Executor) Dispatch(ctx context.Context, id string) error {
	ctx, sp := telemetry.Start(ctx, "executor.dispatch", attribute.String("action", id))
	defer sp.End()
	a, err := e.Action(ctx, id)
	if err == nil {
		a, err = e.admit(ctx, a)
	}
	if err != nil {
		return err
	}
	if a.Phase != Ready || time.Now().Before(a.NotBefore) {
		return nil
	}
	r, err := e.Policy.Rule(ctx, policy.Ask{ActionID: id, Agent: a.Agent, Action: a.signed(), AgentSig: a.AgentSig})
	if err != nil {
		return err // no ruling, no payment
	}
	over, err := e.cool(ctx, a, r)
	if err == nil && !over {
		return nil
	}
	if err == nil {
		e.turn.Lock()
		err = e.tx(ctx, func(ctx context.Context) error { return e.reserve(ctx, id, r) })
		e.turn.Unlock()
	}
	var d denial
	switch {
	case err == nil:
	case errors.Is(err, errBusy):
		return nil // Sweep tries again
	case errors.Is(err, errMoved):
		return e.refresh(ctx, a)
	case errors.As(err, &d):
		return e.tx(ctx, func(ctx context.Context) error {
			return e.move(ctx, id, []Phase{Ready}, bson.M{"phase": Aborted, "reason": d.Error()}, "aborted", "executor", d.Error())
		})
	default:
		return err
	}
	if e.crash("after-intent") {
		return errCrash
	}
	it, err := one[Intent](ctx, e.c("intents"), id)
	if err != nil {
		return err
	}
	return e.send(ctx, it)
}

// reserve rechecks everything at the moment of use, then holds the money and the records.
func (e *Executor) reserve(ctx context.Context, id string, r policy.Ruling) error {
	a, err := e.Action(ctx, id)
	if err != nil {
		return err
	}
	if a.Phase != Ready {
		return ErrConflict
	}
	if n, err := e.c("cancels").CountDocuments(ctx, bson.M{"_id": id}); err != nil || n > 0 {
		return no("cancelled by a person")
	}
	if err := r.Check(e.Reg, id, a.Action.Digest()); err != nil {
		if errors.Is(err, policy.ErrExpired) {
			return errBusy
		}
		return no("%v", err)
	}
	if r.Decision.Verdict == evidence.Deny {
		return no("policy now refuses it")
	}
	for key, want := range map[string]int64{"global": r.Global, "tx/" + r.TxKey: r.TxEpoch} {
		got, err := e.epoch(ctx, key)
		if err != nil {
			return err
		}
		if got != want {
			return errBusy // facts changed since the ruling: ask again
		}
	}
	tool := state.Tools[a.Action.Tool]
	if r.CoolSecs == 0 { // otherwise the votes were verified when the delay began
		if err := e.voted(ctx, a, r.Approvals); err != nil {
			return err
		}
	}
	if r.Root == "" {
		return no("ruling names no mandate")
	}
	if _, err := e.c("uses").InsertOne(ctx, bson.M{"_id": r.Root, "action": id}); err != nil { // one effect per root mandate
		if mongo.IsDuplicateKeyError(err) {
			return no("mandate already used")
		}
		return err
	}
	w, rd := tool.Writes(a.Action.Args), tool.Reads(a.Action.Args)
	recs, err := many[state.Record](ctx, e.c("records"), bson.M{"_id": bson.M{"$in": append(append([]string{}, w...), rd...)}})
	if err != nil {
		return err
	}
	vs := map[string]int64{}
	for _, rec := range recs {
		if rec.Lock != "" {
			return errBusy
		}
		vs[rec.ID] = rec.V
	}
	o, err := e.Runner.Run(ctx, id, state.Rehearsal{Tool: a.Action.Tool, Args: a.Action.Args, Records: recs})
	if err != nil {
		return err
	}
	if o.Error != "" {
		return no("no longer valid: %s", o.Error)
	}
	sum := state.DiffDigest(o.Changes)
	if sum != a.DiffSum {
		if r.Approvals > 0 {
			return errMoved // people approved other changes: ask again
		}
		if !sameFields(o.Changes, a.Changes) {
			return no("the action would now change different fields")
		}
	}
	for _, x := range w {
		u, err := e.c("records").UpdateOne(ctx, bson.M{"_id": x, "v": vs[x], "lock": bson.M{"$exists": false}, "readers": bson.M{"$not": bson.M{"$gt": 0}}}, bson.M{"$set": bson.M{"lock": id}})
		if err != nil {
			return err
		}
		if u.MatchedCount != 1 {
			return errBusy
		}
	}
	for _, x := range rd {
		u, err := e.c("records").UpdateOne(ctx, bson.M{"_id": x, "v": vs[x], "lock": bson.M{"$exists": false}}, bson.M{"$inc": bson.M{"readers": 1}})
		if err != nil {
			return err
		}
		if u.MatchedCount != 1 {
			return errBusy
		}
	}
	spend, err := e.hold(ctx, a)
	if err != nil {
		return err
	}
	if _, err := e.c("intents").InsertOne(ctx, Intent{ID: id, Action: r.Action, Digest: r.Digest, Versions: vs, Changes: o.Changes, DiffSum: sum, Spend: spend,
		Attempts: 1, Lease: e.lease(), State: "open", At: time.Now().UTC()}); err != nil {
		return err
	}
	return e.move(ctx, id, []Phase{Ready}, bson.M{"phase": Sending, "versions": vs, "changes": o.Changes, "diff_sum": sum, "ruling": r, "digest": r.Digest}, "sending", "executor", r.Digest)
}

func sameFields(a, b []state.Change) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a { // both are sorted
		if a[i].Record != b[i].Record || a[i].Field != b[i].Field {
			return false
		}
	}
	return true
}

// voted counts distinct people whose passkeys verify against exactly this action and diff.
func (e *Executor) voted(ctx context.Context, a Action, need int) error {
	if need == 0 {
		return nil
	}
	people := map[string]bool{}
	for _, v := range a.Votes {
		s := v.Statement
		if s.Kind != "approve" || s.Action != a.ID || s.Digest != a.Action.Digest() || s.DiffSum != a.DiffSum || v.By == a.Agent {
			continue
		}
		p, err := e.enrolled(ctx, v)
		if err == nil && approve.Verify(e.Reg, v, p) == nil {
			people[v.By] = true
		}
	}
	if len(people) < need {
		return no("only %d of %d approvals are valid", len(people), need)
	}
	return nil
}

// cool starts a delay only once every approval is verified, and remembers that in a collection the
// gateway cannot write. It reports whether the delay is over.
func (e *Executor) cool(ctx context.Context, a Action, r policy.Ruling) (bool, error) {
	if r.CoolSecs == 0 {
		return true, nil
	}
	id := a.ID + "/" + a.Action.Digest() + "/" + a.DiffSum
	c, err := one[struct {
		Until time.Time `bson:"until"`
	}](ctx, e.c("cooling"), id)
	if err == nil {
		return !time.Now().Before(c.Until), nil
	}
	if !errors.Is(err, ErrNotFound) {
		return false, err
	}
	if r.Decision.Verdict == evidence.Deny {
		return true, nil // reserve will refuse it
	}
	until := time.Now().Add(time.Duration(r.CoolSecs) * time.Second)
	return false, e.tx(ctx, func(ctx context.Context) error {
		if err := e.voted(ctx, a, r.Approvals); err != nil {
			return err
		}
		if _, err := e.c("cooling").InsertOne(ctx, bson.M{"_id": id, "until": until}); err != nil {
			return err
		}
		return e.move(ctx, a.ID, []Phase{Ready}, bson.M{"not_before": until}, "cooling", "executor", until.UTC().Format(time.RFC3339))
	})
}

// hold moves money into escrow and counts it against every daily limit, in the same transaction.
func (e *Executor) hold(ctx context.Context, a Action) ([]string, error) {
	fund, amt := state.Tools[a.Action.Tool].Escrow(a.Action.Args)
	if amt == 0 {
		return nil, nil
	}
	day, l := time.Now().UTC().Format("2006-01-02"), e.Reg.Limits
	var keys []string
	for _, x := range []struct {
		k          string
		cap, count int64
	}{{"agent/" + a.Agent, l.AgentDay, l.CountDay}, {"account/" + a.Action.Args["account"], l.AccountDay, l.CountDay}, {"all", l.TotalDay, 1 << 40}} {
		k := day + "/" + x.k
		if _, err := e.c("spend").UpdateOne(ctx, bson.M{"_id": k}, bson.M{"$setOnInsert": bson.M{"pence": int64(0), "n": int64(0)}}, options.UpdateOne().SetUpsert(true)); err != nil {
			return nil, err
		}
		u, err := e.c("spend").UpdateOne(ctx, bson.M{"_id": k, "pence": bson.M{"$lte": x.cap - amt}, "n": bson.M{"$lt": x.count}}, bson.M{"$inc": bson.M{"pence": amt, "n": int64(1)}})
		if err != nil {
			return nil, err
		}
		if u.MatchedCount != 1 {
			return nil, no("daily limit reached for %s", x.k)
		}
		keys = append(keys, k)
	}
	u, err := e.c("funds").UpdateOne(ctx, bson.M{"_id": fund, "available": bson.M{"$gte": amt}}, bson.M{"$inc": bson.M{"available": -amt, "held": amt}})
	if err != nil {
		return nil, err
	}
	if u.MatchedCount != 1 {
		return nil, no("insufficient funds")
	}
	return keys, e.outbox(ctx, "hold", a.ID, fund, amt)
}

// refresh rehearses again after a record moved. Approvals covered other changes, so they are dropped.
func (e *Executor) refresh(ctx context.Context, a Action) error {
	o, vs, err := e.rehearse(ctx, e.Runner, a.ID, a.Action)
	if err != nil {
		return err
	}
	set := bson.M{"phase": Held, "reason": "records changed; approve again", "changes": o.Changes, "versions": vs, "diff_sum": state.DiffDigest(o.Changes)}
	if o.Error != "" {
		set = bson.M{"phase": Aborted, "reason": "rehearsal failed: " + o.Error}
	}
	return e.tx(ctx, func(ctx context.Context) error {
		return e.move(ctx, a.ID, []Phase{Ready}, set, "rehearsed-again", "executor", fmt.Sprint(set["reason"]))
	})
}

func (e *Executor) send(ctx context.Context, it Intent) error {
	eff := state.Tools[it.Action.Tool].External(it.Action.Args)
	if eff != nil {
		sc, stop := context.WithTimeout(ctx, e.SendTimeout)
		sc, sp := telemetry.Start(sc, "bank.send", attribute.String("action", it.ID), attribute.String("provider", eff.Provider))
		defer sp.End()
		t := time.Now()
		err := e.Sender.Send(sc, eff.Provider, it.ID, eff.Payload)
		stop()
		metrics.SendSeconds.Observe(time.Since(t).Seconds())
		if e.crash("after-send") {
			return errCrash
		}
		switch {
		case err == nil:
			metrics.Sends.WithLabelValues("ok").Inc()
		case errors.Is(err, bank.ErrRejected) && it.Attempts == 1:
			metrics.Sends.WithLabelValues("rejected").Inc()
			return e.release(ctx, it, Sending, "provider rejected it", "executor")
		case eff.Idempotent && it.Attempts < maxAttempts:
			metrics.Sends.WithLabelValues("retry").Inc()
			slog.Warn("send will be retried", "action", it.ID, "attempt", it.Attempts, "err", err)
			return nil // same key is retried by Sweep once the lease ends
		default:
			metrics.Sends.WithLabelValues("unclear").Inc()
			slog.Warn("send outcome unclear; parked", "action", it.ID, "err", err)
			return e.park(ctx, it.ID, "provider gave no clear answer")
		}
	}
	return e.settle(ctx, it, Sending, "executor")
}

func (e *Executor) park(ctx context.Context, id, why string) error {
	return e.tx(ctx, func(ctx context.Context) error {
		if err := e.end(ctx, id, "open", "parked"); err != nil {
			return err
		}
		return e.move(ctx, id, []Phase{Sending}, bson.M{"phase": Unknown, "reason": why}, "unknown", "executor", why)
	})
}

var errMismatch = errors.New("commit did not match rehearsal")

func was(p Phase) string {
	if p == Unknown {
		return "parked"
	}
	return "open"
}

// settle applies exactly the reserved changes and unlocks.
func (e *Executor) settle(ctx context.Context, it Intent, from Phase, by string) error {
	tool := state.Tools[it.Action.Tool]
	err := e.tx(ctx, func(ctx context.Context) error {
		if err := e.end(ctx, it.ID, was(from), "settled"); err != nil {
			return err
		}
		for _, id := range tool.Writes(it.Action.Args) {
			set := bson.M{}
			f := bson.M{"_id": id, "lock": it.ID, "v": it.Versions[id]}
			for _, c := range it.Changes {
				if c.Record == id {
					set["data."+c.Field] = c.After
					if c.Before != "" {
						f["data."+c.Field] = c.Before
					}
				}
			}
			up := bson.M{"$inc": bson.M{"v": 1}, "$unset": bson.M{"lock": ""}}
			if len(set) > 0 {
				up["$set"] = set
			}
			u, err := e.c("records").UpdateOne(ctx, f, up)
			if err != nil {
				return err
			}
			if u.MatchedCount != 1 {
				return errMismatch
			}
		}
		if err := e.unread(ctx, it); err != nil {
			return err
		}
		if fund, amt := tool.Escrow(it.Action.Args); amt > 0 {
			if _, err := e.c("funds").UpdateOne(ctx, bson.M{"_id": fund}, bson.M{"$inc": bson.M{"held": -amt}}); err != nil {
				return err
			}
			if err := e.outbox(ctx, "settle", it.ID, fund, amt); err != nil {
				return err
			}
		}
		return e.move(ctx, it.ID, []Phase{from}, bson.M{"phase": Settled, "settled_at": time.Now().UTC()}, "settled", by, it.DiffSum)
	})
	if errors.Is(err, errMismatch) {
		if from == Unknown {
			return e.incident(ctx, "settle", it.ID, "records do not match what was reserved")
		}
		return e.park(ctx, it.ID, "commit did not match rehearsal")
	}
	if err == nil {
		metrics.Settled.Inc()
	}
	return err
}

func (e *Executor) unread(ctx context.Context, it Intent) error {
	for _, id := range state.Tools[it.Action.Tool].Reads(it.Action.Args) {
		if _, err := e.c("records").UpdateOne(ctx, bson.M{"_id": id, "readers": bson.M{"$gt": 0}}, bson.M{"$inc": bson.M{"readers": -1}}); err != nil {
			return err
		}
	}
	return nil
}

// release returns money, limits and locks. The mandate stays used.
func (e *Executor) release(ctx context.Context, it Intent, from Phase, why, by string) error {
	err := e.tx(ctx, func(ctx context.Context) error {
		cur, err := one[Intent](ctx, e.c("intents"), it.ID)
		if err != nil {
			return err
		}
		if cur.Attempts != it.Attempts { // another worker has retried
			return ErrConflict
		}
		if err := e.end(ctx, it.ID, was(from), "released"); err != nil {
			return err
		}
		if _, err := e.c("records").UpdateMany(ctx, bson.M{"lock": it.ID}, bson.M{"$unset": bson.M{"lock": ""}}); err != nil {
			return err
		}
		if err := e.unread(ctx, it); err != nil {
			return err
		}
		if fund, amt := state.Tools[it.Action.Tool].Escrow(it.Action.Args); amt > 0 {
			if _, err := e.c("funds").UpdateOne(ctx, bson.M{"_id": fund}, bson.M{"$inc": bson.M{"held": -amt, "available": amt}}); err != nil {
				return err
			}
			if err := e.outbox(ctx, "release", it.ID, fund, amt); err != nil {
				return err
			}
			for _, k := range cur.Spend {
				if _, err := e.c("spend").UpdateOne(ctx, bson.M{"_id": k}, bson.M{"$inc": bson.M{"pence": -amt, "n": int64(-1)}}); err != nil {
					return err
				}
			}
		}
		return e.move(ctx, it.ID, []Phase{from}, bson.M{"phase": Aborted, "reason": why}, "aborted", by, why)
	})
	if err == nil {
		metrics.Released.Inc()
	}
	return err
}

// each runs f over items with bounded parallelism.
func each[T any](n int, items []T, f func(T) error) error {
	var mu sync.Mutex
	var errs []error
	var wg sync.WaitGroup
	slot := make(chan struct{}, max(n, 1))
	for _, x := range items {
		wg.Add(1)
		slot <- struct{}{}
		go func() {
			defer func() { <-slot; wg.Done() }()
			if err := f(x); err != nil && !errors.Is(err, ErrConflict) { // a conflict means another worker did it
				mu.Lock()
				errs = append(errs, err)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return errors.Join(errs...)
}
