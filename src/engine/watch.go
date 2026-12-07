package engine

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"foresight/src/metrics"
	"maps"
	"time"

	"foresight/src/audit"
	"foresight/src/state"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// Incident is something a person must look at.
type Incident struct {
	ID     string    `json:"id" bson:"_id"`
	Kind   string    `json:"kind" bson:"kind"`
	Detail string    `json:"detail" bson:"detail"`
	At     time.Time `json:"at" bson:"at"`
}

func (s *Store) incident(ctx context.Context, kind, action, detail string) error {
	u, err := s.c("incidents").UpdateOne(ctx, bson.M{"_id": kind + "/" + action}, bson.M{"$setOnInsert": bson.M{"kind": kind, "detail": detail, "at": time.Now().UTC()}}, options.UpdateOne().SetUpsert(true))
	if err == nil && u.UpsertedCount > 0 {
		metrics.Incidents.WithLabelValues(kind).Inc()
	}
	return err
}

func (s *Store) Incidents(ctx context.Context) ([]Incident, error) {
	return many[Incident](ctx, s.c("incidents"), bson.M{}, options.Find().SetSort(bson.M{"at": -1}).SetLimit(100))
}

// ProviderLag is how long a payment provider may take to show a payment in its own records. Asking sooner
// raised a false "the bank does not have it" under load in testing, and the same lag could hide a real
// payment the executor recorded as stopped.
var ProviderLag = 2 * time.Minute

// ProviderMissing is how long a payment we made must stay absent from the provider's records, across fresh
// lookups on every pass, before it is an incident. Finding a payment is proof; not finding one is not:
// in testing, Stripe's listing still lacked 9 of 300 payments two minutes after it had confirmed them.
var ProviderMissing = 10 * time.Minute

// Reconcile compares the executor's own intents with the bank and with the shared record, and stops
// everything if they disagree. Editing the shared record cannot hide a payment from it.
func (e *Executor) Reconcile(ctx context.Context) error {
	its, err := many[Intent](ctx, e.c("intents"), bson.M{"checked": false}, options.Find().SetLimit(500))
	if err != nil {
		return err
	}
	err = each(e.Workers, its, func(it Intent) error {
		a, err := e.Action(ctx, it.ID)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		want := map[string]Phase{"open": Sending, "parked": Unknown, "settled": Settled, "released": Aborted}[it.State]
		why := ""
		done := it.State == "settled" || it.State == "released"
		if a.Phase != want || a.Action.Digest() != it.Digest {
			cur, err := one[Intent](ctx, e.c("intents"), it.ID)
			if err != nil {
				return err
			}
			if cur.State != it.State { // it moved while we looked
				return nil
			}
			why = "the shared record does not match what the executor did"
		}
		eff := state.Tools[it.Action.Tool].External(it.Action.Args)
		if why == "" && done && eff != nil && eff.Idempotent { // only the bank can be asked
			if time.Since(it.At) < ProviderLag { // its records may not show a payment this recent yet
				return nil // left unchecked: asked again on a later pass
			}
			known, payload, err := e.Sender.Known(ctx, it.ID)
			if err != nil {
				return err
			}
			switch {
			case it.State == "settled" && !known && time.Since(it.At) < ProviderMissing:
				return nil // not yet: asked again on the next pass
			case it.State == "settled" && !known:
				why = "we recorded a payment the bank does not have"
			case it.State == "settled" && !maps.Equal(payload, eff.Payload):
				why = "the bank paid something else"
			case it.State == "released" && known:
				why = "the bank paid something we recorded as stopped"
			}
		}
		if why != "" {
			if err := e.alarm(ctx, it.ID, why); err != nil {
				return err
			}
			done = true
		}
		if !done {
			return nil
		}
		_, err = e.c("intents").UpdateOne(ctx, bson.M{"_id": it.ID}, bson.M{"$set": bson.M{"checked": true}})
		return err
	})
	if err != nil {
		return err
	}
	// The other direction: something claims to be moving, or done, that the executor never decided.
	as, err := many[Action](ctx, e.c("actions"), bson.M{"phase": bson.M{"$in": bson.A{Sending, Unknown, Settled}}, "checked": bson.M{"$ne": true}}, options.Find().SetLimit(500))
	if err != nil {
		return err
	}
	return each(e.Workers, as, func(a Action) error {
		_, err := one[Intent](ctx, e.c("intents"), a.ID)
		if errors.Is(err, ErrNotFound) {
			if err := e.alarm(ctx, a.ID, "marked as "+string(a.Phase)+" but the executor never decided it"); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
		if a.Phase != Settled && err == nil {
			return nil
		}
		_, err = e.c("actions").UpdateOne(ctx, bson.M{"_id": a.ID}, bson.M{"$set": bson.M{"checked": true}})
		return err
	})
}

func (e *Executor) alarm(ctx context.Context, id, why string) error {
	if err := e.incident(ctx, "reconcile", id, why); err != nil {
		return err
	}
	return e.Stop(ctx, "all", "reconciliation mismatch on "+id)
}

// Sealer signs audit heads with a key no other service holds, into a database only it may write.
type Sealer struct {
	*Store
	Key crypto.Signer
}

// Seal signs new heads, but only where the chain still extends what was sealed before.
func (s *Sealer) Seal(ctx context.Context) (n int, err error) {
	cur, err := s.seals().Find(ctx, bson.M{})
	if err != nil {
		return 0, err
	}
	var old []audit.Seal
	if err := cur.All(ctx, &old); err != nil {
		return 0, err
	}
	have := map[string]audit.Seal{}
	for _, x := range old {
		have[x.Action] = x
	}
	as, err := many[Action](ctx, s.c("actions"), bson.M{}, options.Find().SetProjection(bson.M{"audit_n": 1, "audit_head": 1}))
	if err != nil {
		return 0, err
	}
	var errs []error
	seen := map[string]bool{}
	for _, a := range as {
		seen[a.ID] = true
		h, ok := have[a.ID]
		if ok && h.N == a.AuditN && h.Head == a.AuditHead || a.AuditN == 0 {
			continue
		}
		es, err := s.entries(ctx, a.ID)
		if err != nil {
			return n, err
		}
		var p *audit.Seal
		if ok {
			p = &h
		}
		if len(es) > 0 && int64(len(es)) > a.AuditN { // it moved while we looked; next pass will see it
			continue
		}
		if err := audit.Verify(es, a.AuditHead, p, s.Reg.Sealer); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", a.ID, err), s.incident(ctx, "audit", a.ID, err.Error()))
			continue
		}
		sl := audit.Seal{Action: a.ID, N: a.AuditN, Head: a.AuditHead}.Signed(s.Key)
		if sl.Sig == "" { // Vault unreachable or sealed: write nothing, seal it on a later pass
			errs = append(errs, fmt.Errorf("%s: could not sign the seal", a.ID))
			continue
		}
		if _, err := s.seals().ReplaceOne(ctx, bson.M{"_id": a.ID}, sl, options.Replace().SetUpsert(true)); err != nil {
			return n, err
		}
		n++
	}
	for id := range have {
		if !seen[id] {
			errs = append(errs, fmt.Errorf("%s: sealed action disappeared", id), s.incident(ctx, "audit", id, "sealed action disappeared"))
		}
	}
	return n, errors.Join(errs...)
}
