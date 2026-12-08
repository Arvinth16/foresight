package engine

import (
	"context"
	"strconv"
	"time"

	"foresight/src/state"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

// Moved lists what a payment provider moved in a time window: amount by Foresight action, and the ids of
// any transfers that name no Foresight action.
type Moved func(ctx context.Context, from, to time.Time) (map[string]int64, []string, error)

// ReconcileDay compares one UTC day of settled payments with the provider's own list for that day. The
// per-payment check (Reconcile) asks about each payment Foresight made; this asks the other way round, so
// money the provider moved that Foresight never decided (someone else using the key, a manual transfer)
// is found too. Each difference is an incident and stops further payments.
func (e *Executor) ReconcileDay(ctx context.Context, moved Moved, day time.Time) error {
	from := time.Date(day.Year(), day.Month(), day.Day(), 0, 0, 0, 0, time.UTC)
	to := from.Add(24 * time.Hour)
	// a transfer is made a moment after its intent: look an hour either side for this day's payments
	got, foreign, err := moved(ctx, from.Add(-time.Hour), to.Add(time.Hour))
	if err != nil {
		return err
	}
	its, err := many[Intent](ctx, e.c("intents"), bson.M{"at": bson.M{"$gte": from.Add(-time.Hour), "$lt": to.Add(time.Hour)}})
	if err != nil {
		return err
	}
	want := map[string]int64{}
	inDay := map[string]bool{}
	for _, it := range its {
		eff := state.Tools[it.Action.Tool].External(it.Action.Args)
		if eff == nil || !eff.Idempotent {
			continue
		}
		inDay[it.ID] = !it.At.Before(from) && it.At.Before(to)
		if it.State == "settled" {
			want[it.ID], _ = strconv.ParseInt(eff.Payload["amount"], 10, 64)
		}
	}
	tag := from.Format("2006-01-02")
	for id, amt := range got {
		if w, ok := want[id]; !ok || w != amt {
			if err := e.alarm(ctx, id, "on "+tag+" the provider moved "+strconv.FormatInt(amt, 10)+" for an action Foresight did not settle at that amount"); err != nil {
				return err
			}
		}
	}
	for id, amt := range want {
		if _, ok := got[id]; !ok && inDay[id] {
			if err := e.alarm(ctx, id, "settled on "+tag+" for "+strconv.FormatInt(amt, 10)+" but the provider has no such transfer"); err != nil {
				return err
			}
		}
	}
	for _, tr := range foreign {
		if err := e.alarm(ctx, tr, "on "+tag+" the provider made a transfer Foresight did not ask for"); err != nil {
			return err
		}
	}
	return nil
}

// ProviderEvent records one verified provider webhook event, once: Stripe may deliver an event more than
// once and in any order. A reversal of a payment Foresight settled is an incident. It reports whether the
// event was new.
func (e *Executor) ProviderEvent(ctx context.Context, id, kind, reversed string) (bool, error) {
	_, err := e.c("provider_events").InsertOne(ctx, bson.M{"_id": id, "type": kind, "at": time.Now().UTC()})
	if mongo.IsDuplicateKeyError(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if reversed != "" {
		return true, e.incident(ctx, "provider", reversed, "the provider reversed a payment Foresight settled")
	}
	return true, nil
}
