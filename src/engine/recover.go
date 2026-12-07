package engine

import (
	"context"
	"errors"
	"time"

	"foresight/src/approve"
	"foresight/src/bank"
	"foresight/src/state"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// Sweep recovers work left by crashed workers, starts anything due, and closes resolved unknowns.
// Anything already decided is recovered from the executor's own intents, never from the shared record.
func (e *Executor) Sweep(ctx context.Context) error {
	admin := e.ApplyAdmin(ctx) // filed changes come through the gateway: a bad one must not stall recovery
	now := time.Now()
	lim := options.Find().SetLimit(500)
	stale, err := many[Action](ctx, e.c("actions"), bson.M{"phase": Proposed, "created_at": bson.M{"$lte": now.Add(-2 * time.Minute)}}, lim)
	if err != nil {
		return err
	}
	for _, a := range stale { // the gateway died mid-rehearsal; nothing had happened
		e.tx(ctx, func(ctx context.Context) error {
			return e.move(ctx, a.ID, []Phase{Proposed}, bson.M{"phase": Aborted, "reason": "rehearsal interrupted"}, "aborted", "executor", "rehearsal interrupted")
		})
	}
	due, err := many[Action](ctx, e.c("actions"), bson.M{"phase": Ready, "not_before": bson.M{"$lte": now}}, lim)
	if err != nil {
		return err
	}
	if ids, err := e.waiting(ctx); err == nil { // held with votes, or cancelled: admit moves them on
		for _, id := range ids {
			due = append(due, Action{ID: id})
		}
	}
	// One bad action must not stop the recovery of money already on its way.
	first := each(e.Workers, due, func(a Action) error { return e.Dispatch(ctx, a.ID) })
	open, err := many[Intent](ctx, e.c("intents"), bson.M{"$or": bson.A{bson.M{"state": "open", "lease": bson.M{"$lte": now}}, bson.M{"state": "parked"}}}, lim)
	if err != nil {
		return err
	}
	return errors.Join(admin, first, each(e.Workers, open, func(it Intent) error {
		if it.State == "parked" {
			return e.resolve(ctx, it)
		}
		eff := state.Tools[it.Action.Tool].External(it.Action.Args)
		if eff != nil && !eff.Idempotent {
			return e.park(ctx, it.ID, "worker stopped mid-send")
		}
		r, err := e.c("intents").UpdateOne(ctx, bson.M{"_id": it.ID, "state": "open", "lease": it.Lease},
			bson.M{"$set": bson.M{"lease": e.lease()}, "$inc": bson.M{"attempts": 1}})
		if err != nil || r.MatchedCount != 1 {
			return err
		}
		it.Attempts++
		return e.send(ctx, it)
	}))
}

// resolve closes an unknown outcome once two people agree on what happened.
func (e *Executor) resolve(ctx context.Context, it Intent) error {
	a, err := e.Action(ctx, it.ID)
	if err != nil {
		return err
	}
	for _, kind := range []string{"happened", "not-happened"} {
		people := map[string]bool{}
		for _, v := range a.Votes {
			if v.Statement.Kind != kind || v.Statement.Action != it.ID || v.Statement.Digest != it.Digest || v.Statement.DiffSum != it.DiffSum {
				continue
			}
			p, err := e.enrolled(ctx, v)
			if err == nil && approve.Verify(e.Reg, v, p) == nil {
				people[v.By] = true
			}
		}
		if len(people) < 2 {
			continue
		}
		if kind == "happened" {
			return e.settle(ctx, it, Unknown, "two people")
		}
		// "It never arrived" gives the money back, which is only safe once no order still in flight can
		// be accepted: the last send was before the lease ended, and the bank refuses orders older than
		// MaxOrderAge (twice that allows for the two clocks disagreeing). Found with tla/Commit.tla.
		if time.Now().Before(it.Lease.Add(2 * bank.MaxOrderAge)) {
			return nil // a later sweep releases it
		}
		return e.release(ctx, it, Unknown, "two people confirmed it was not delivered", "two people")
	}
	return nil
}
