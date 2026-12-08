package engine

import (
	"context"
	"errors"
	"foresight/src/bank"
	"foresight/src/metrics"
	"foresight/src/state"
	"foresight/src/telemetry"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.opentelemetry.io/otel/attribute"
	"log/slog"
	"time"
)

func (e *Executor) send(ctx context.Context, it Intent) error {
	eff := state.Tools[it.Action.Tool].External(it.Action.Args)
	if eff != nil {
		if stale, err := e.readsChanged(ctx, it); err != nil {
			return err
		} else if stale && it.Attempts == 1 { // nothing has been sent: give the money back
			return e.release(ctx, it, Sending, "the payee's details changed before it was sent; propose it again", "executor")
		} else if stale { // an earlier attempt may have reached the bank: never re-send to the old details
			return e.park(ctx, it.ID, "the payee's details changed after an earlier attempt; check the bank")
		}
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

// readsChanged reports whether a record the payment read (its payee) has changed since it was reserved.
// A record part-way through being changed by another action is errBusy: the send is retried later.
func (e *Executor) readsChanged(ctx context.Context, it Intent) (bool, error) {
	rd := state.Tools[it.Action.Tool].Reads(it.Action.Args)
	if len(rd) == 0 {
		return false, nil
	}
	recs, err := many[state.Record](ctx, e.c("records"), bson.M{"_id": bson.M{"$in": rd}})
	if err != nil {
		return false, err
	}
	for _, r := range recs {
		if r.Lock != "" && r.Lock != it.ID {
			return false, errBusy
		}
		if r.V != it.Versions[r.ID] {
			return true, nil
		}
	}
	return len(recs) != len(rd), nil // a record that vanished has changed too
}

func (e *Executor) park(ctx context.Context, id, why string) error {
	return e.tx(ctx, func(ctx context.Context) error {
		if err := e.end(ctx, id, "open", "parked"); err != nil {
			return err
		}
		return e.move(ctx, id, []Phase{Sending}, bson.M{"phase": Unknown, "reason": why}, "unknown", "executor", why)
	})
}
