package engine_test

import (
	"context"
	"testing"
	"time"

	"foresight/src/engine"
	"foresight/tests/rig"
)

// The daily check finds what the per-payment check cannot: money the provider moved that Foresight never
// decided, and a payment settled here that the provider does not have by the end of the day.
func TestReconcileDay(t *testing.T) {
	r := rig.New(t)
	a := r.Propose(r.Invoice("d1"), engine.Ready)
	r.Ok(r.Ex.Dispatch(ctx, a.ID))
	r.Phase(a.ID, engine.Settled)
	day := time.Now().UTC()
	same := func(context.Context, time.Time, time.Time) (map[string]int64, []string, error) {
		return map[string]int64{a.ID: 1000}, nil, nil
	}
	r.Ok(r.Ex.ReconcileDay(ctx, same, day))
	if x, _ := r.In.Incidents(ctx); len(x) != 0 {
		t.Fatalf("a matching day raised %v", x)
	}
	for name, moved := range map[string]engine.Moved{
		"a transfer Foresight did not ask for": func(context.Context, time.Time, time.Time) (map[string]int64, []string, error) {
			return map[string]int64{a.ID: 1000}, []string{"tr_manual"}, nil
		},
		"a settled payment the provider lacks": func(context.Context, time.Time, time.Time) (map[string]int64, []string, error) {
			return map[string]int64{}, nil, nil
		},
		"a different amount": func(context.Context, time.Time, time.Time) (map[string]int64, []string, error) {
			return map[string]int64{a.ID: 9000}, nil, nil
		},
	} {
		r.In.DB.Collection("incidents").Drop(ctx)
		r.Ok(r.Ex.ReconcileDay(ctx, moved, day))
		if x, _ := r.In.Incidents(ctx); len(x) != 1 {
			t.Errorf("%s: %d incidents", name, len(x))
		}
	}
}

func TestProviderEventsAreRecordedOnce(t *testing.T) {
	r := rig.New(t)
	if n, err := r.Ex.ProviderEvent(ctx, "evt_1", "transfer.created", ""); err != nil || !n {
		t.Fatal(n, err)
	}
	if n, err := r.Ex.ProviderEvent(ctx, "evt_1", "transfer.created", ""); err != nil || n {
		t.Fatal("a repeated event was handled twice", n, err)
	}
	r.Ok(func() error { _, err := r.Ex.ProviderEvent(ctx, "evt_2", "transfer.reversed", "act_x"); return err }())
	if x, _ := r.In.Incidents(ctx); len(x) != 1 || x[0].Kind != "provider" {
		t.Fatalf("a reversal must be an incident: %v", x)
	}
}
