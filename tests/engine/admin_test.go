package engine_test

import (
	"errors"
	"testing"
	"time"

	"foresight/src/engine"
	"foresight/src/sign"
	"foresight/tests/rig"
)

// The gateway's login may file changes, but only administrator-signed ones are ever applied, and each once.
func TestOnlySignedChangesApply(t *testing.T) {
	r := rig.New(t)
	r.Funds(100000, 0)
	ready := r.Propose(r.Invoice("a1"), engine.Ready)
	now := time.Now().UnixMilli()
	forged := engine.Deposit{ID: "evil", Fund: "main", Pence: 1 << 30, At: now}
	forged.Sig = sign.Sign(r.Keys["bot"], "deposit", forged.Body())
	if r.In.SubmitDeposit(ctx, forged) == nil {
		t.Fatal("gateway filed a deposit nobody trusted signed")
	}
	_, err := r.In.DB.Collection("deposits").InsertOne(ctx, forged) // straight into the database
	r.Ok(err)
	fr := engine.RecordPut{ID: "evilr", Record: "payees/acme", Data: map[string]string{"account": "GB99EVIL"}, At: now}
	fr.Sig = sign.Sign(r.Keys["bot"], "record", fr.Body())
	if r.In.SubmitRecord(ctx, fr) == nil {
		t.Fatal("gateway filed a record change nobody trusted signed")
	}
	_, err = r.In.DB.Collection("record_puts").InsertOne(ctx, fr)
	r.Ok(err)
	if r.Ex.Sweep(ctx) == nil {
		t.Fatal("forged changes were not reported")
	}
	// The same sweep still sent the ready payment: junk filings cannot stall the executor.
	r.Phase(ready.ID, engine.Settled)
	if err := r.Ex.Sweep(ctx); err != nil {
		t.Fatalf("a rejected filing was reported again: %v", err)
	}
	if inc, _ := r.In.Incidents(ctx); len(inc) < 2 {
		t.Fatalf("forged filings were not recorded as incidents: %d", len(inc))
	}
	if done, why, _ := r.In.Applied(ctx, "deposit", "evil"); done || why == "" {
		t.Fatal("a rejected deposit was reported as applied")
	}
	r.Funds(99000, 0)
	if rec, _ := r.In.Record(ctx, "payees/acme"); rec.Data["account"] != "GB12ACME" {
		t.Fatal("forged record change applied")
	}
	// A genuine deposit applies once, however often it is filed or swept.
	d := engine.Deposit{ID: "d1", Fund: "main", Pence: 500, At: now}
	d.Sig = sign.Sign(r.Keys["admin"], "deposit", d.Body())
	r.Ok(r.In.SubmitDeposit(ctx, d))
	if r.In.SubmitDeposit(ctx, d) == nil {
		t.Fatal("the same deposit was filed twice")
	}
	for i := 0; i < 3; i++ {
		r.Ex.ApplyDeposit(ctx, "d1")
		r.Ex.Sweep(ctx)
	}
	r.Funds(99500, 0)
}

func TestOlderRecordChangeNeverWins(t *testing.T) {
	r := rig.New(t)
	now := time.Now().UnixMilli()
	put := func(id, acc string, at int64) engine.RecordPut {
		p := engine.RecordPut{ID: id, Record: "payees/acme", Data: map[string]string{"account": acc}, At: at}
		p.Sig = sign.Sign(r.Keys["admin"], "record", p.Body())
		r.Ok(r.In.SubmitRecord(ctx, p))
		return p
	}
	put("old", "GB11OLD1", now-5000)
	put("new", "GB22NEW2", now+5000)
	r.Ok(r.Ex.ApplyRecord(ctx, "new"))
	r.Ok(r.Ex.ApplyRecord(ctx, "old")) // arrives late: recorded as used, but changes nothing
	if rec, _ := r.In.Record(ctx, "payees/acme"); rec.Data["account"] != "GB22NEW2" {
		t.Fatalf("an older change overwrote a newer one: %v", rec.Data)
	}
}

func TestRecordInUseWaitsForTheAction(t *testing.T) {
	r := rig.New(t)
	a := r.Propose(r.Invoice("w1"), engine.Ready)
	r.In.DB.Collection("records").UpdateOne(ctx, map[string]any{"_id": "payees/acme"}, map[string]any{"$set": map[string]any{"lock": "act_changing_it"}})
	if err := r.Record("payees/acme", map[string]string{"account": "GB33LATE"}); !errors.Is(err, engine.ErrConflict) {
		t.Fatalf("changed a record an action relies on: %v", err)
	}
	r.In.DB.Collection("records").UpdateOne(ctx, map[string]any{"_id": "payees/acme"}, map[string]any{"$unset": map[string]any{"lock": ""}})
	r.Ok(r.Ex.Sweep(ctx)) // applied once the record is free
	if rec, _ := r.In.Record(ctx, "payees/acme"); rec.Data["account"] != "GB33LATE" {
		t.Fatal("waiting change was never applied")
	}
	_ = a
}
