package engine_test

import (
	"errors"
	"fmt"
	"math/rand"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"foresight/src/contract"
	"foresight/src/engine"
	"foresight/src/sign"
	"foresight/tests/rig"

	"go.mongodb.org/mongo-driver/v2/bson"
)

var ctx = rig.Ctx

func TestHappyPath(t *testing.T) {
	r := rig.New(t)
	a := r.Propose(r.Invoice("i1"), engine.Ready)
	r.Funds(100000, 0)
	r.Ok(r.Ex.Dispatch(ctx, a.ID))
	r.Phase(a.ID, engine.Settled)
	r.Funds(99000, 0)
	r.Ok(r.Ex.Dispatch(ctx, a.ID))
	if r.Bank.Count() != 1 {
		t.Fatal(r.Bank.Count())
	}
	r.Propose(a.Action, engine.Denied)
	p, err := r.In.Record(ctx, "payees/acme")
	r.Ok(err)
	if p.Lock != "" || p.V != 1 {
		t.Fatalf("payee locked or written by a payment that only reads it: lock %q v %d", p.Lock, p.V)
	}
}

func TestContractFloor(t *testing.T) {
	r := rig.New(t)
	good := rig.PayFields("i1", "5000")
	cut := func(f func(m map[string]contract.Field)) map[string]contract.Field {
		m := map[string]contract.Field{}
		for k, v := range good {
			m[k] = v
		}
		f(m)
		return m
	}
	for n, f := range map[string]map[string]contract.Field{
		"no account": cut(func(m map[string]contract.Field) { delete(m, "account") }),
		"fixed account": cut(func(m map[string]contract.Field) {
			m["account"] = contract.Field{Rule: contract.Fixed, Format: contract.Account, Value: "GB99EVIL"}
		}),
		"agent-chosen invoice": cut(func(m map[string]contract.Field) {
			m["invoice_id"] = contract.Field{Rule: contract.Agree, Format: contract.Text, Sources: []string{"po"}, K: 1}
		}),
		"extra field": cut(func(m map[string]contract.Field) {
			m["x"] = contract.Field{Rule: contract.Fixed, Format: contract.Text, Value: "x"}
		}),
		"text amount": cut(func(m map[string]contract.Field) {
			m["amount"] = contract.Field{Rule: contract.Fixed, Format: contract.Text, Value: "1"}
		}),
	} {
		c := r.Signed(contract.Contract{ID: "weak", TxKey: "i1", Tool: "pay_invoice", Fields: f})
		if r.In.PutContract(ctx, c) == nil {
			t.Errorf("%s: gateway accepted it", n)
		}
		// Even written straight into the database, policy must refuse it.
		r.In.DB.Collection("contracts").ReplaceOne(ctx, bson.M{"_id": "weak"}, c)
		r.In.DB.Collection("contracts").DeleteOne(ctx, bson.M{"_id": "weak"})
		r.In.DB.Collection("contracts").InsertOne(ctx, c)
		args := map[string]string{}
		for k := range f {
			args[k] = "GB99EVIL"
		}
		args["amount"], args["invoice_id"] = "5", "i1"
		in := contract.Action{ContractID: "weak", Tool: "pay_invoice", Args: args}
		if a, err := r.In.Propose(ctx, "bot", in, r.Sign("bot", in), ""); err != nil || a.Phase != engine.Denied || len(a.Ruling.Decision.Fields) != 1 || a.Ruling.Decision.Fields[0].Field != "mandate" {
			t.Errorf("%s: %s %v %v", n, a.Phase, err, a.Ruling.Decision)
		}
	}
}

func TestMandateAbuse(t *testing.T) {
	r := rig.New(t)
	in := r.Invoice("i1")
	forged := r.Signed(contract.Contract{ID: "f1", TxKey: "i1", Tool: "pay_invoice", Fields: rig.PayFields("i1", "5000")})
	raised := forged
	raised.Fields = rig.PayFields("i1", "900000")
	long := r.Signed(contract.Contract{ID: "f2", TxKey: "i1", Tool: "pay_invoice", Fields: rig.PayFields("i1", "5000"), IssuedAt: time.Now().Unix(), ExpiresAt: time.Now().Unix() + 90*86400})
	bySource := forged
	bySource.Sig = sign.Sign(r.Keys["po"], "mandate", bySource.Body())
	wrongKind := forged
	wrongKind.Sig = sign.Sign(r.Keys["treasury"], "anchor", wrongKind.Body())
	for n, c := range map[string]contract.Contract{"raised limit": raised, "90 days": long, "signed by a source": bySource, "signature for another purpose": wrongKind} {
		if r.In.PutContract(ctx, c) == nil {
			t.Errorf("%s accepted", n)
		}
		r.In.DB.Collection("contracts").DeleteOne(ctx, bson.M{"_id": c.ID})
		r.In.DB.Collection("contracts").InsertOne(ctx, c)
		x := contract.Action{ContractID: c.ID, Tool: in.Tool, Args: in.Args}
		if a, _ := r.In.Propose(ctx, "bot", x, r.Sign("bot", x), ""); a.Phase != engine.Denied {
			t.Errorf("%s reached %s", n, a.Phase)
		}
	}
	if a, _ := r.In.Propose(ctx, "bot", in, r.Sign("bot2", in), ""); a.Phase != engine.Denied {
		t.Error("another agent's signature accepted")
	}
	if _, err := r.In.Propose(ctx, "bot2", in, r.Sign("bot2", in), ""); !errors.Is(err, engine.ErrNotFound) {
		t.Error("another agent used the mandate")
	}
	a := r.Propose(in, engine.Ready)
	r.Ok(r.In.Revoke(ctx, "c-i1"))
	r.Ok(r.Ex.Dispatch(ctx, a.ID))
	r.Phase(a.ID, engine.Aborted)
	if r.Bank.Count() != 0 {
		t.Fatal("money left")
	}
}

func TestInjectedValues(t *testing.T) {
	r := rig.New(t)
	in := r.Invoice("i1")
	r.Propose(rig.With(in, "amount", "5001"), engine.Denied)
	r.Propose(rig.With(in, "payee_id", "evil"), engine.Denied)
	r.Propose(rig.With(in, "invoice_id", "i2"), engine.Denied)
	// An injected account is discarded: the action is rewritten to the trusted account, and a person
	// approves the rewrite. No approval can ever send the injected value.
	a := r.Propose(rig.With(in, "account", "GB99EVIL"), engine.Held)
	if a.Action.Args["account"] != "GB12ACME" || a.Asked.Args["account"] != "GB99EVIL" || a.Ruling.Decision.Verdict != "transform" {
		t.Fatalf("not rewritten: %+v", a.Action)
	}
	r.Ok(r.Vote("ann", a, "approve"))
	r.Ok(r.Ex.Dispatch(ctx, a.ID))
	r.Phase(a.ID, engine.Settled)
	if e := r.Bank.Effects(); len(e) != 1 || e[0]["account"] != "GB12ACME" || e[0]["amount"] != "1000" {
		t.Fatalf("wrong payment: %v", e)
	}
}

func TestSplittingAndLimits(t *testing.T) {
	r := rig.New(t) // 60000 a day
	for i := 0; i < 30; i++ {
		a := r.Propose(rig.With(r.Invoice(fmt.Sprintf("s%d", i)), "amount", "3000"), engine.Ready)
		r.Ok(r.Ex.Dispatch(ctx, a.ID))
	}
	if r.Bank.Count() != 20 {
		t.Fatalf("%d payments left, limit allows 20", r.Bank.Count())
	}
	r.Funds(40000, 0)
}

func TestLimitsHoldUnderConcurrency(t *testing.T) {
	r := rig.New(t)
	var ids []string
	for i := 0; i < 30; i++ {
		ids = append(ids, r.Propose(rig.With(r.Invoice(fmt.Sprintf("s%d", i)), "amount", "3000"), engine.Ready).ID)
	}
	var wg sync.WaitGroup
	for _, id := range ids {
		wg.Add(1)
		go func() { defer wg.Done(); r.Ex.Dispatch(ctx, id) }()
	}
	wg.Wait()
	for i := 0; i < 5; i++ {
		time.Sleep(300 * time.Millisecond)
		r.Ex.Sweep(ctx)
	}
	if r.Bank.Count() != 20 {
		t.Fatalf("%d payments left, limit allows 20", r.Bank.Count())
	}
	r.Funds(40000, 0)
}

func TestChangesBeforeCommit(t *testing.T) {
	for name, f := range map[string]func(*rig.Rig, engine.Action){
		"payee record": func(r *rig.Rig, a engine.Action) {
			r.Ok(r.Record("payees/acme", map[string]string{"account": "GB77NEW1"}))
		},
		"invoice": func(r *rig.Rig, a engine.Action) {
			r.Ok(r.Record("invoices/i1", map[string]string{"status": "void", "payee_id": "acme"}))
		},
		"anchor":    func(r *rig.Rig, a engine.Action) { r.Anchor("acme", "GB77NEW1", 2) },
		"withdrawn": func(r *rig.Rig, a engine.Action) { r.Anchor("acme", "", 2) },
		"evidence": func(r *rig.Rig, a engine.Action) {
			r.Claim("po", "i1", "payee_id", "other", 2)
			r.Claim("vendor", "i1", "payee_id", "other", 2)
		},
		"cancel":     func(r *rig.Rig, a engine.Action) { r.Ok(r.In.Cancel(ctx, a.ID, "ann")) },
		"kill all":   func(r *rig.Rig, a engine.Action) { r.Ok(r.In.Stop(ctx, "all", "drill")) },
		"kill agent": func(r *rig.Rig, a engine.Action) { r.Ok(r.In.Stop(ctx, "bot", "drill")) },
		"no funds": func(r *rig.Rig, a engine.Action) { // money leaves by other means
			r.In.DB.Collection("funds").UpdateOne(ctx, bson.M{"_id": "main"}, bson.M{"$inc": bson.M{"available": -99500}})
		},
		"tampered args": func(r *rig.Rig, a engine.Action) {
			r.In.DB.Collection("actions").UpdateOne(ctx, bson.M{"_id": a.ID}, bson.M{"$set": bson.M{"action.args.account": "GB99EVIL"}})
		},
		"forged agent": func(r *rig.Rig, a engine.Action) {
			r.In.DB.Collection("actions").UpdateOne(ctx, bson.M{"_id": a.ID}, bson.M{"$set": bson.M{"action.args.amount": "4999"}})
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := rig.New(t)
			a := r.Propose(r.Invoice("i1"), engine.Ready)
			f(r, a)
			r.Ok(r.Ex.Dispatch(ctx, a.ID))
			r.Phase(a.ID, engine.Aborted)
			if r.Bank.Count() != 0 {
				t.Fatal("money left")
			}
		})
	}
}

func TestTyposCanBeCorrected(t *testing.T) {
	r := rig.New(t)
	in := r.Invoice("i1")
	r.Claim("po", "i1", "payee_id", "acmee", 2)
	r.Claim("vendor", "i1", "payee_id", "acmee", 2)
	r.Propose(in, engine.Denied)
	r.Claim("po", "i1", "payee_id", "acme", 3)
	r.Claim("vendor", "i1", "payee_id", "acme", 3)
	r.Propose(in, engine.Ready)
	bad := r.Att("po", "i1", "payee_id", "evil", 4)
	bad.Value = "evil2"
	if r.In.PutEvidence(ctx, bad) == nil {
		t.Fatal("altered evidence accepted")
	}
	bad2 := r.Att("vendor", "i1", "payee_id", "evil", 4)
	bad2.Value = "evil2"
	r.In.DB.Collection("evidence").InsertOne(ctx, bad) // even if both reach the database
	r.In.DB.Collection("evidence").InsertOne(ctx, bad2)
	r.Propose(in, engine.Ready)
}

// A payment only reads its payee, so payments to one payee never wait on each other and an
// administrator's change is never blocked; instead nothing is sent to details that changed after the
// payment was ruled on. Before any attempt the money comes back; after one, people check the bank.
func TestPayeeChangeBeforeTheFirstSend(t *testing.T) {
	r := rig.New(t)
	a := r.Propose(r.Invoice("i1"), engine.Ready)
	r.Ex.Crash = func(p string) bool {
		if p == "after-intent" { // reserved, nothing sent yet: the administrator changes the payee now
			r.Ok(r.Record("payees/acme", map[string]string{"account": "GB77NEW"}))
		}
		return false
	}
	r.Ex.Dispatch(ctx, a.ID)
	r.Ex.Crash = nil
	if r.Bank.Count() != 0 {
		t.Fatal("sent to the payee's old details")
	}
	r.Phase(a.ID, engine.Aborted)
	r.Funds(100000, 0)
}

func TestPayeeChangeAfterAnAttempt(t *testing.T) {
	r := rig.New(t)
	a := r.Propose(r.Invoice("i1"), engine.Ready)
	r.Ex.Crash = func(p string) bool { return p == "after-intent" } // the worker stops; a retry will follow
	r.Ex.Dispatch(ctx, a.ID)
	r.Ex.Crash = nil
	r.Ok(r.Record("payees/acme", map[string]string{"account": "GB77NEW"})) // not blocked by the payment
	time.Sleep(500 * time.Millisecond)
	r.Ok(r.Ex.Sweep(ctx))
	if r.Bank.Count() != 0 {
		t.Fatal("a retry went to the payee's old details")
	}
	r.Phase(a.ID, engine.Unknown) // people look at the bank; the money stays held
	r.Funds(99000, 1000)
}

// Many payments to one payee run side by side and leave the payee's record untouched.
func TestPaymentsToOnePayeeDoNotWriteIt(t *testing.T) {
	r := rig.New(t)
	var ids []string
	for i := 0; i < 6; i++ {
		ids = append(ids, r.Propose(r.Invoice(fmt.Sprintf("p%d", i)), engine.Ready).ID)
	}
	var wg sync.WaitGroup
	for _, id := range ids {
		wg.Add(1)
		go func() { defer wg.Done(); r.Ex.Dispatch(ctx, id) }()
	}
	wg.Wait()
	for i := 0; i < 20 && r.Bank.Count() < 6; i++ {
		time.Sleep(200 * time.Millisecond)
		r.Ex.Sweep(ctx)
	}
	for _, id := range ids {
		r.Phase(id, engine.Settled)
	}
	p, err := r.In.Record(ctx, "payees/acme")
	r.Ok(err)
	if p.V != 1 || p.Lock != "" {
		t.Fatalf("payee record written by payments: v %d lock %q", p.V, p.Lock)
	}
}

func TestProviderFaults(t *testing.T) {
	for _, f := range []string{"drop", "lost", "slow"} {
		t.Run(f, func(t *testing.T) {
			r := rig.New(t)
			a := r.Propose(r.Invoice("i1"), engine.Ready)
			r.Bank.SetFault(func() string { return f })
			r.Ok(r.Ex.Dispatch(ctx, a.ID))
			r.Phase(a.ID, engine.Sending)
			r.Bank.SetFault(nil)
			time.Sleep(600 * time.Millisecond)
			r.Ok(r.Ex.Sweep(ctx))
			r.Phase(a.ID, engine.Settled)
			r.Funds(99000, 0)
			if r.Bank.Count() != 1 {
				t.Fatal(r.Bank.Count())
			}
		})
	}
	r := rig.New(t)
	a := r.Propose(r.Invoice("i1"), engine.Ready)
	r.Bank.SetFault(func() string { return "reject" })
	r.Ok(r.Ex.Dispatch(ctx, a.ID))
	r.Phase(a.ID, engine.Aborted)
	r.Funds(100000, 0)
}

func TestChaos(t *testing.T) {
	r := rig.New(t)
	r.Reg.Limits.AgentDay, r.Reg.Limits.AccountDay = 1000000, 1000000
	var mu sync.Mutex
	rng := rand.New(rand.NewSource(7))
	roll := func(p float64) bool { mu.Lock(); defer mu.Unlock(); return rng.Float64() < p }
	var calm atomic.Bool
	r.Ex.Crash = func(string) bool { return !calm.Load() && roll(.15) }
	r.Bank.SetFault(func() string {
		switch {
		case calm.Load():
		case roll(.15):
			return "drop"
		case roll(.15):
			return "lost"
		case roll(.1):
			return "slow"
		}
		return ""
	})
	var ids []string
	for i := 0; i < 60; i++ {
		ids = append(ids, r.Propose(r.Invoice(fmt.Sprintf("x%d", i)), engine.Ready).ID)
	}
	var wg sync.WaitGroup
	for k := 0; k < 4; k++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				r.Ex.Sweep(ctx)
				time.Sleep(30 * time.Millisecond)
			}
		}()
	}
	wg.Wait()
	calm.Store(true)
	for j := 0; j < 20; j++ {
		time.Sleep(200 * time.Millisecond)
		r.Ex.Sweep(ctx)
	}
	n := map[engine.Phase]int{}
	for _, id := range ids {
		a, err := r.In.Action(ctx, id)
		r.Ok(err)
		n[a.Phase]++
	}
	t.Logf("%v payments=%d", n, r.Bank.Count())
	if n[engine.Settled] != 60 || r.Bank.Count() != 60 {
		t.Fatal("money and ledger disagree")
	}
	r.Funds(40000, 0)
	for k := 0; k < 3; k++ {
		r.Ok(r.Ex.Reconcile(ctx))
	}
	if x, _ := r.In.Incidents(ctx); len(x) != 0 {
		t.Fatal(x)
	}
}
