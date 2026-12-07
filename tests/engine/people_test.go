package engine_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"foresight/src/approve"
	"foresight/src/contract"
	"foresight/src/engine"
	"foresight/src/evidence"
	"foresight/src/sign"
	"foresight/tests/rig"

	"go.mongodb.org/mongo-driver/v2/bson"
)

// risky is a payment whose evidence is too thin, so two people must agree.
func risky(r *rig.Rig, id string) engine.Action {
	r.Invoice(id)
	r.Claim("po", id, "payee_id", "other", 2)
	r.Claim("vendor", id, "payee_id", "third", 2)
	in := contract.Action{ContractID: "c-" + id, Tool: "pay_invoice", Args: map[string]string{"invoice_id": id, "payee_id": "acme", "amount": "1000", "account": "GB12ACME"}}
	return r.Propose(in, engine.Held)
}

func TestTwoPeople(t *testing.T) {
	r := rig.New(t)
	a := risky(r, "i1")
	r.Ok(r.Vote("ann", a, "approve"))
	r.Ok(r.Vote("ann", a, "approve")) // the same person twice is one person
	r.Phase(a.ID, engine.Held)
	r.Ok(r.Vote("ben", a, "approve"))
	r.Phase(a.ID, engine.Ready)
	r.Ok(r.Ex.Dispatch(ctx, a.ID))
	r.Phase(a.ID, engine.Settled)
}

func TestForgedApprovals(t *testing.T) {
	r := rig.New(t)
	a := risky(r, "i1")
	b := risky(r, "i2")
	p := r.Pass["ann"]
	s := r.Statement(a, "approve")
	other := r.Statement(b, "approve")
	old := s
	old.Expires = time.Now().Unix() - 1
	far := s
	far.Expires = time.Now().Add(48 * time.Hour).Unix()
	diff := s
	diff.DiffSum = "x"
	for n, v := range map[string]approve.Vote{
		"other action":      {By: "ann", Cred: p.ID, Statement: s, Assertion: p.Assert(other, "http://localhost:8090", 5)},
		"other diff":        {By: "ann", Cred: p.ID, Statement: diff, Assertion: p.Assert(diff, "http://localhost:8090", 5)},
		"phishing origin":   {By: "ann", Cred: p.ID, Statement: s, Assertion: p.Assert(s, "http://localhost.evil.com", 5)},
		"no verification":   {By: "ann", Cred: p.ID, Statement: s, Assertion: p.Assert(s, "http://localhost:8090", 1)},
		"someone else's":    {By: "ben", Cred: p.ID, Statement: s, Assertion: p.Assert(s, "http://localhost:8090", 5)},
		"expired":           {By: "ann", Cred: p.ID, Statement: old, Assertion: p.Assert(old, "http://localhost:8090", 5)},
		"far future":        {By: "ann", Cred: p.ID, Statement: far, Assertion: p.Assert(far, "http://localhost:8090", 5)},
		"empty":             {By: "ann", Cred: p.ID, Statement: s},
		"wrong kind replay": {By: "ann", Cred: p.ID, Statement: r.Statement(a, "happened"), Assertion: p.Assert(s, "http://localhost:8090", 5)},
	} {
		if r.In.Vote(ctx, a.ID, v) == nil {
			t.Errorf("%s accepted", n)
		}
	}
	r.Phase(a.ID, engine.Held)
}

// A fully compromised gateway can write anything to the actions collection. It still cannot pay.
func TestCompromisedGateway(t *testing.T) {
	for name, f := range map[string]func(*rig.Rig, engine.Action) bson.M{
		"skip approval": func(r *rig.Rig, a engine.Action) bson.M { return bson.M{"phase": engine.Ready} },
		"one real vote": func(r *rig.Rig, a engine.Action) bson.M {
			return bson.M{"phase": engine.Ready, "votes": []approve.Vote{r.Ballot("ann", a, "approve")}}
		},
		"another approver's passkey, own assertion": func(r *rig.Rig, a engine.Action) bson.M {
			v := r.Ballot("ann", a, "approve")
			w := v // names ben and ben's real passkey, but carries ann's assertion
			w.By, w.Cred = "ben", r.Pass["ben"].ID
			return bson.M{"phase": engine.Ready, "votes": []approve.Vote{v, w}}
		},
		"one vote copied": func(r *rig.Rig, a engine.Action) bson.M {
			v := r.Ballot("ann", a, "approve")
			w := v
			w.By = "ben"
			return bson.M{"phase": engine.Ready, "votes": []approve.Vote{v, w}}
		},
		"own passkey": func(r *rig.Rig, a engine.Action) bson.M {
			m := r.Enrol("mallory")                  // the rig signs as the administrator; undo that, then forge as the attacker would
			real, _ := r.In.Passkeys(ctx, "mallory") // her real key, so her assertion verifies; only the enrolment is forged
			r.In.DB.Collection("enrolments").DeleteMany(ctx, bson.M{"cred": m.ID})
			fake := approve.Passkey{ID: m.ID, User: "mallory", Key: real[0].Key}
			fake.Sig = sign.Sign(r.Keys["po"], "passkey", fake.Body())
			r.In.DB.Collection("enrolments").InsertOne(ctx, bson.M{"_id": m.ID + "/x", "cred": m.ID, "passkey": fake})
			return bson.M{"phase": engine.Ready, "votes": []approve.Vote{r.Ballot("ann", a, "approve"), r.Ballot("mallory", a, "approve")}}
		},
		"forged ruling": func(r *rig.Rig, a engine.Action) bson.M {
			x := a.Ruling
			x.Approvals, x.Decision.Verdict = 0, evidence.Allow
			x.Sig = sign.Sign(r.Keys["bot"], "ruling", x.Body())
			return bson.M{"phase": engine.Ready, "ruling": x}
		},
		"approval then other changes": func(r *rig.Rig, a engine.Action) bson.M {
			return bson.M{"phase": engine.Ready, "diff_sum": "abc", "votes": []approve.Vote{r.Ballot("ann", a, "approve"), r.Ballot("ben", a, "approve")}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := rig.New(t)
			a := risky(r, "i1")
			set := f(r, a)
			if vs, ok := set["votes"].([]approve.Vote); ok { // votes live in their own insert-only collection
				for i, v := range vs {
					r.In.DB.Collection("votes").InsertOne(ctx, bson.M{"_id": fmt.Sprintf("%s/forged%d", a.ID, i), "action": a.ID, "by": v.By, "at": time.Now(), "vote": v})
				}
				delete(set, "votes")
			}
			r.In.DB.Collection("actions").UpdateOne(ctx, bson.M{"_id": a.ID}, bson.M{"$set": set})
			r.Ex.Dispatch(ctx, a.ID)
			r.Ex.Sweep(ctx)
			if r.Bank.Count() != 0 {
				t.Fatal("money left")
			}
		})
	}
	t.Run("rewritten changes", func(t *testing.T) {
		r := rig.New(t)
		a := r.Propose(r.Invoice("i1"), engine.Ready)
		r.In.DB.Collection("actions").UpdateOne(ctx, bson.M{"_id": a.ID}, bson.M{"$set": bson.M{"changes": bson.A{bson.M{"record": "payees/acme", "field": "account", "before": "GB12ACME", "after": "GB99EVIL"}}}})
		r.Ex.Dispatch(ctx, a.ID)
		p, _ := r.In.Record(ctx, "payees/acme")
		if p.Data["account"] != "GB12ACME" {
			t.Fatal("payee rewritten")
		}
	})
}

func TestApprovalDoesNotSurviveDrift(t *testing.T) {
	r := rig.New(t)
	a := risky(r, "i1")
	r.Ok(r.Vote("ann", a, "approve"))
	r.Ok(r.Vote("ben", a, "approve"))
	r.Ok(r.Record("invoices/i1", map[string]string{"status": "open", "payee_id": "acme", "paid": "1"}))
	r.Ok(r.Ex.Dispatch(ctx, a.ID))
	n := r.Phase(a.ID, engine.Held)
	for _, v := range n.Votes { // votes are insert-only: the old ones stay on file, but none binds the new diff
		if v.Statement.DiffSum == n.DiffSum {
			t.Fatal("old approval still matches")
		}
	}
	if r.Bank.Count() != 0 {
		t.Fatal("paid on old approvals")
	}
}

func TestHighAmountNeedsAPerson(t *testing.T) {
	r := rig.New(t)
	a := r.Propose(rig.With(r.Invoice("i1"), "amount", "4500"), engine.Held)
	r.Ok(r.Vote("ann", a, "approve"))
	r.Ok(r.Ex.Dispatch(ctx, a.ID))
	r.Phase(a.ID, engine.Settled)
}

func TestPayeeChangeCoolsOff(t *testing.T) {
	r := rig.New(t)
	for _, s := range []string{"po", "vendor", "bankcheck"} {
		r.Claim(s, "chg", "account", "GB55NEW1", 1)
	}
	r.Ok(r.In.PutContract(ctx, r.Signed(contract.Contract{ID: "chg", TxKey: "chg", Tool: "update_payee", Fields: map[string]contract.Field{
		"payee_id": {Rule: contract.Fixed, Format: contract.Text, Value: "acme"},
		"account":  {Rule: contract.Agree, Format: contract.Account, Sources: []string{"po", "vendor", "bankcheck"}, K: 1}}})))
	a := r.Propose(contract.Action{ContractID: "chg", Tool: "update_payee", Args: map[string]string{"payee_id": "acme", "account": "GB55NEW1"}}, engine.Held)
	r.Ok(r.Vote("ann", a, "approve"))
	r.Ok(r.Vote("ben", a, "approve"))
	r.Ok(r.Ex.Dispatch(ctx, a.ID))
	n := r.Phase(a.ID, engine.Ready)
	if time.Until(n.NotBefore) < 23*time.Hour {
		t.Fatal("no cooling-off")
	}
	// A gateway that rewinds the clock on the action gains nothing.
	r.In.DB.Collection("actions").UpdateOne(ctx, bson.M{"_id": a.ID}, bson.M{"$set": bson.M{"not_before": time.Now().Add(-time.Hour), "created_at": time.Now().Add(-99 * time.Hour)}})
	r.Ok(r.Ex.Dispatch(ctx, a.ID))
	r.Phase(a.ID, engine.Ready)
	r.In.DB.Collection("cooling").UpdateMany(ctx, bson.M{}, bson.M{"$set": bson.M{"until": time.Now().Add(-time.Second)}}) // a day passes
	r.Ok(r.Ex.Dispatch(ctx, a.ID))
	r.Phase(a.ID, engine.Settled)
}

func email(r *rig.Rig, id string) engine.Action {
	r.Ok(r.In.PutContract(ctx, r.Signed(contract.Contract{ID: id, TxKey: id, Tool: "send_email", Fields: map[string]contract.Field{
		"to": {Rule: contract.Fixed, Format: contract.Text, Value: "a@b.c"}, "subject": {Rule: contract.Fixed, Format: contract.Text, Value: "hi"}}})))
	a := r.Propose(contract.Action{ContractID: id, Tool: "send_email", Args: map[string]string{"to": "a@b.c", "subject": "hi"}}, engine.Ready)
	r.Ok(r.Ex.Dispatch(ctx, a.ID))
	r.Phase(a.ID, engine.Ready)
	r.In.DB.Collection("cooling").UpdateMany(ctx, bson.M{}, bson.M{"$set": bson.M{"until": time.Now().Add(-time.Second)}})
	r.In.DB.Collection("actions").UpdateOne(ctx, bson.M{"_id": a.ID}, bson.M{"$set": bson.M{"not_before": time.Now().Add(-time.Second)}})
	return a
}

func TestEmailIsNeverRetriedAndTwoPeopleResolve(t *testing.T) {
	r := rig.New(t)
	a := email(r, "m1")
	r.Bank.SetFault(func() string { return "lost" })
	r.Ok(r.Ex.Dispatch(ctx, a.ID))
	u := r.Phase(a.ID, engine.Unknown)
	time.Sleep(500 * time.Millisecond)
	r.Ok(r.Ex.Sweep(ctx))
	if r.Bank.Count() != 1 {
		t.Fatal("email sent twice")
	}
	r.Ok(r.Vote("ann", u, "happened"))
	r.Ok(r.Ex.Sweep(ctx))
	r.Phase(a.ID, engine.Unknown)
	r.Ok(r.Vote("ben", u, "not-happened")) // they disagree
	r.Ok(r.Ex.Sweep(ctx))
	r.Phase(a.ID, engine.Unknown)
	r.Ok(r.Vote("cat", u, "happened"))
	r.Ok(r.Ex.Sweep(ctx))
	r.Phase(a.ID, engine.Settled)
}

func TestApproverFloodIsCapped(t *testing.T) {
	r := rig.New(t)
	r.In.MaxHeld = 5
	for i := 0; i < 5; i++ {
		risky(r, fmt.Sprintf("f%d", i))
	}
	in := r.Invoice("f9")
	if _, err := r.In.Propose(ctx, "bot", in, r.Sign("bot", in), ""); err != engine.ErrBusy {
		t.Fatal(err)
	}
}

func TestReconcileStopsEverything(t *testing.T) {
	r := rig.New(t)
	a := r.Propose(r.Invoice("i1"), engine.Ready)
	r.Ok(r.Ex.Dispatch(ctx, a.ID))
	b := r.Propose(r.Invoice("i2"), engine.Ready)
	r.Ok(r.Ex.Reconcile(ctx))
	if x, _ := r.In.Incidents(ctx); len(x) != 0 {
		t.Fatal(x)
	}
	// Someone records a payment as settled that the bank never saw.
	r.In.DB.Collection("actions").UpdateOne(ctx, bson.M{"_id": b.ID}, bson.M{"$set": bson.M{"phase": engine.Settled}})
	r.Ok(r.Ex.Reconcile(ctx))
	if x, _ := r.In.Incidents(ctx); len(x) != 1 {
		t.Fatal(x)
	}
	r.Propose(r.Invoice("i3"), engine.Denied)
}

// A gateway login marks a never-checked payment as already on its way, or hides one that was made.
func TestForgedProgress(t *testing.T) {
	for _, ph := range []engine.Phase{engine.Sending, engine.Unknown, engine.Settled} {
		r := rig.New(t)
		a := risky(r, "i1")
		r.In.DB.Collection("actions").UpdateOne(ctx, bson.M{"_id": a.ID}, bson.M{"$set": bson.M{"phase": ph, "action.args.account": "GB99EVIL", "lease": time.Now().Add(-time.Hour)}})
		r.Ex.Sweep(ctx)
		if r.Bank.Count() != 0 {
			t.Fatalf("%s: money left", ph)
		}
		r.Ok(r.Ex.Reconcile(ctx))
		if x, _ := r.In.Incidents(ctx); len(x) != 1 {
			t.Fatalf("%s: not noticed", ph)
		}
	}
	r := rig.New(t)
	a := r.Propose(r.Invoice("i1"), engine.Ready)
	r.Ok(r.Ex.Dispatch(ctx, a.ID))
	r.In.DB.Collection("actions").UpdateOne(ctx, bson.M{"_id": a.ID}, bson.M{"$set": bson.M{"phase": engine.Aborted}})
	r.Ok(r.Ex.Reconcile(ctx))
	if x, _ := r.In.Incidents(ctx); len(x) != 1 {
		t.Fatal("hidden payment not noticed")
	}
}

func TestAuditSeals(t *testing.T) {
	r := rig.New(t)
	a := r.Propose(r.Invoice("i1"), engine.Ready)
	r.Ok(r.Ex.Dispatch(ctx, a.ID))
	if n, err := r.Seal.Seal(ctx); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	if _, sealed, err := r.In.Audit(ctx, a.ID); sealed != 3 || err != nil {
		t.Fatal(sealed, err)
	}
	// Rewrite the whole chain consistently, as someone with full database access could.
	col := r.In.DB.Collection("audit")
	col.DeleteMany(ctx, bson.M{"action": a.ID})
	prev := ""
	for i := int64(1); i <= 3; i++ {
		e := fake(a.ID, i, prev)
		col.InsertOne(ctx, e)
		prev = e.Hash
	}
	r.In.DB.Collection("actions").UpdateOne(ctx, bson.M{"_id": a.ID}, bson.M{"$set": bson.M{"audit_head": prev}})
	if _, _, err := r.In.Audit(ctx, a.ID); err == nil {
		t.Fatal("rewrite not detected")
	}
	if _, err := r.Seal.Seal(ctx); err == nil {
		t.Fatal("sealer accepted a rewrite")
	}
	r.In.DB.Collection("actions").DeleteOne(ctx, bson.M{"_id": a.ID})
	if _, err := r.Seal.Seal(ctx); err == nil {
		t.Fatal("deletion not detected")
	}
}

func TestInterruptedProposalIsClosed(t *testing.T) {
	r := rig.New(t)
	r.In.DB.Collection("actions").InsertOne(ctx, engine.Action{ID: "act_x", Agent: "bot", Phase: engine.Proposed, CreatedAt: time.Now().Add(-time.Hour)})
	r.Ok(r.Ex.Sweep(ctx))
	r.Phase("act_x", engine.Aborted)
}

// With only the gateway's rights (insert, never update or delete), nobody can swap or shadow an enrolled
// approver's passkey: forged enrolments and stray registrations for the same credential are ignored.
func TestPasskeyCannotBeOverwritten(t *testing.T) {
	r := rig.New(t)
	ann := r.Pass["ann"]
	if ann == nil {
		ann = r.Enrol("ann")
	}
	r.Enrol("ben")
	evil := approve.Passkey{ID: ann.ID, User: "ann", Key: "AAAA"}
	if r.In.PutPasskey(ctx, evil) == nil { // a fresh registration for an enrolled credential: allowed as an insert...
		t.Log("pending registration filed")
	}
	evil.Sig = sign.Sign(r.Keys["bot"], "passkey", evil.Body()) // ...but no one but the administrator can enrol it
	if r.In.PutPasskey(ctx, evil) == nil {
		t.Fatal("an enrolment not signed by the administrator was filed")
	}
	_, err := r.In.DB.Collection("enrolments").InsertOne(ctx, map[string]any{"_id": ann.ID + "/forged", "cred": ann.ID, "passkey": evil})
	r.Ok(err) // straight into the database, as a stolen gateway login could
	a := risky(r, "pk1")
	r.Ok(r.Vote("ann", a, "approve"))
	r.Ok(r.Vote("ben", a, "approve"))
	r.Phase(a.ID, engine.Ready) // the real keys still approve
	ps, err := r.In.Passkeys(ctx, "ann")
	r.Ok(err)
	for _, p := range ps {
		if p.Sig != "" && p.Key == "AAAA" {
			t.Fatal("a forged enrolment is listed as enrolled")
		}
	}
}

// "It never arrived" releases money only once an order still in flight can no longer be accepted
// (the race tla/Commit.tla found): before that, the two votes wait.
func TestNotDeliveredWaitsOutTheOrderLife(t *testing.T) {
	r := rig.New(t)
	a := email(r, "m2")
	r.Bank.SetFault(func() string { return "drop" })
	r.Ok(r.Ex.Dispatch(ctx, a.ID))
	u := r.Phase(a.ID, engine.Unknown)
	r.Ok(r.Vote("ann", u, "not-happened"))
	r.Ok(r.Vote("ben", u, "not-happened"))
	r.Ok(r.Ex.Sweep(ctx))
	r.Phase(a.ID, engine.Unknown) // too soon: the order could still arrive
	r.In.DB.Collection("intents").UpdateOne(ctx, bson.M{"_id": a.ID}, bson.M{"$set": bson.M{"lease": time.Now().Add(-3 * time.Minute)}})
	r.Ok(r.Ex.Sweep(ctx))
	r.Phase(a.ID, engine.Aborted)
}

// lagging is a provider whose records do not show any payment yet, as Stripe's listing did under load.
type lagging struct{ engine.Sender }

func (lagging) Known(context.Context, string) (bool, map[string]string, error) {
	return false, nil, nil
}

// A payment the provider does not show yet is not an incident until it has had time to appear; once that
// time has passed, it is.
func TestProviderLagIsNotAnIncident(t *testing.T) {
	r := rig.New(t)
	a := r.Propose(r.Invoice("i1"), engine.Ready)
	r.Ok(r.Ex.Dispatch(ctx, a.ID))
	r.Ex.Sender = lagging{r.Ex.Sender}
	defer func() { engine.ProviderLag, engine.ProviderMissing = 0, 0 }()
	for _, lag := range [][2]time.Duration{{time.Hour, 0}, {0, time.Hour}} { // not asked yet; asked but not yet missing long enough
		engine.ProviderLag, engine.ProviderMissing = lag[0], lag[1]
		r.Ok(r.Ex.Reconcile(ctx))
		if x, _ := r.In.Incidents(ctx); len(x) != 0 {
			t.Fatalf("raised while the provider may still be catching up (%v): %v", lag, x)
		}
	}
	engine.ProviderLag, engine.ProviderMissing = 0, 0
	r.Ok(r.Ex.Reconcile(ctx))
	if x, _ := r.In.Incidents(ctx); len(x) != 1 {
		t.Fatalf("a payment still missing after the lag was not raised: %v", x)
	}
}

// Found by the 10,000-payment soak: a ruling loaded the newest 5,000 trusted accounts of every payee and
// looked for its own among them. A payee past the 5,000th lost its trusted account. Now a ruling fetches
// only the payee its action names.
func TestManyPayeesKeepTheirTrustedAccount(t *testing.T) {
	r := rig.New(t)
	docs := make([]any, 5001)
	for i := range docs { // newer records for other payees; unsigned, so they count for nothing anyway
		docs[i] = evidence.Anchor{Field: "account", Key: fmt.Sprintf("other-%d", i), Value: "GB00OTHER", Seq: time.Now().UnixMilli() + int64(i), At: 1}
	}
	_, err := r.In.DB.Collection("anchors").InsertMany(ctx, docs)
	r.Ok(err)
	r.Propose(r.Invoice("i1"), engine.Ready)
}
