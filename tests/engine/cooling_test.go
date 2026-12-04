package engine_test

import (
	"testing"
	"time"

	"foresight/src/approve"
	"foresight/src/contract"
	"foresight/src/engine"
	"foresight/tests/rig"

	"go.mongodb.org/mongo-driver/v2/bson"
)

// A compromised gateway marks a payee change ready without real approvals, then waits out the delay.
func TestCoolingNeedsRealVotes(t *testing.T) {
	for name, votes := range map[string]func(*rig.Rig, engine.Action) []approve.Vote{
		"no votes": func(*rig.Rig, engine.Action) []approve.Vote { return []approve.Vote{} },
		"one vote": func(r *rig.Rig, a engine.Action) []approve.Vote { return []approve.Vote{r.Ballot("ann", a, "approve")} },
	} {
		t.Run(name, func(t *testing.T) {
			r := rig.New(t)
			for _, s := range []string{"po", "vendor", "bankcheck"} {
				r.Claim(s, "chg", "account", "GB55NEW1", 1)
			}
			r.Ok(r.In.PutContract(ctx, r.Signed(contract.Contract{ID: "chg", TxKey: "chg", Tool: "update_payee", Fields: map[string]contract.Field{
				"payee_id": {Rule: contract.Fixed, Format: contract.Text, Value: "acme"},
				"account":  {Rule: contract.Agree, Format: contract.Account, Sources: []string{"po", "vendor", "bankcheck"}, K: 1}}})))
			a := r.Propose(contract.Action{ContractID: "chg", Tool: "update_payee", Args: map[string]string{"payee_id": "acme", "account": "GB55NEW1"}}, engine.Held)
			r.In.DB.Collection("actions").UpdateOne(ctx, bson.M{"_id": a.ID}, bson.M{"$set": bson.M{"phase": engine.Ready, "votes": votes(r, a)}})
			for i := 0; i < 2; i++ {
				r.Ex.Dispatch(ctx, a.ID)
				r.In.DB.Collection("cooling").UpdateMany(ctx, bson.M{}, bson.M{"$set": bson.M{"until": time.Now().Add(-time.Second)}})
				r.In.DB.Collection("actions").UpdateOne(ctx, bson.M{"_id": a.ID, "phase": engine.Ready}, bson.M{"$set": bson.M{"not_before": time.Now().Add(-time.Second)}})
			}
			p, _ := r.In.Record(ctx, "payees/acme")
			if p.Data["account"] != "GB12ACME" {
				t.Fatal("payee changed without two people")
			}
		})
	}
}
