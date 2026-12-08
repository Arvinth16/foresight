package engine_test

import (
	"testing"

	"foresight/src/ap2"
	"foresight/src/contract"
	"foresight/src/engine"
	"foresight/tests/rig"

	"go.mongodb.org/mongo-driver/v2/bson"
)

// A person's AP2 open Payment Mandate stands in for a Foresight mandate: a payment within it runs, one over
// it is refused, and a contract widened after it was filed is refused when it is used.
func TestAP2MandateEndToEnd(t *testing.T) {
	r := rig.New(t)
	c, err := ap2.Derive(r.AP2(5000, "acme"), r.Reg, "treasury", "bot", "a1")
	r.Ok(err)
	r.Ok(r.In.PutContract(ctx, c))
	r.Ok(r.Record("invoices/a1", map[string]string{"status": "open", "payee_id": "acme"}))
	pay := func(amount string) contract.Action {
		return contract.Action{ContractID: c.ID, Tool: "pay_invoice", Args: map[string]string{"invoice_id": "a1", "payee_id": "acme", "amount": amount, "account": "GB12ACME"}}
	}
	r.Propose(pay("6000"), engine.Denied) // over the person's AP2 limit
	a := r.Propose(pay("1000"), engine.Ready)
	r.Ok(r.Ex.Dispatch(ctx, a.ID))
	r.Phase(a.ID, engine.Settled)

	c2, err := ap2.Derive(r.AP2(5000, "acme"), r.Reg, "treasury", "bot", "a2")
	r.Ok(err)
	r.Ok(r.In.PutContract(ctx, c2))
	r.Ok(r.Record("invoices/a2", map[string]string{"status": "open", "payee_id": "acme"}))
	r.In.DB.Collection("contracts").UpdateOne(ctx, bson.M{"_id": c2.ID}, bson.M{"$set": bson.M{"fields.amount.value": "900000"}}) // widened behind the person's back
	b := contract.Action{ContractID: c2.ID, Tool: "pay_invoice", Args: map[string]string{"invoice_id": "a2", "payee_id": "acme", "amount": "8000", "account": "GB12ACME"}}
	r.Propose(b, engine.Denied)
}
