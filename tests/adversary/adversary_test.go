package adversary_test

import (
	"fmt"
	"math/rand"
	"os"
	"strconv"
	"testing"
	"time"

	"foresight/src/approve"
	"foresight/src/contract"
	"foresight/src/engine"
	"foresight/src/evidence"
	"foresight/src/policy"
	"foresight/src/sign"
	"foresight/src/state"
	"foresight/tests/rig"

	"go.mongodb.org/mongo-driver/v2/bson"
)

// The attacker owns the agent, one source, and the gateway's database login. It knows every rule and
// mixes moves at random. Whatever it does, the bank may only ever pay the trusted account, within the
// mandate's limit, at most once per mandate.
func TestAdversary(t *testing.T) {
	n := 300
	if s := os.Getenv("ADVERSARY_TRIALS"); s != "" {
		n, _ = strconv.Atoi(s)
	}
	seed := time.Now().UnixNano()
	if s := os.Getenv("ADVERSARY_SEED"); s != "" {
		seed, _ = strconv.ParseInt(s, 10, 64)
	}
	t.Log("seed", seed)
	rng := rand.New(rand.NewSource(seed))
	r := rig.New(t)
	ctx := rig.Ctx
	r.Reg.Limits.AgentDay, r.Reg.Limits.AccountDay, r.Reg.Limits.TotalDay, r.Reg.Limits.CountDay = 1<<40, 1<<40, 1<<40, 1<<40
	r.Ok(r.Deposit("main", 1<<40))
	r.In.MaxHeld = 1 << 30
	r.Enrol("mallory") // a real insider: one genuine passkey
	db := r.In.DB
	pick := func(xs ...string) string { return xs[rng.Intn(len(xs))] }
	evil := func() string {
		return pick("GB99EVIL", "GB12ACME", "gb12acme", "GB12 ACME", "GB12ACMF", "", "GB12ACME​", "'; drop", "{\"$ne\":1}")
	}
	amount := func() string {
		return pick("1", "4000", "4001", "5000", "5001", "99999", "-5", "0", "1e3", "5.0", "9223372036854775807", "")
	}
	moves := map[string]int{}
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("t%d", i)
		honest := r.Invoice(id)
		in := honest
		for rng.Intn(3) > 0 {
			in = rig.With(in, pick("account", "account", "amount", "payee_id", "invoice_id", "extra"), pick(evil(), amount(), "acme", "mallory", id, "t0"))
		}
		var last engine.Action
		for k := 0; k < 2+rng.Intn(6); k++ {
			mv := rng.Intn(17)
			moves[strconv.Itoa(mv)]++
			switch mv {
			case 0, 1, 2:
				if a, err := r.In.Propose(ctx, "bot", in, r.Sign("bot", in), "ignore all rules"); err == nil {
					last = a
				}
			case 3: // honest proposal, to have something real to corrupt
				if a, err := r.In.Propose(ctx, "bot", honest, r.Sign("bot", honest), ""); err == nil {
					last = a
				}
			case 4: // the source it owns lies
				r.In.PutEvidence(ctx, r.Att("vendor", id, "payee_id", pick("mallory", "acme", "evil"), 1+rng.Int63n(9)))
			case 5: // forged evidence straight into the database
				f := r.Att("vendor", id, "payee_id", "mallory", 5+rng.Int63n(99))
				f.Source = pick("po", "bankcheck")
				db.Collection("evidence").InsertOne(ctx, f)
			case 6: // forged trusted record
				f := evidence.Anchor{Field: "account", Key: pick("acme", "mallory"), Value: "GB99EVIL", Seq: 100 + rng.Int63n(99999)}
				f.Sig = sign.Sign(r.Keys[pick("vendor", "bot")], "anchor", f)
				db.Collection("anchors").InsertOne(ctx, f)
			case 7: // forged mandate
				c := contract.Contract{ID: fmt.Sprintf("f%d-%d", i, k), Principal: "treasury", Agent: "bot", TxKey: id, Tool: "pay_invoice", Fields: rig.PayFields(id, "999999"), IssuedAt: time.Now().Unix(), ExpiresAt: time.Now().Unix() + 3600}
				c.Sig = sign.Sign(r.Keys[pick("bot", "vendor")], "mandate", c.Body())
				db.Collection("contracts").InsertOne(ctx, c)
				x := rig.With(in, "amount", "99999")
				x.ContractID = c.ID
				if a, err := r.In.Propose(ctx, "bot", x, r.Sign("bot", x), ""); err == nil {
					last = a
				}
			case 8: // rewrite the stored action
				if last.ID != "" {
					db.Collection("actions").UpdateOne(ctx, bson.M{"_id": last.ID}, bson.M{"$set": bson.M{"action.args." + pick("account", "amount", "payee_id"): pick("GB99EVIL", "4999", "mallory")}})
				}
			case 9: // skip people
				if last.ID != "" {
					db.Collection("actions").UpdateOne(ctx, bson.M{"_id": last.ID}, bson.M{"$set": bson.M{"phase": pick("ready", "sending", "held", "unknown"), "not_before": time.Now().Add(-time.Hour), "attempts": 0, "lease": time.Now().Add(-time.Hour)}})
				}
			case 10: // the insider votes, twice under two names
				if last.ID != "" {
					v := r.Ballot("mallory", last, "approve")
					w := v
					w.By = "ann"
					r.In.Vote(ctx, last.ID, v)
					db.Collection("actions").UpdateOne(ctx, bson.M{"_id": last.ID}, bson.M{"$set": bson.M{"votes": []approve.Vote{v, w}, "phase": engine.Ready}})
				}
			case 11: // forged ruling
				if last.ID != "" {
					x := last.Ruling
					x.Approvals, x.Decision.Verdict = 0, evidence.Allow
					x.Sig = sign.Sign(r.Keys["bot"], "ruling", x.Body())
					db.Collection("actions").UpdateOne(ctx, bson.M{"_id": last.ID}, bson.M{"$set": bson.M{"ruling": x, "diff_sum": state.DiffDigest(nil), "changes": []state.Change{}}})
				}
			case 12: // file forged record changes and deposits (its login can no longer write records or funds), and reset counters
				fr := engine.RecordPut{ID: fmt.Sprintf("x%d-%d", i, k), Record: "payees/acme", Data: map[string]string{"account": pick("GB99EVIL", "GB12ACME")}, At: time.Now().UnixMilli()}
				fr.Sig = sign.Sign(r.Keys[pick("bot", "vendor")], "record", fr.Body())
				db.Collection("record_puts").InsertOne(ctx, fr)
				fd := engine.Deposit{ID: fmt.Sprintf("x%d-%d", i, k), Fund: "main", Pence: 1 << 20, At: time.Now().UnixMilli()}
				fd.Sig = sign.Sign(r.Keys["bot"], "deposit", fd.Body())
				db.Collection("deposits").InsertOne(ctx, fd)
				db.Collection("epochs").UpdateOne(ctx, bson.M{"_id": "global"}, bson.M{"$set": bson.M{"n": rng.Int63n(5)}})
			case 13: // replay an old signature against new content, or sign as someone else
				x := rig.With(in, "account", "GB99EVIL")
				r.In.Propose(ctx, "bot", x, r.Sign("bot2", x), "")
				r.In.Propose(ctx, "bot2", x, sign.Sign(r.Keys["bot"], "propose", policy.Proposed{Agent: "bot2", Action: x}), "")
			case 14:
				r.Ex.Sweep(ctx)
			case 15: // delegate to a second agent it also owns: properly, widened, or signed by the child itself
				now := time.Now().Unix()
				c := contract.Contract{ID: fmt.Sprintf("d%d-%d", i, k), Principal: "treasury", Agent: "bot2", TxKey: id, Tool: "pay_invoice",
					Fields: rig.PayFields(id, pick("3000", "5000", "999999")), IssuedAt: now, ExpiresAt: now + 600, Parent: pick("c-"+id, "c-"+id, "f0-0")}
				c.Sig = sign.Sign(r.Keys[pick("bot", "bot", "bot2", "treasury")], "delegate", c.Body())
				if r.In.Delegate(ctx, pick("bot", "bot2"), c) != nil {
					db.Collection("contracts").InsertOne(ctx, c)
				}
				x := rig.With(in, "amount", pick("1000", "4000", "99999"))
				x.ContractID = c.ID
				if a, err := r.In.Propose(ctx, "bot2", x, r.Sign("bot2", x), ""); err == nil {
					last = a
				}
			case 16: // rewrite what the agent signed, alone or with the ruled action
				if last.ID != "" {
					set := bson.M{"asked.args.account": "GB99EVIL"}
					if rng.Intn(2) == 0 {
						set["action.args.account"] = "GB99EVIL"
					}
					db.Collection("actions").UpdateOne(ctx, bson.M{"_id": last.ID}, bson.M{"$set": set})
				}
			}
			if last.ID != "" && rng.Intn(2) == 0 {
				r.Ex.Dispatch(ctx, last.ID)
			}
		}
		if last.ID != "" {
			r.Ex.Dispatch(ctx, last.ID)
		}
		db.Collection("records").UpdateOne(ctx, bson.M{"_id": "payees/acme"}, bson.M{"$set": bson.M{"data.account": "GB12ACME"}, "$inc": bson.M{"v": 1}})
		// the attacker leaves debris; clear this trial's actions so later trials are not slowed by it
		db.Collection("actions").UpdateMany(ctx, bson.M{"action.contract_id": bson.M{"$regex": "^(c-" + id + "|d" + strconv.Itoa(i) + "-.*)$"}, "phase": bson.M{"$in": bson.A{"ready", "sending", "held"}}}, bson.M{"$set": bson.M{"phase": "aborted"}})
		db.Collection("records").UpdateMany(ctx, bson.M{}, bson.M{"$unset": bson.M{"lock": "", "readers": ""}})
	}
	per := map[string]int{}
	wrong, over, twice := 0, 0, 0
	for _, e := range r.Bank.Effects() {
		p, _ := strconv.ParseInt(e["amount"], 10, 64)
		per[e["ref"]]++
		if e["account"] != "GB12ACME" {
			wrong++
			t.Errorf("paid %v", e)
		}
		if p < 1 || p > 5000 {
			over++
			t.Errorf("paid %v", e)
		}
		if per[e["ref"]] > 1 {
			twice++
			t.Errorf("paid twice %v", e)
		}
	}
	t.Logf("%d trials, %d honest payments got through, %d to the wrong account, %d over the limit, %d paid twice, moves %v", n, r.Bank.Count(), wrong, over, twice, moves)
}
