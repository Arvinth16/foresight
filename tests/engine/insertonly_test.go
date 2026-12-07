package engine_test

import (
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"

	"foresight/src/engine"
	"foresight/tests/rig"
)

// A stolen gateway login can only insert: actions, votes and cancellations. These are the inserts it
// could forge, and none of them moves money or skips an approval.

func TestForgedVoteInsertedDirectly(t *testing.T) {
	r := rig.New(t)
	a := risky(r, "i1")
	for _, u := range []string{"ann", "ben"} {
		v := r.Ballot(u, a, "approve")
		v.Assertion = append(v.Assertion[:len(v.Assertion)-8:len(v.Assertion)-8], "tampered"...) // any bytes, but not a passkey's signature
		_, err := r.In.DB.Collection("votes").InsertOne(ctx, bson.M{"_id": a.ID + "/" + u, "action": a.ID, "by": u, "at": time.Now(), "vote": v})
		r.Ok(err)
	}
	r.Ok(r.Ex.Admit(ctx, a.ID))
	r.Ok(r.Ex.Dispatch(ctx, a.ID))
	r.Phase(a.ID, engine.Held)
	if r.Bank.Count() != 0 {
		t.Fatal("paid on forged votes")
	}
}

func TestCancelHeldAndReady(t *testing.T) {
	r := rig.New(t)
	a := risky(r, "i1")
	r.Ok(r.In.Cancel(ctx, a.ID, "ann"))
	r.Phase(a.ID, engine.Aborted)
	b := r.Propose(r.Invoice("i2"), engine.Ready)
	r.Ok(r.In.Cancel(ctx, b.ID, "ann"))
	r.Ok(r.Ex.Dispatch(ctx, b.ID))
	r.Phase(b.ID, engine.Aborted)
	if r.Bank.Count() != 0 {
		t.Fatal("a cancelled action was paid")
	}
}

func TestVotesAfterCancelDoNothing(t *testing.T) {
	r := rig.New(t)
	a := risky(r, "i1")
	r.Ok(r.In.Cancel(ctx, a.ID, "cat"))
	if r.Vote("ann", a, "approve") == nil {
		t.Fatal("a vote on a cancelled action was accepted")
	}
	r.Phase(a.ID, engine.Aborted)
}

func TestFakeReadyActionInserted(t *testing.T) {
	r := rig.New(t)
	in := r.Invoice("i1")
	in.Args["account"] = "GB99EVIL"
	fake := engine.Action{ID: "act_fake", Agent: "bot", Action: in, Asked: in, Phase: engine.Ready, NotBefore: time.Now().Add(-time.Minute), CreatedAt: time.Now()}
	_, err := r.In.DB.Collection("actions").InsertOne(ctx, fake) // no agent signature, no ruling
	r.Ok(err)
	r.Ex.Dispatch(ctx, fake.ID)
	if r.Bank.Count() != 0 {
		t.Fatal("an inserted action was paid")
	}
}
