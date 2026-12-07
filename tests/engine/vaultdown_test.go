package engine_test

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"errors"
	"io"
	"testing"
	"time"

	"foresight/src/bank"
	"foresight/src/engine"
	"foresight/src/policy"
	"foresight/tests/rig"
)

// down is a key manager that cannot sign, as Vault is while sealed or unreachable. Found by
// scripts/chaos.sh: during a MongoDB failover, slow Vault calls left unsigned seals and rulings behind,
// which then read as forgeries.
type down struct{}

func (down) Public() crypto.PublicKey { return ed25519.PublicKey(nil) }
func (down) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("vault is sealed")
}

func TestSealerWithVaultDown(t *testing.T) {
	r := rig.New(t)
	a := r.Propose(r.Invoice("i1"), engine.Ready)
	r.Ok(r.Ex.Dispatch(ctx, a.ID))
	key := r.Seal.Key
	r.Seal.Key = down{}
	if n, err := r.Seal.Seal(ctx); n != 0 || err == nil {
		t.Fatalf("sealed %d without a signature (err %v)", n, err)
	}
	r.Seal.Key = key
	if n, err := r.Seal.Seal(ctx); n != 1 || err != nil {
		t.Fatalf("after Vault is back: sealed %d, %v", n, err)
	}
	if x, _ := r.In.Incidents(ctx); len(x) != 0 {
		t.Fatalf("an outage read as a forgery: %v", x)
	}
}

func TestPolicyWithVaultDown(t *testing.T) {
	r := rig.New(t)
	key := r.Pol.Key
	r.Pol.Key = down{}
	in := r.Invoice("i1")
	// Before the fix the payment was aborted as "ruling signature is invalid": an outage reported as a
	// forgery, and a lost payment. Now nothing is filed and the agent is told to try again.
	if a, err := r.In.Propose(ctx, "bot", in, r.Sign("bot", in), ""); !errors.Is(err, engine.ErrUnavailable) {
		t.Fatalf("vault down: %v, filed as %s %q", err, a.Phase, a.Reason)
	}
	r.Pol.Key = key
	r.Propose(in, engine.Ready) // the same proposal goes through once Vault is back
	if x, _ := r.In.Incidents(ctx); len(x) != 0 {
		t.Fatalf("an outage read as a forgery: %v", x)
	}
}

// The simulated bank already refused unsigned orders without paying; this checks the client no longer
// sends one at all, and that the payment survives the outage.
func TestBankOrderWithVaultDown(t *testing.T) {
	r := rig.New(t)
	a := r.Propose(r.Invoice("i1"), engine.Ready)
	c := r.Ex.Sender.(bank.Client)
	key := c.Key
	c.Key = down{}
	r.Ex.Sender = c
	r.Ex.Dispatch(ctx, a.ID)
	if r.Bank.Count() != 0 {
		t.Fatal("an unsigned order reached the bank")
	}
	if got, _ := r.In.Action(ctx, a.ID); got.Phase == engine.Aborted {
		t.Fatalf("a payment was dropped because Vault was down: %s", got.Reason)
	}
	c.Key = key
	r.Ex.Sender = c
	for i := 0; i < 20 && r.Bank.Count() == 0; i++ {
		time.Sleep(200 * time.Millisecond)
		r.Ex.Sweep(ctx)
	}
	if got, _ := r.In.Action(ctx, a.ID); got.Phase != engine.Settled || r.Bank.Count() != 1 {
		t.Fatalf("after Vault is back: %s, %d payments", got.Phase, r.Bank.Count())
	}
}

// flaky is a policy service that fails a set number of times first, as during a database failover.
type flaky struct {
	engine.Policy
	fails *int
}

func (f flaky) Rule(ctx context.Context, q policy.Ask) (policy.Ruling, error) {
	if *f.fails > 0 {
		*f.fails--
		return policy.Ruling{}, errors.New("policy service answered 503")
	}
	return f.Policy.Rule(ctx, q)
}

// Found by scripts/chaos.sh: killing the MongoDB primary aborted 257 of 300 payments for good. A short
// outage is now ridden out; a long one files nothing and tells the agent to try again.
func TestPolicyOutageIsNotALostPayment(t *testing.T) {
	r := rig.New(t)
	n := 2
	r.In.Policy = flaky{r.Pol, &n}
	r.Propose(r.Invoice("i1"), engine.Ready)
	n = 100
	in := r.Invoice("i2")
	if _, err := r.In.Propose(ctx, "bot", in, r.Sign("bot", in), ""); !errors.Is(err, engine.ErrUnavailable) {
		t.Fatalf("long outage: %v", err)
	}
	if as, _ := r.In.Actions(ctx, 10); len(as) != 1 {
		t.Fatalf("%d actions filed, want only the first", len(as))
	}
}
