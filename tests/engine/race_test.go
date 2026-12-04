package engine_test

import (
	"context"
	"testing"

	"foresight/src/engine"
	"foresight/src/policy"
	"foresight/src/sign"
	"foresight/tests/rig"
)

// slow lets something happen between the ruling and its use.
type slow struct {
	engine.Policy
	after func()
}

func (s slow) Rule(ctx context.Context, q policy.Ask) (policy.Ruling, error) {
	r, err := s.Policy.Rule(ctx, q)
	s.after()
	return r, err
}

func TestRaceBetweenRulingAndUse(t *testing.T) {
	for name, f := range map[string]func(*rig.Rig){
		"revoked": func(r *rig.Rig) { r.Ok(r.In.Revoke(ctx, "c-i1")) },
		"stopped": func(r *rig.Rig) { r.Ok(r.In.Stop(ctx, "all", "drill")) },
		"anchor":  func(r *rig.Rig) { r.Anchor("acme", "GB77NEW1", 2) },
		"evidence": func(r *rig.Rig) {
			r.Claim("po", "i1", "payee_id", "other", 2)
			r.Claim("vendor", "i1", "payee_id", "other", 2)
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := rig.New(t)
			a := r.Propose(r.Invoice("i1"), engine.Ready)
			real := r.Ex.Policy
			done := false
			r.Ex.Policy = slow{real, func() {
				if !done {
					done = true
					f(r)
				}
			}}
			r.Ex.Dispatch(ctx, a.ID)
			if r.Bank.Count() != 0 {
				t.Fatal("money left on an outdated ruling")
			}
			r.Ok(r.Ex.Sweep(ctx))
			r.Phase(a.ID, engine.Aborted)
		})
	}
}

// late hands over a correctly signed ruling that has already expired.
type late struct {
	engine.Policy
	r *rig.Rig
	n int
}

func (l *late) Rule(ctx context.Context, q policy.Ask) (policy.Ruling, error) {
	r, err := l.Policy.Rule(ctx, q)
	if l.n++; l.n == 1 {
		r.ExpiresAt = 1
		r.Sig = sign.Sign(l.r.Keys["policy"], "ruling", r.Body())
	}
	return r, err
}

func TestRaceExpiredRulingIsAskedAgain(t *testing.T) {
	r := rig.New(t)
	a := r.Propose(r.Invoice("i1"), engine.Ready)
	r.Ex.Policy = &late{r.Ex.Policy, r, 0}
	r.Ok(r.Ex.Dispatch(ctx, a.ID))
	r.Phase(a.ID, engine.Ready)
	if r.Bank.Count() != 0 {
		t.Fatal("paid on an expired ruling")
	}
	r.Ok(r.Ex.Sweep(ctx))
	r.Phase(a.ID, engine.Settled)
}
