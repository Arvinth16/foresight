// Package funds_test runs one set of checks against every funds.Ledger backend, and times them on a hot
// account: many workers holding against one fund and the same daily limits, as in the 10,000-payment soak.
package funds_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"foresight/src/funds"
)

var ctx = context.Background()

func uniq() string { b := make([]byte, 6); rand.Read(b); return hex.EncodeToString(b) }

func check(t *testing.T, l funds.Ledger) {
	run := uniq()
	fund := "f-" + run
	k := func(s string) string { return run + "-" + s }
	bal := func(a, h, p int64) {
		t.Helper()
		ga, gh, gp, err := l.Balance(ctx, fund)
		if err != nil || ga != a || gh != h || gp != p {
			t.Fatalf("balance %d/%d/%d want %d/%d/%d (%v)", ga, gh, gp, a, h, p, err)
		}
	}
	lim := []funds.Limit{{Key: k("agent"), Pence: 2500, Count: 3}, {Key: k("all"), Pence: 100000, Count: 100}}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(l.Deposit(ctx, k("d1"), fund, 5000))
	must(l.Deposit(ctx, k("d1"), fund, 5000)) // the same deposit twice is one deposit
	bal(5000, 0, 0)
	must(l.Hold(ctx, funds.Hold{ID: k("h1"), Fund: fund, Amount: 1000, Limits: lim}))
	must(l.Hold(ctx, funds.Hold{ID: k("h1"), Fund: fund, Amount: 1000, Limits: lim})) // retried: still one hold
	bal(4000, 1000, 0)
	if err := l.Hold(ctx, funds.Hold{ID: k("big"), Fund: fund, Amount: 9000}); !errors.Is(err, funds.ErrFunds) {
		t.Fatalf("over the fund: %v", err)
	}
	must(l.Hold(ctx, funds.Hold{ID: k("h2"), Fund: fund, Amount: 1000, Limits: lim}))
	if err := l.Hold(ctx, funds.Hold{ID: k("h3"), Fund: fund, Amount: 1000, Limits: lim}); !errors.Is(err, funds.ErrLimit) {
		t.Fatalf("over the agent's daily limit (2500): %v", err)
	}
	bal(3000, 2000, 0) // the refused hold took nothing, from the fund or any limit
	must(l.Settle(ctx, k("h1")))
	must(l.Settle(ctx, k("h1")))
	if err := l.Release(ctx, k("h1")); !errors.Is(err, funds.ErrState) {
		t.Fatalf("released a settled hold: %v", err)
	}
	must(l.Release(ctx, k("h2")))
	bal(4000, 0, 1000)
	must(l.Hold(ctx, funds.Hold{ID: k("h4"), Fund: fund, Amount: 1500, Limits: lim})) // h2's limit came back
	if err := l.Settle(ctx, k("never")); !errors.Is(err, funds.ErrState) {
		t.Fatalf("settled a hold that does not exist: %v", err)
	}
}

// hot times n holds against one fund and the same limits from w workers, then settles them all.
func hot(t *testing.T, name string, l funds.Ledger, n, w int) {
	run := uniq()
	fund := "hot-" + run
	if err := l.Deposit(ctx, run+"-d", fund, int64(n)*100); err != nil {
		t.Fatal(err)
	}
	lim := []funds.Limit{{Key: run + "-agent", Pence: 1 << 40, Count: 1 << 30}, {Key: run + "-all", Pence: 1 << 40, Count: 1 << 30}}
	var next, fails atomic.Int64
	var wg sync.WaitGroup
	t0 := time.Now()
	for range w {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := next.Add(1); i <= int64(n); i = next.Add(1) {
				h := fmt.Sprintf("%s-%d", run, i)
				if err := l.Hold(ctx, funds.Hold{ID: h, Fund: fund, Amount: 100, Limits: lim}); err != nil {
					fails.Add(1)
					continue
				}
				if err := l.Settle(ctx, h); err != nil {
					fails.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	el := time.Since(t0)
	a, h, p, err := l.Balance(ctx, fund)
	t.Logf("%s: %d holds+settles on one fund, %d workers: %.0f/s, %d failed; balance %d/%d/%d (%v)", name, n, w, float64(n)/el.Seconds(), fails.Load(), a, h, p, err)
	if fails.Load() != 0 || p != int64(n)*100 || a != 0 || h != 0 {
		t.Fatalf("%s: money does not add up", name)
	}
}
