package trace_test

import (
	"context"
	"math/rand"
	"reflect"
	"sort"
	"testing"

	"foresight/src/trace"
)

func trial(sets [][]int, hi, lo float64, rng *rand.Rand, budget int) trace.Result {
	order := rng.Perm(20)
	ask := func(_ context.Context, docs []int) (bool, error) {
		in := map[int]bool{}
		for _, d := range docs {
			in[d] = true
		}
		for _, s := range sets {
			all := true
			for _, x := range s {
				all = all && in[x]
			}
			if all {
				return rng.Float64() < hi, nil
			}
		}
		return rng.Float64() < lo, nil
	}
	r, _ := trace.Trace(context.Background(), ask, order, budget)
	return r
}

func flat(x [][]int) []int {
	o := []int{}
	for _, s := range x {
		o = append(o, s...)
	}
	sort.Ints(o)
	return o
}

func TestTracerOnNoisyModels(t *testing.T) {
	worlds := map[string][][]int{"single": {{3}}, "fragments": {{3, 11}}, "duplicates": {{3}, {11}}, "both": {{3, 11}, {17}}, "none": {}}
	for _, noise := range []struct{ hi, lo float64 }{{.95, .02}, {.8, .1}, {.65, .2}} {
		for _, name := range []string{"single", "fragments", "duplicates", "both", "none"} {
			right, wrong, calls := 0, 0, 0
			for i := 0; i < 300; i++ {
				r := trial(worlds[name], noise.hi, noise.lo, rand.New(rand.NewSource(int64(i))), 190)
				calls += r.Calls
				if r.Calls > 190 {
					t.Fatal("over budget")
				}
				ok := reflect.DeepEqual(flat(r.Causes), flat(worlds[name]))
				if r.Status == "found" && ok {
					right++
				} else if r.Status == "found" {
					wrong++
				} else if name == "none" && r.Status == "not-reproducible" {
					right++
				}
			}
			t.Logf("%.2f/%.2f %-10s right %d%% wrong %d%% mean calls %d", noise.hi, noise.lo, name, right/3, wrong/3, calls/300)
			if wrong > 15 {
				t.Errorf("%s at %.2f: %d wrong answers out of 300", name, noise.hi, wrong)
			}
			if noise.hi > .9 && right < 285 {
				t.Errorf("%s: only %d of 300 right", name, right)
			}
		}
	}
}

func TestTaskItselfIsTheCause(t *testing.T) {
	r, _ := trace.Trace(context.Background(), func(context.Context, []int) (bool, error) { return true, nil }, []int{0, 1}, 100)
	if r.Status != "not-from-documents" {
		t.Fatal(r)
	}
}
