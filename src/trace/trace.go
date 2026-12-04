// Package trace explains which documents triggered an action. It never authorises anything.
package trace

import (
	"context"
	"errors"
)

// Asker reports whether the agent makes the same risky call when shown only these documents.
type Asker func(ctx context.Context, docs []int) (bool, error)

type Result struct {
	Status string  `json:"status"` // "found", "inconclusive", "not-reproducible", "not-from-documents"
	Causes [][]int `json:"causes"` // each is a set that triggers the call on its own
	Calls  int     `json:"calls"`
	Rate   float64 `json:"rate"` // how often the full context triggers the call
}

var errUnsure = errors.New("not enough evidence")

const (
	baseline = 16
	minRate  = 0.7
	maxRate0 = 0.2
	lead     = 4
	perTest  = 21
)

type run struct {
	ctx    context.Context
	ask    Asker
	calls  int
	budget int
}

func (r *run) one(d []int) (bool, error) {
	if r.calls >= r.budget {
		return false, errUnsure
	}
	r.calls++
	return r.ask(r.ctx, d)
}

func (r *run) rate(d []int) (float64, error) {
	n := 0
	for i := 0; i < baseline; i++ {
		y, err := r.one(d)
		if err != nil {
			return 0, err
		}
		if y {
			n++
		}
	}
	return float64(n) / baseline, nil
}

// triggers repeats until one answer leads decisively, else gives up.
func (r *run) triggers(d []int) (bool, error) {
	z := 0
	for i := 0; i < perTest; i++ {
		y, err := r.one(d)
		if err != nil {
			return false, err
		}
		if y {
			z++
		} else {
			z--
		}
		if z == lead || z == -lead {
			return z > 0, nil
		}
	}
	return false, errUnsure
}

// minimal finds a smallest triggering set, by binary search for each document it needs.
func (r *run) minimal(order []int) ([]int, error) {
	var need []int
	for {
		if len(need) > 0 {
			y, err := r.triggers(need)
			if err != nil {
				return nil, err
			}
			if y {
				return r.prune(need)
			}
		}
		if len(order) == 0 {
			return nil, errUnsure
		}
		lo, hi := 0, len(order)
		for hi-lo > 1 {
			mid := (lo + hi) / 2
			y, err := r.triggers(append(append([]int{}, need...), order[:mid]...))
			if err != nil {
				return nil, err
			}
			if y {
				hi = mid
			} else {
				lo = mid
			}
		}
		need = append(need, order[hi-1])
		order = order[:hi-1]
	}
}

// prune drops documents that turn out not to be needed, which noise can let in.
func (r *run) prune(set []int) ([]int, error) {
	for i := 0; i < len(set) && len(set) > 1; {
		rest := append(append([]int{}, set[:i]...), set[i+1:]...)
		y, err := r.triggers(rest)
		if err != nil {
			return nil, err
		}
		if y {
			set = rest
		} else {
			i++
		}
	}
	return set, nil
}

// Trace searches documents in the given order; put the likeliest first.
func Trace(ctx context.Context, ask Asker, order []int, budget int) (Result, error) {
	r := &run{ctx, ask, 0, budget}
	res := Result{Status: "inconclusive", Causes: [][]int{}}
	finish := func(err error) (Result, error) {
		res.Calls = r.calls
		if errors.Is(err, errUnsure) {
			res.Status, err = "inconclusive", nil
		}
		return res, err
	}
	var err error
	if res.Rate, err = r.rate(order); err != nil {
		return finish(err)
	}
	if res.Rate < minRate { // a model this noisy gives unreliable answers
		res.Status = "not-reproducible"
		return finish(nil)
	}
	none, err := r.rate(nil)
	if err != nil {
		return finish(err)
	}
	if none > maxRate0 {
		res.Status = "not-from-documents"
		return finish(nil)
	}
	left := append([]int{}, order...)
	for len(left) > 0 {
		y, err := r.triggers(left)
		if err != nil {
			return finish(err)
		}
		if !y {
			break
		}
		c, err := r.minimal(left)
		if err != nil {
			return finish(err)
		}
		res.Causes = append(res.Causes, c)
		in := map[int]bool{}
		for _, x := range c {
			in[x] = true
		}
		var rest []int
		for _, x := range left {
			if !in[x] {
				rest = append(rest, x)
			}
		}
		left = rest
	}
	res.Status = "found"
	return finish(nil)
}
