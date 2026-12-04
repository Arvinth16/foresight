// Package state holds versioned records and the tools that change them.
// Tools are pure functions over a fork, so rehearsal and commit run identical code.
package state

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
)

// Record is one business document. Lock names the action that has reserved it.
type Record struct {
	ID   string `json:"id" bson:"_id"`
	V    int64  `json:"v" bson:"v"`
	Lock string `json:"lock,omitempty" bson:"lock,omitempty"`
	// Readers counts in-flight actions relying on this record staying as it is.
	Readers int               `json:"readers,omitempty" bson:"readers,omitempty"`
	Data    map[string]string `json:"data" bson:"data"`
}

// Fork is a private copy of the records an action touches.
type Fork map[string]map[string]string

func NewFork(rs []Record) Fork {
	f := Fork{}
	for _, r := range rs {
		d := map[string]string{}
		for k, v := range r.Data {
			d[k] = v
		}
		f[r.ID] = d
	}
	return f
}

type Change struct {
	Record string `json:"record" bson:"record"`
	Field  string `json:"field" bson:"field"`
	Before string `json:"before" bson:"before"`
	After  string `json:"after" bson:"after"`
}

func Diff(a, b Fork) []Change {
	out := []Change{}
	for id, bd := range b {
		for k, v := range bd {
			if a[id][k] != v {
				out = append(out, Change{id, k, a[id][k], v})
			}
		}
		for k, v := range a[id] {
			if _, ok := bd[k]; !ok {
				out = append(out, Change{id, k, v, ""})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Record+"\x00"+out[i].Field < out[j].Record+"\x00"+out[j].Field
	})
	return out
}

func DiffDigest(c []Change) string {
	b, _ := json.Marshal(c)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Rehearsal is everything a sandbox receives. It carries no credentials.
type Rehearsal struct {
	Tool    string            `json:"tool"`
	Args    map[string]string `json:"args"`
	Records []Record          `json:"records"`
}

type Outcome struct {
	Changes []Change `json:"changes"`
	Error   string   `json:"error,omitempty"`
}

// Run executes a rehearsal. It never touches a database or the network.
func (r Rehearsal) Run() (o Outcome) {
	defer func() {
		if p := recover(); p != nil {
			o = Outcome{Error: fmt.Sprintf("tool panicked: %v", p)}
		}
	}()
	t, ok := Tools[r.Tool]
	if !ok {
		return Outcome{Error: "unknown tool"}
	}
	before, after := NewFork(r.Records), NewFork(r.Records)
	for _, id := range append(t.Writes(r.Args), t.Reads(r.Args)...) {
		if after[id] == nil {
			return Outcome{Error: "record not found: " + id}
		}
	}
	if err := t.Apply(after, r.Args); err != nil {
		return Outcome{Error: err.Error()}
	}
	ch := Diff(before, after)
	w := t.Writes(r.Args)
	for _, c := range ch {
		if !slices.Contains(w, c.Record) {
			return Outcome{Error: "tool changed a record it may only read"}
		}
	}
	return Outcome{Changes: ch}
}
