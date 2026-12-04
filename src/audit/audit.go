// Package audit keeps a hash chain per action and seals its head with a key no writer holds.
package audit

import (
	"crypto/ed25519"
	"fmt"
	"time"

	"foresight/src/sign"
)

type Entry struct {
	ID     string `json:"id" bson:"_id"`
	Action string `json:"action" bson:"action"`
	N      int64  `json:"n" bson:"n"`
	Event  string `json:"event" bson:"event"`
	Actor  string `json:"actor" bson:"actor"`
	Detail string `json:"detail" bson:"detail"`
	At     int64  `json:"at" bson:"at"` // Unix milliseconds
	Prev   string `json:"prev" bson:"prev"`
	Hash   string `json:"hash" bson:"hash"`
}

func (e Entry) sum() string {
	return sign.Digest("audit", []any{e.Action, e.N, e.Event, e.Actor, e.Detail, e.At, e.Prev})
}

func New(action string, n int64, event, actor, detail, prev string) Entry {
	e := Entry{ID: fmt.Sprintf("%s/%d", action, n), Action: action, N: n, Event: event, Actor: actor, Detail: detail, At: time.Now().UnixMilli(), Prev: prev}
	e.Hash = e.sum()
	return e
}

// Seal states that a chain had this head. Later chains must extend it.
type Seal struct {
	Action string `json:"action" bson:"_id"`
	N      int64  `json:"n" bson:"n"`
	Head   string `json:"head" bson:"head"`
	Sig    string `json:"sig,omitempty" bson:"sig,omitempty"`
}

func (s Seal) Body() Seal { s.Sig = ""; return s }

func (s Seal) Signed(k ed25519.PrivateKey) Seal { s.Sig = sign.Sign(k, "seal", s.Body()); return s }

// Verify checks links, the stored head, and that the sealed prefix is unchanged.
func Verify(es []Entry, head string, seal *Seal, sealer sign.Key) error {
	prev := ""
	for i, e := range es {
		if e.N != int64(i+1) || e.Prev != prev || e.Hash != e.sum() {
			return fmt.Errorf("audit entry %d was altered", i+1)
		}
		prev = e.Hash
	}
	if prev != head {
		return fmt.Errorf("audit chain is incomplete")
	}
	if seal == nil {
		return nil
	}
	if !sign.Verify(sealer, "seal", seal.Body(), seal.Sig) {
		return fmt.Errorf("audit seal is forged")
	}
	if seal.N > int64(len(es)) || seal.N < 1 || es[seal.N-1].Hash != seal.Head {
		return fmt.Errorf("audit history was rewritten after sealing")
	}
	return nil
}
