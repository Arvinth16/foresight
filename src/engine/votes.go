package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"foresight/src/approve"
)

// Votes and cancellations are insert-only records of their own. The gateway files them and files each
// action once, already ruled; its database login cannot edit an action afterwards. Only the executor
// changes an action's phase, and it verifies every passkey itself before it does.

type voteDoc struct {
	ID     string       `bson:"_id"`
	Action string       `bson:"action"`
	By     string       `bson:"by"`
	At     time.Time    `bson:"at"`
	Vote   approve.Vote `bson:"vote"`
}

type cancelDoc struct {
	ID string    `bson:"_id"` // the action: one cancellation is enough
	By string    `bson:"by"`
	At time.Time `bson:"at"`
}

// votes returns each person's latest vote on an action, in the order they first voted.
func (s *Store) votes(ctx context.Context, id string) ([]approve.Vote, error) {
	ds, err := many[voteDoc](ctx, s.c("votes"), bson.M{"action": id},
		options.Find().SetSort(bson.D{{Key: "at", Value: 1}, {Key: "_id", Value: 1}}).SetLimit(256))
	out, at := []approve.Vote{}, map[string]int{}
	for _, d := range ds {
		if i, ok := at[d.Vote.By]; ok {
			out[i] = d.Vote
			continue
		}
		at[d.Vote.By] = len(out)
		out = append(out, d.Vote)
	}
	return out, err
}

// Vote files one person's passkey vote. It checks the vote now so a person hears at once if it is wrong;
// the executor checks it again before it counts.
func (e *Intake) Vote(ctx context.Context, id string, v approve.Vote) error {
	a, err := e.Action(ctx, id)
	if err != nil {
		return err
	}
	want := approve.Statement{Kind: v.Statement.Kind, Action: id, Digest: a.Digest, DiffSum: a.DiffSum, Expires: v.Statement.Expires}
	if v.Statement != want || v.By == a.Agent {
		return ErrConflict
	}
	from, need := Held, a.Ruling.Approvals
	switch v.Statement.Kind {
	case "approve":
	case "happened", "not-happened":
		from, need = Unknown, 2
	default:
		return errors.New("unknown statement")
	}
	if a.Phase != from {
		return ErrConflict
	}
	p, err := e.enrolled(ctx, v)
	if err != nil {
		return err
	}
	if err := approve.Verify(e.Reg, v, p); err != nil {
		return err
	}
	b := make([]byte, 8)
	rand.Read(b)
	if _, err := e.c("votes").InsertOne(ctx, voteDoc{ID: id + "/" + hex.EncodeToString(b), Action: id, By: v.By, At: time.Now().UTC(), Vote: v}); err != nil {
		return err
	}
	n := 0
	for _, o := range append(a.Votes, v) {
		if o.Statement.Kind == v.Statement.Kind && o.By != v.By {
			n++
		}
	}
	if n+1 >= need && e.Notify != nil {
		e.Notify(id) // the executor verifies the votes and moves it on
	}
	return nil
}

// Cancel withdraws an action at any point before it starts leaving.
func (e *Intake) Cancel(ctx context.Context, id, by string) error {
	a, err := e.Action(ctx, id)
	if err != nil {
		return err
	}
	if a.Phase != Held && a.Phase != Ready {
		return ErrConflict
	}
	if _, err := e.c("cancels").InsertOne(ctx, cancelDoc{ID: id, By: by, At: time.Now().UTC()}); err != nil && !mongo.IsDuplicateKeyError(err) {
		return err
	}
	if e.Notify != nil {
		e.Notify(id)
	}
	return nil
}

// admit applies a cancellation, or moves a held action to ready once enough people's passkeys verify,
// recording each counted vote in the audit chain. It returns the action as it now stands.
func (e *Executor) admit(ctx context.Context, a Action) (Action, error) {
	if a.Phase != Held && a.Phase != Ready {
		return a, nil
	}
	c, err := one[cancelDoc](ctx, e.c("cancels"), a.ID)
	switch {
	case err == nil:
		err = e.tx(ctx, func(ctx context.Context) error {
			return e.move(ctx, a.ID, []Phase{Held, Ready}, bson.M{"phase": Aborted, "reason": "cancelled by " + c.By}, "cancelled", c.By, "")
		})
		if err != nil && !errors.Is(err, ErrConflict) {
			return a, err
		}
		return e.Action(ctx, a.ID)
	case !errors.Is(err, ErrNotFound):
		return a, err
	}
	if a.Phase != Held || e.voted(ctx, a, a.Ruling.Approvals) != nil {
		return a, nil
	}
	var counted []approve.Vote
	for _, v := range a.Votes {
		s := v.Statement
		if s.Kind != "approve" || s.Action != a.ID || s.Digest != a.Action.Digest() || s.DiffSum != a.DiffSum || v.By == a.Agent {
			continue
		}
		if p, err := e.enrolled(ctx, v); err == nil && approve.Verify(e.Reg, v, p) == nil {
			counted = append(counted, v)
		}
	}
	err = e.tx(ctx, func(ctx context.Context) error {
		for _, v := range counted {
			if err := e.move(ctx, a.ID, []Phase{Held}, bson.M{}, "approve", v.By, v.Cred); err != nil {
				return err
			}
		}
		return e.move(ctx, a.ID, []Phase{Held}, bson.M{"phase": Ready, "reason": ""}, "ready", "executor", "")
	})
	if err != nil && !errors.Is(err, ErrConflict) {
		return a, err
	}
	return e.Action(ctx, a.ID)
}

// Admit is admit for one action by id: what the executor's queue does when the gateway files a vote.
func (e *Executor) Admit(ctx context.Context, id string) error {
	a, err := e.Action(ctx, id)
	if err == nil {
		_, err = e.admit(ctx, a)
	}
	return err
}

// waiting lists actions the executor should look at again: held ones with votes, and cancelled ones.
func (e *Executor) waiting(ctx context.Context) ([]string, error) {
	lim := options.Find().SetLimit(500)
	held, err := many[Action](ctx, e.c("actions"), bson.M{"phase": Held}, lim)
	if err != nil {
		return nil, err
	}
	cs, err := many[cancelDoc](ctx, e.c("cancels"), bson.M{"at": bson.M{"$gte": time.Now().Add(-24 * time.Hour)}}, lim)
	ids := []string{}
	for _, a := range held {
		ids = append(ids, a.ID)
	}
	for _, c := range cs {
		ids = append(ids, c.ID)
	}
	return ids, err
}
