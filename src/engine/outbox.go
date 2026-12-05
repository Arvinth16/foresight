package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// Event is one movement of money, written to the outbox in the same transaction as the change itself,
// so the event exists if and only if the money moved. A relay publishes it (at least once); the ledger
// keeps each ID once.
type Event struct {
	ID    string    `json:"id" bson:"_id"`
	Kind  string    `json:"kind" bson:"kind"` // deposit, hold, settle, release
	Ref   string    `json:"ref" bson:"ref"`   // the action or deposit it belongs to
	Fund  string    `json:"fund" bson:"fund"`
	Pence int64     `json:"pence" bson:"pence"`
	At    time.Time `json:"at" bson:"at"`
	Seq   int64     `json:"seq" bson:"seq"` // orders events for the relay
	Sent  bool      `json:"-" bson:"sent"`
}

// outbox records a movement inside the caller's transaction. The ID is random, so a transaction that is
// retried writes a fresh one and the aborted attempt's write never existed.
func (s *Store) outbox(ctx context.Context, kind, ref, fund string, pence int64) error {
	b := make([]byte, 12)
	rand.Read(b)
	now := time.Now().UTC()
	_, err := s.c("outbox").InsertOne(ctx, Event{ID: hex.EncodeToString(b), Kind: kind, Ref: ref, Fund: fund, Pence: pence, At: now, Seq: now.UnixNano()})
	return err
}

// Publisher sends events onward, for example to Kafka. It returns only once every event is accepted.
type Publisher interface {
	Publish(ctx context.Context, evs []Event) error
}

// Relay publishes unsent events, oldest first, then marks them sent. A crash between the two sends
// them again, which the ledger ignores; nothing is marked sent before it was accepted.
func (s *Store) Relay(ctx context.Context, p Publisher, batch int64) (int, error) {
	evs, err := many[Event](ctx, s.c("outbox"), bson.M{"sent": false}, options.Find().SetSort(bson.M{"seq": 1}).SetLimit(batch))
	if err != nil || len(evs) == 0 {
		return 0, err
	}
	if err := p.Publish(ctx, evs); err != nil {
		return 0, err
	}
	ids := make([]string, len(evs))
	for i, e := range evs {
		ids[i] = e.ID
	}
	_, err = s.c("outbox").UpdateMany(ctx, bson.M{"_id": bson.M{"$in": ids}}, bson.M{"$set": bson.M{"sent": true}})
	return len(evs), err
}

// Funds lists every fund's balances, for reconciliation against the ledger.
func (s *Store) Funds(ctx context.Context) ([]Fund, error) {
	return many[Fund](ctx, s.c("funds"), bson.M{})
}

// Snapshot reads every fund and the number of events in the outbox at one instant, so the ledger
// can tell "still catching up" from "disagrees".
func (s *Store) Snapshot(ctx context.Context) (funds []Fund, events int64, err error) {
	err = s.tx(ctx, func(ctx context.Context) error {
		var err error
		if funds, err = many[Fund](ctx, s.c("funds"), bson.M{}); err != nil {
			return err
		}
		events, err = s.c("outbox").CountDocuments(ctx, bson.M{})
		return err
	})
	return funds, events, err
}
