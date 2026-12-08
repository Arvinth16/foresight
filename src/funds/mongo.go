package funds

import (
	"context"
	"errors"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/readconcern"
	"go.mongodb.org/mongo-driver/v2/mongo/writeconcern"
)

// Mongo is the document backend: one document per fund and per limit key, changed with conditional
// updates in one transaction. Every hold against the same fund writes the same document.
type Mongo struct{ DB *mongo.Database }

func (m Mongo) tx(ctx context.Context, fn func(context.Context) error) error {
	s, err := m.DB.Client().StartSession()
	if err != nil {
		return err
	}
	defer s.EndSession(context.WithoutCancel(ctx))
	_, err = s.WithTransaction(ctx, func(c context.Context) (any, error) { return nil, fn(c) },
		options.Transaction().SetReadConcern(readconcern.Snapshot()).SetWriteConcern(writeconcern.Majority()))
	return err
}

func (m Mongo) Deposit(ctx context.Context, id, fund string, pence int64) error {
	return m.tx(ctx, func(ctx context.Context) error {
		// look before inserting: inside a transaction a duplicate-key error aborts the whole transaction,
		// even if it is then treated as "already done"
		if n, err := m.DB.Collection("deposits").CountDocuments(ctx, bson.M{"_id": id}); err != nil || n > 0 {
			return err
		}
		if _, err := m.DB.Collection("deposits").InsertOne(ctx, bson.M{"_id": id}); err != nil {
			return err
		}
		_, err := m.DB.Collection("funds").UpdateOne(ctx, bson.M{"_id": fund}, bson.M{"$inc": bson.M{"available": pence}}, options.UpdateOne().SetUpsert(true))
		return err
	})
}

func (m Mongo) Hold(ctx context.Context, h Hold) error {
	return m.tx(ctx, func(ctx context.Context) error {
		if n, err := m.DB.Collection("holds").CountDocuments(ctx, bson.M{"_id": h.ID}); err != nil || n > 0 {
			return err // already held
		}
		if _, err := m.DB.Collection("holds").InsertOne(ctx, bson.M{"_id": h.ID, "fund": h.Fund, "amount": h.Amount, "limits": h.Limits, "state": "held"}); err != nil {
			return err
		}
		for _, l := range h.Limits {
			if _, err := m.DB.Collection("spend").UpdateOne(ctx, bson.M{"_id": l.Key}, bson.M{"$setOnInsert": bson.M{"pence": int64(0), "n": int64(0)}}, options.UpdateOne().SetUpsert(true)); err != nil {
				return err
			}
			u, err := m.DB.Collection("spend").UpdateOne(ctx, bson.M{"_id": l.Key, "pence": bson.M{"$lte": l.Pence - h.Amount}, "n": bson.M{"$lt": l.Count}}, bson.M{"$inc": bson.M{"pence": h.Amount, "n": int64(1)}})
			if err != nil {
				return err
			}
			if u.MatchedCount != 1 {
				return ErrLimit
			}
		}
		u, err := m.DB.Collection("funds").UpdateOne(ctx, bson.M{"_id": h.Fund, "available": bson.M{"$gte": h.Amount}}, bson.M{"$inc": bson.M{"available": -h.Amount, "held": h.Amount}})
		if err != nil {
			return err
		}
		if u.MatchedCount != 1 {
			return ErrFunds
		}
		return nil
	})
}

func (m Mongo) finish(ctx context.Context, id, to string) error {
	return m.tx(ctx, func(ctx context.Context) error {
		var h struct {
			Fund   string  `bson:"fund"`
			Amount int64   `bson:"amount"`
			Limits []Limit `bson:"limits"`
			State  string  `bson:"state"`
		}
		if err := m.DB.Collection("holds").FindOne(ctx, bson.M{"_id": id}).Decode(&h); err != nil {
			if errors.Is(err, mongo.ErrNoDocuments) {
				return ErrState
			}
			return err
		}
		if h.State == to {
			return nil
		}
		if h.State != "held" {
			return ErrState
		}
		if _, err := m.DB.Collection("holds").UpdateOne(ctx, bson.M{"_id": id, "state": "held"}, bson.M{"$set": bson.M{"state": to}}); err != nil {
			return err
		}
		inc := bson.M{"held": -h.Amount, "paid": h.Amount}
		if to == "released" {
			inc = bson.M{"held": -h.Amount, "available": h.Amount}
			for _, l := range h.Limits {
				if _, err := m.DB.Collection("spend").UpdateOne(ctx, bson.M{"_id": l.Key}, bson.M{"$inc": bson.M{"pence": -h.Amount, "n": int64(-1)}}); err != nil {
					return err
				}
			}
		}
		_, err := m.DB.Collection("funds").UpdateOne(ctx, bson.M{"_id": h.Fund}, bson.M{"$inc": inc})
		return err
	})
}

func (m Mongo) Settle(ctx context.Context, id string) error  { return m.finish(ctx, id, "settled") }
func (m Mongo) Release(ctx context.Context, id string) error { return m.finish(ctx, id, "released") }

func (m Mongo) Balance(ctx context.Context, fund string) (int64, int64, int64, error) {
	var f struct{ Available, Held, Paid int64 }
	err := m.DB.Collection("funds").FindOne(ctx, bson.M{"_id": fund}).Decode(&f)
	if errors.Is(err, mongo.ErrNoDocuments) {
		err = nil
	}
	return f.Available, f.Held, f.Paid, err
}
