package engine

import (
	"context"
	"time"

	"foresight/src/metrics"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// Observe publishes what an operator must see without reading the database: payments in flight, payments
// whose outcome is unknown, how long the oldest has waited, and actions waiting for a person. A payment
// stuck in flight is safe (it is never sent twice), but it is not paid, so it must be noticed.
func (e *Executor) Observe(ctx context.Context) error {
	for _, s := range []string{"open", "parked"} {
		n, err := e.c("intents").CountDocuments(ctx, bson.M{"state": s})
		if err != nil {
			return err
		}
		metrics.Intents.WithLabelValues(s).Set(float64(n))
	}
	var oldest struct {
		At time.Time `bson:"at"`
	}
	age := 0.0
	err := e.c("intents").FindOne(ctx, bson.M{"state": "open"}, options.FindOne().SetSort(bson.D{{Key: "at", Value: 1}}).SetProjection(bson.M{"at": 1})).Decode(&oldest)
	if err == nil {
		age = time.Since(oldest.At).Seconds()
	}
	metrics.OldestOpen.Set(age)
	held, err := e.c("actions").CountDocuments(ctx, bson.M{"phase": Held})
	if err != nil {
		return err
	}
	metrics.Held.Set(float64(held))
	return nil
}

// Ready reports whether the database answers, for a readiness probe.
func (s *Store) Ready(ctx context.Context) error {
	ctx, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	return s.DB.Client().Ping(ctx, nil)
}
