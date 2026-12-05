// Package stream carries the executor's money events through Kafka: the relay produces them, the
// ledger consumes them. Delivery is at least once; the ledger keeps each event ID once.
package stream

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"foresight/src/engine"

	"github.com/twmb/franz-go/pkg/kgo"
)

const Topic = "foresight.money"

// Kafka is an engine.Publisher. Events are keyed by fund, so one fund's events stay in order.
type Kafka struct{ C *kgo.Client }

func NewProducer(brokers string) (*Kafka, error) {
	c, err := kgo.NewClient(kgo.SeedBrokers(strings.Split(brokers, ",")...), kgo.DefaultProduceTopic(Topic),
		kgo.RequiredAcks(kgo.AllISRAcks()), kgo.AllowAutoTopicCreation())
	return &Kafka{C: c}, err
}

func (k *Kafka) Publish(ctx context.Context, evs []engine.Event) error {
	rs := make([]*kgo.Record, len(evs))
	for i, e := range evs {
		b, _ := json.Marshal(e)
		rs[i] = &kgo.Record{Key: []byte(e.Fund), Value: b}
	}
	return k.C.ProduceSync(ctx, rs...).FirstErr()
}

// Consume hands each fetched batch to apply and commits the offsets only after apply succeeds,
// so a crash replays the batch rather than losing it.
func Consume(ctx context.Context, brokers, group string, apply func(context.Context, []engine.Event) error) error {
	c, err := kgo.NewClient(kgo.SeedBrokers(strings.Split(brokers, ",")...), kgo.ConsumerGroup(group), kgo.ConsumeTopics(Topic),
		kgo.DisableAutoCommit(), kgo.AllowAutoTopicCreation(), kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()))
	if err != nil {
		return err
	}
	defer c.Close()
	for ctx.Err() == nil {
		f := c.PollFetches(ctx)
		if err := f.Err0(); err != nil && !errors.Is(err, context.Canceled) {
			return err
		}
		var evs []engine.Event
		var bad error
		f.EachRecord(func(r *kgo.Record) {
			var e engine.Event
			if err := json.Unmarshal(r.Value, &e); err != nil {
				bad = err
				return
			}
			evs = append(evs, e)
		})
		if bad != nil {
			return bad
		}
		if len(evs) == 0 {
			continue
		}
		if err := apply(ctx, evs); err != nil {
			return err
		}
		if err := c.CommitUncommittedOffsets(ctx); err != nil {
			return err
		}
	}
	return nil
}
