// Package queue wakes dispatchers through Redis. Losing messages is harmless: Sweep covers them.
package queue

import (
	"context"
	"log/slog"
	"time"

	"foresight/src/engine"

	"github.com/redis/go-redis/v9"
)

const list = "foresight:dispatch"

func Notify(r *redis.Client) func(string) {
	return func(id string) {
		ctx, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		if err := r.LPush(ctx, list, id).Err(); err != nil {
			slog.Warn("queue unavailable; sweep will pick this up", "action", id)
		}
	}
}

func Work(ctx context.Context, r *redis.Client, e *engine.Executor, workers int, every time.Duration) {
	for i := 0; i < workers; i++ {
		go func() {
			for ctx.Err() == nil {
				v, err := r.BRPop(ctx, 5*time.Second, list).Result()
				if err != nil {
					if err != redis.Nil && ctx.Err() == nil {
						time.Sleep(time.Second)
					}
					continue
				}
				if err := e.Dispatch(ctx, v[1]); err != nil {
					slog.Warn("dispatch", "action", v[1], "err", err)
				}
			}
		}()
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := e.Sweep(ctx); err != nil {
				slog.Warn("sweep", "err", err)
			}
		}
	}
}
