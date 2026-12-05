package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"regexp"
	"time"

	"foresight/src/engine"
	"foresight/src/ledger"
	"foresight/src/metrics"
	"foresight/src/stream"

	"github.com/jackc/pgx/v5"
)

// runRelay publishes the executor's outbox to Kafka, oldest first, at least once.
func runRelay(ctx context.Context) error {
	st, err := store(ctx)
	if err != nil {
		return err
	}
	k, err := stream.NewProducer(env("KAFKA_BROKERS", "127.0.0.1:9092"))
	if err != nil {
		return err
	}
	defer k.C.Close()
	go serveMetrics(ctx)
	for ctx.Err() == nil {
		n, err := st.Relay(ctx, k, 500)
		if err != nil && ctx.Err() == nil {
			slog.Warn("relay", "err", err)
		}
		metrics.Relayed.Add(float64(n))
		if n < 500 {
			select {
			case <-ctx.Done():
			case <-time.After(time.Second):
			}
		}
	}
	return nil
}

// runLedger writes Kafka's money events into PostgreSQL and reconciles the totals with the executor's.
func runLedger(ctx context.Context) error {
	l, err := ledger.Open(ctx, os.Getenv("LEDGER_URL"))
	if err != nil {
		return err
	}
	st, err := store(ctx)
	if err != nil {
		return err
	}
	go serveMetrics(ctx)
	go func() {
		for ctx.Err() == nil {
			reconcile(ctx, l, st)
			select {
			case <-ctx.Done():
			case <-time.After(15 * time.Second):
			}
		}
	}()
	return stream.Consume(ctx, env("KAFKA_BROKERS", "127.0.0.1:9092"), "ledger", func(ctx context.Context, evs []engine.Event) error {
		_, err := l.Apply(ctx, evs)
		return err
	})
}

// reconcile compares balances only once the ledger holds every event the snapshot counted.
func reconcile(ctx context.Context, l *ledger.Ledger, st interface {
	Snapshot(context.Context) ([]engine.Fund, int64, error)
}) {
	funds, want, err := st.Snapshot(ctx)
	if err != nil {
		slog.Warn("reconcile", "err", err)
		return
	}
	have, err := l.Events(ctx)
	if err != nil {
		slog.Warn("reconcile", "err", err)
		return
	}
	metrics.LedgerLag.Set(float64(want - have))
	if have != want {
		return // still catching up; a later pass compares
	}
	if err := l.Check(ctx, funds); err != nil {
		metrics.LedgerWrong.Set(1)
		slog.Error("reconcile", "err", err)
		return
	}
	metrics.LedgerWrong.Set(0)
}

func serveMetrics(ctx context.Context) {
	m := http.NewServeMux()
	m.Handle("GET /metrics", metrics.Handler())
	m.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) })
	if err := listen(ctx, env("ADDR", "127.0.0.1:8094"), m); err != nil {
		slog.Error("metrics", "err", err)
	}
}

// ledgerInit creates the ledger's schema as the database owner and a service role that may only
// insert and read. Run once per deploy with LEDGER_OWNER_URL, LEDGER_APP_ROLE and LEDGER_APP_PASSWORD.
func ledgerInit(ctx context.Context) error {
	owner, role, pw := os.Getenv("LEDGER_OWNER_URL"), env("LEDGER_APP_ROLE", "ledger"), os.Getenv("LEDGER_APP_PASSWORD")
	if !hexRE.MatchString(pw) || !roleRE.MatchString(role) {
		return errors.New("LEDGER_APP_PASSWORD must be 32 or more hex characters and LEDGER_APP_ROLE a plain name")
	}
	c, err := pgx.Connect(ctx, owner)
	if err != nil {
		return err
	}
	defer c.Close(ctx)
	if _, err := c.Exec(ctx, fmt.Sprintf(`DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '%[1]s') THEN CREATE ROLE %[1]s LOGIN; END IF; END $$;
		ALTER ROLE %[1]s PASSWORD '%[2]s' NOSUPERUSER NOCREATEDB NOCREATEROLE;`, role, pw)); err != nil {
		return err
	}
	return ledger.Migrate(ctx, owner, role)
}

var (
	hexRE  = regexp.MustCompile(`^[0-9a-f]{32,128}$`)
	roleRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,30}$`)
)
