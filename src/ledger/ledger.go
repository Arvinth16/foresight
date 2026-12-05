// Package ledger keeps an append-only double-entry journal of every movement of money in PostgreSQL.
// It is fed from the executor's outbox (through Kafka in the cluster) and reconciled against the
// executor's own balances, so the two stores must agree or an alarm is raised.
package ledger

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"foresight/src/engine"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// The database itself refuses an edit, a deletion or an entry whose lines do not sum to zero.
const schema = `
CREATE TABLE IF NOT EXISTS events (
  id       text PRIMARY KEY,
  kind     text NOT NULL CHECK (kind IN ('deposit','hold','settle','release')),
  ref      text NOT NULL,
  fund     text NOT NULL,
  pence    bigint NOT NULL CHECK (pence > 0),
  at       timestamptz NOT NULL,
  recorded timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS postings (
  event   text NOT NULL REFERENCES events(id),
  account text NOT NULL,
  pence   bigint NOT NULL CHECK (pence <> 0),
  PRIMARY KEY (event, account));
CREATE OR REPLACE FUNCTION ledger_append_only() RETURNS trigger LANGUAGE plpgsql AS
  $$ BEGIN RAISE EXCEPTION 'the ledger is append-only'; END $$;
CREATE OR REPLACE TRIGGER events_append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON events
  FOR EACH STATEMENT EXECUTE FUNCTION ledger_append_only();
CREATE OR REPLACE TRIGGER postings_append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON postings
  FOR EACH STATEMENT EXECUTE FUNCTION ledger_append_only();
CREATE OR REPLACE FUNCTION ledger_balanced() RETURNS trigger LANGUAGE plpgsql AS $$
  BEGIN
    IF (SELECT sum(pence) FROM postings WHERE event = NEW.event) <> 0 THEN
      RAISE EXCEPTION 'entry % does not balance', NEW.event;
    END IF;
    RETURN NULL;
  END $$;
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'postings_balanced') THEN
    CREATE CONSTRAINT TRIGGER postings_balanced AFTER INSERT ON postings
      DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION ledger_balanced();
  END IF;
END $$;
CREATE OR REPLACE VIEW balances AS SELECT account, sum(pence)::bigint AS pence FROM postings GROUP BY account;
`

type Ledger struct{ DB *pgxpool.Pool }

// Open connects. The service connects as a role that may only insert and read (see Migrate).
func Open(ctx context.Context, url string) (*Ledger, error) {
	db, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, err
	}
	return &Ledger{DB: db}, nil
}

// Migrate creates the schema as its owner and lets app (if named) insert and read, nothing else, so the
// running service cannot drop the triggers that keep the journal append-only and balanced.
func Migrate(ctx context.Context, ownerURL, app string) error {
	db, err := pgx.Connect(ctx, ownerURL)
	if err != nil {
		return err
	}
	defer db.Close(ctx)
	if _, err := db.Exec(ctx, schema); err != nil {
		return err
	}
	if app == "" {
		return nil
	}
	_, err = db.Exec(ctx, fmt.Sprintf(`REVOKE ALL ON events, postings, balances FROM %[1]s;
		GRANT SELECT, INSERT ON events, postings TO %[1]s; GRANT SELECT ON balances TO %[1]s;`, pgx.Identifier{app}.Sanitize()))
	return err
}

// lines are the two postings of an event: money leaves the first account and enters the second.
func lines(e engine.Event) (from, to string, err error) {
	f := "fund:" + e.Fund
	switch e.Kind {
	case "deposit":
		return "external:deposits", f + ":available", nil
	case "hold":
		return f + ":available", f + ":held", nil
	case "settle":
		return f + ":held", "external:paid", nil
	case "release":
		return f + ":held", f + ":available", nil
	}
	return "", "", fmt.Errorf("unknown event kind %q", e.Kind)
}

// Apply records events in one transaction. An event already recorded is skipped, so the relay
// may deliver it again.
func (l *Ledger) Apply(ctx context.Context, evs []engine.Event) (added int, err error) {
	err = pgx.BeginFunc(ctx, l.DB, func(tx pgx.Tx) error {
		for _, e := range evs {
			from, to, err := lines(e)
			if err != nil {
				return err
			}
			tag, err := tx.Exec(ctx, `INSERT INTO events (id, kind, ref, fund, pence, at) VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (id) DO NOTHING`, e.ID, e.Kind, e.Ref, e.Fund, e.Pence, e.At)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				continue // seen before
			}
			if _, err := tx.Exec(ctx, `INSERT INTO postings (event, account, pence) VALUES ($1,$2,$3), ($1,$4,$5)`, e.ID, from, -e.Pence, to, e.Pence); err != nil {
				return err
			}
			added++
		}
		return nil
	})
	return added, err
}

// Balance is one account's total.
func (l *Ledger) Balance(ctx context.Context, account string) (int64, error) {
	var p int64
	err := l.DB.QueryRow(ctx, `SELECT coalesce((SELECT pence FROM balances WHERE account = $1), 0)`, account).Scan(&p)
	return p, err
}

// Check compares every fund's available and held balances with the ledger. It reports each
// difference; nil means the two stores agree.
func (l *Ledger) Check(ctx context.Context, funds []engine.Fund) error {
	var errs []string
	for _, f := range funds {
		for _, x := range []struct {
			acc  string
			want int64
		}{{"fund:" + f.ID + ":available", f.Available}, {"fund:" + f.ID + ":held", f.Held}} {
			got, err := l.Balance(ctx, x.acc)
			if err != nil {
				return err
			}
			if got != x.want {
				errs = append(errs, fmt.Sprintf("%s: ledger %d, executor %d", x.acc, got, x.want))
			}
		}
	}
	sort.Strings(errs)
	if len(errs) > 0 {
		return errors.New("ledger and executor disagree: " + fmt.Sprint(errs))
	}
	return nil
}

// Events is how many events the ledger holds.
func (l *Ledger) Events(ctx context.Context) (n int64, err error) {
	err = l.DB.QueryRow(ctx, `SELECT count(*) FROM events`).Scan(&n)
	return n, err
}
