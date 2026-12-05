package ledger_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"foresight/src/engine"
	"foresight/src/ledger"
	"foresight/src/stream"
	"foresight/tests/rig"

	"github.com/jackc/pgx/v5"
)

var ctx = context.Background()

// open gives each test its own database on the test server (FORESIGHT_TEST_PG, default localhost:5433).
func open(t *testing.T) *ledger.Ledger {
	t.Helper()
	base := os.Getenv("FORESIGHT_TEST_PG")
	if base == "" {
		base = "postgres://postgres@127.0.0.1:5433/ledger?sslmode=disable"
	}
	admin, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	name := "l_" + strings.ToLower(strings.NewReplacer("/", "_", "-", "_").Replace(t.Name()))
	admin.Exec(ctx, "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Exec(ctx, "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)"); admin.Close(ctx) })
	url := strings.Replace(base, "/ledger?", "/"+name+"?", 1)
	if err := ledger.Migrate(ctx, url, ""); err != nil {
		t.Fatal(err)
	}
	l, err := ledger.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.DB.Close)
	return l
}

// tap is a Publisher that hands events straight to the ledger (Kafka sits here in the cluster),
// and can be made to fail or to deliver everything twice.
type tap struct {
	l          *ledger.Ledger
	fail, dupe bool
}

func (p *tap) Publish(ctx context.Context, evs []engine.Event) error {
	if p.fail {
		return errors.New("broker down")
	}
	if _, err := p.l.Apply(ctx, evs); err != nil {
		return err
	}
	if p.dupe {
		_, err := p.l.Apply(ctx, evs)
		return err
	}
	return nil
}

// Every movement of money reaches the ledger once, and the ledger agrees with the executor.
func TestLedgerFollowsTheExecutor(t *testing.T) {
	r := rig.New(t)
	l := open(t)
	p := &tap{l: l}
	r.Ok(r.Deposit("main", 100000))
	paid := r.Propose(r.Invoice("l1"), engine.Ready)
	r.Ok(r.Ex.Dispatch(ctx, paid.ID))
	r.Phase(paid.ID, engine.Settled)
	r.Bank.SetFault(func() string { return "reject" })
	back := r.Propose(r.Invoice("l2"), engine.Ready)
	r.Ex.Dispatch(ctx, back.ID)
	r.Phase(back.ID, engine.Aborted)
	r.Bank.SetFault(nil)

	p.fail = true // the broker is down: nothing is marked sent, nothing is lost
	if _, err := r.In.Relay(ctx, p, 100); err == nil {
		t.Fatal("a failed publish was reported as sent")
	}
	p.fail, p.dupe = false, true // then it comes back and delivers everything twice
	n, err := r.In.Relay(ctx, p, 100)
	r.Ok(err)
	if n != 6 { // the rig's opening deposit and ours; hold and settle; hold and release
		t.Fatalf("relayed %d events, want 6", n)
	}
	if n, _ := r.In.Relay(ctx, p, 100); n != 0 {
		t.Fatalf("relayed %d events twice", n)
	}
	funds, err := r.In.Funds(ctx)
	r.Ok(err)
	r.Ok(l.Check(ctx, funds))
	if paidOut, _ := l.Balance(ctx, "external:paid"); paidOut != 1000 {
		t.Fatalf("ledger paid out %d, want 1000", paidOut)
	}
	// a change behind the ledger's back is caught by reconciliation
	r.In.DB.Collection("funds").UpdateOne(ctx, map[string]any{"_id": "main"}, map[string]any{"$inc": map[string]any{"available": 1}})
	funds, _ = r.In.Funds(ctx)
	if l.Check(ctx, funds) == nil {
		t.Fatal("a balance changed outside the outbox was not caught")
	}
}

// The database refuses edits, deletions and entries that do not balance.
func TestLedgerIsAppendOnlyAndBalanced(t *testing.T) {
	l := open(t)
	_, err := l.Apply(ctx, []engine.Event{{ID: "e1", Kind: "deposit", Ref: "d1", Fund: "main", Pence: 500}})
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"UPDATE postings SET pence = 1", "DELETE FROM postings", "DELETE FROM events", "TRUNCATE postings CASCADE"} {
		if _, err := l.DB.Exec(ctx, q); err == nil {
			t.Fatalf("%q was allowed", q)
		}
	}
	_, err = l.DB.Exec(ctx, `BEGIN; INSERT INTO events (id, kind, ref, fund, pence, at) VALUES ('e2','deposit','d2','main',5,now());
		INSERT INTO postings VALUES ('e2','fund:main:available',5); COMMIT;`)
	if err == nil {
		t.Fatal("an unbalanced entry was committed")
	}
	l.DB.Exec(ctx, "ROLLBACK")
	if _, err := l.Apply(ctx, []engine.Event{{ID: "e3", Kind: "steal", Fund: "main", Pence: 5}}); err == nil {
		t.Fatal("an unknown kind of movement was recorded")
	}
	if b, _ := l.Balance(ctx, "fund:main:available"); b != 500 {
		t.Fatalf("balance %d, want 500", b)
	}
}

// Through a real Kafka broker (FORESIGHT_TEST_KAFKA, default localhost:9092): what the relay publishes,
// the ledger's consumer records, once.
func TestThroughKafka(t *testing.T) {
	brokers := os.Getenv("FORESIGHT_TEST_KAFKA")
	if brokers == "" {
		brokers = "127.0.0.1:9092"
	}
	l := open(t)
	k, err := stream.NewProducer(brokers)
	if err != nil {
		t.Fatal(err)
	}
	defer k.C.Close()
	run := fmt.Sprintf("k%d", time.Now().UnixNano())
	evs := []engine.Event{{ID: run + "a", Kind: "deposit", Ref: "d", Fund: run, Pence: 700, At: time.Now()}, {ID: run + "b", Kind: "hold", Ref: "x", Fund: run, Pence: 200, At: time.Now()}}
	if err := k.Publish(ctx, evs); err != nil {
		t.Fatal(err)
	}
	if err := k.Publish(ctx, evs[1:]); err != nil { // delivered twice
		t.Fatal(err)
	}
	c, stop := context.WithTimeout(ctx, 60*time.Second)
	defer stop()
	done := make(chan error, 1)
	go func() {
		done <- stream.Consume(c, brokers, "test-"+run, func(ctx context.Context, got []engine.Event) error {
			_, err := l.Apply(ctx, got)
			if held, _ := l.Balance(ctx, "fund:"+run+":held"); held == 200 {
				stop()
			}
			return err
		})
	}()
	<-c.Done()
	<-done
	avail, _ := l.Balance(ctx, "fund:"+run+":available")
	held, _ := l.Balance(ctx, "fund:"+run+":held")
	if avail != 500 || held != 200 {
		t.Fatalf("after Kafka: available %d held %d, want 500 and 200", avail, held)
	}
}

// The service's own role may insert and read, and nothing else.
func TestLedgerRoleCannotEdit(t *testing.T) {
	l := open(t)
	db := l.DB.Config().ConnConfig.Database
	role := "app_" + fmt.Sprint(time.Now().UnixNano())
	if _, err := l.DB.Exec(ctx, "CREATE ROLE "+role+" LOGIN"); err != nil {
		t.Fatal(err)
	}
	defer l.DB.Exec(ctx, "DROP OWNED BY "+role+"; DROP ROLE "+role)
	base := l.DB.Config().ConnConfig
	if err := ledger.Migrate(ctx, fmt.Sprintf("postgres://%s@%s:%d/%s?sslmode=disable", base.User, base.Host, base.Port, db), role); err != nil {
		t.Fatal(err)
	}
	app, err := ledger.Open(ctx, fmt.Sprintf("postgres://%s@%s:%d/%s?sslmode=disable", role, base.Host, base.Port, db))
	if err != nil {
		t.Fatal(err)
	}
	defer app.DB.Close()
	if _, err := app.Apply(ctx, []engine.Event{{ID: "r1", Kind: "deposit", Ref: "d", Fund: "main", Pence: 9, At: time.Now()}}); err != nil {
		t.Fatalf("the service role cannot record: %v", err)
	}
	for _, q := range []string{"ALTER TABLE postings DISABLE TRIGGER ALL", "DROP TRIGGER postings_append_only ON postings", "UPDATE postings SET pence = 1", "DELETE FROM events"} {
		if _, err := app.DB.Exec(ctx, q); err == nil {
			t.Fatalf("the service role could run %q", q)
		}
	}
}
