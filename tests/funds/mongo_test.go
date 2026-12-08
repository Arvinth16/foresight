package funds_test

import (
	"os"
	"testing"

	"foresight/src/funds"

	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

func mongoLedger(t *testing.T) funds.Ledger {
	uri := os.Getenv("FORESIGHT_TEST_MONGO")
	if uri == "" {
		uri = "mongodb://127.0.0.1:27117/?directConnection=true"
	}
	c, err := mongo.Connect(options.Client().ApplyURI(uri))
	if err != nil {
		t.Fatal(err)
	}
	db := c.Database("funds_" + uniq())
	t.Cleanup(func() { db.Drop(ctx); c.Disconnect(ctx) })
	for _, n := range []string{"funds", "holds", "spend", "deposits"} {
		db.CreateCollection(ctx, n)
	}
	return funds.Mongo{DB: db}
}

func TestMongoLedger(t *testing.T) { check(t, mongoLedger(t)) }

func TestMongoHotAccount(t *testing.T) { hot(t, "mongodb", mongoLedger(t), 2000, 16) }
