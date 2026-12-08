//go:build tigerbeetle

package funds_test

import (
	"os"
	"testing"

	"foresight/src/funds"

	tb "github.com/tigerbeetle/tigerbeetle-go"
)

// Needs a TigerBeetle replica: FORESIGHT_TEST_TIGERBEETLE (default 3033). go test -tags tigerbeetle ./tests/funds
func tbLedger(t *testing.T) funds.Ledger {
	addr := os.Getenv("FORESIGHT_TEST_TIGERBEETLE")
	if addr == "" {
		addr = "3033"
	}
	c, err := tb.NewClient(tb.ToUint128(0), addr)
	if err != nil {
		t.Skip("no TigerBeetle:", err)
	}
	t.Cleanup(c.Close)
	return &funds.TigerBeetle{Client: c}
}

func TestTigerBeetleLedger(t *testing.T) { check(t, tbLedger(t)) }

func TestTigerBeetleHotAccount(t *testing.T) { hot(t, "tigerbeetle", tbLedger(t), 2000, 16) }
