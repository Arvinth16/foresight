// Package funds holds, settles and releases money against a fund and its daily limits, behind one
// interface with two backends: MongoDB documents (what the executor does today) and TigerBeetle, whose
// pending/post/void transfers do a hold across a fund and every limit in one atomic, idempotent batch.
// The TigerBeetle backend needs cgo, so it is built only with -tags tigerbeetle; the service image is not.
package funds

import (
	"context"
	"errors"
)

// Limit caps what may be held against one key (an agent, an account, everything) in a day.
type Limit struct {
	Key   string
	Pence int64 // most money a day
	Count int64 // most payments a day
}

// Hold takes Amount from Fund and charges every limit, all or nothing. ID makes it idempotent.
type Hold struct {
	ID     string
	Fund   string
	Amount int64
	Limits []Limit
}

var (
	ErrFunds = errors.New("insufficient funds")
	ErrLimit = errors.New("daily limit reached")
	ErrState = errors.New("no such hold in that state")
)

// Ledger is what the executor needs from money. Settle and Release apply once; repeating one is a no-op,
// and settling a released hold (or the reverse) is ErrState.
type Ledger interface {
	Deposit(ctx context.Context, id, fund string, pence int64) error
	Hold(ctx context.Context, h Hold) error
	Settle(ctx context.Context, id string) error
	Release(ctx context.Context, id string) error
	Balance(ctx context.Context, fund string) (available, held, paid int64, err error)
}
