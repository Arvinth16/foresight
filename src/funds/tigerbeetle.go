//go:build tigerbeetle

package funds

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"

	tb "github.com/tigerbeetle/tigerbeetle-go"
)

// TigerBeetle is the ledger backend built for hot accounts. Each fund and each limit key is an account
// that may not go below zero (debits must not exceed credits); a hold is one linked batch of pending
// transfers (the fund's money, then each limit's pence and count), applied all or nothing. Settling posts
// the batch and releasing voids it, so a released hold gives its limits back. Every id is derived from the
// hold id, so a retried call finds its own earlier transfers instead of moving money twice.
//
// Ledger 1 counts pence; ledger 2 counts payments.
type TigerBeetle struct {
	Client tb.Client
	made   sync.Map // accounts and limit caps already set up by this process: set up once, not per hold
}

const (
	pence, count = 1, 2
	maxLimits    = 7
)

func id(parts ...string) tb.Uint128 {
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	var b [16]byte
	copy(b[:], h.Sum(nil))
	return tb.BytesToUint128(b)
}

func (t *TigerBeetle) accounts(ledger uint32, keys ...string) error {
	k := "a" + strconv.Itoa(int(ledger)) + "\x00" + strings.Join(keys, "\x00")
	if _, done := t.made.Load(k); done {
		return nil
	}
	var as []tb.Account
	for _, k := range keys {
		f := tb.AccountFlags{DebitsMustNotExceedCredits: k != "operator" && k != "sink"}.ToUint16()
		as = append(as, tb.Account{ID: id("account", strconv.Itoa(int(ledger)), k), Ledger: ledger, Code: 1, Flags: f})
	}
	rs, err := t.Client.CreateAccounts(as)
	if err != nil {
		return err
	}
	for _, r := range rs {
		if r.Status != tb.AccountCreated && r.Status != tb.AccountExists {
			return fmt.Errorf("tigerbeetle account: %v", r.Status)
		}
	}
	t.made.Store(k, true)
	return nil
}

func acct(ledger uint32, k string) tb.Uint128 { return id("account", strconv.Itoa(int(ledger)), k) }

func ok(rs []tb.CreateTransferResult) (tb.CreateTransferStatus, bool) {
	for _, r := range rs {
		if r.Status != tb.TransferCreated && r.Status != tb.TransferExists {
			return r.Status, false
		}
	}
	return tb.TransferCreated, true
}

func (t *TigerBeetle) Deposit(_ context.Context, depID, fund string, amount int64) error {
	if err := t.accounts(pence, "operator", "fund:"+fund); err != nil {
		return err
	}
	rs, err := t.Client.CreateTransfers([]tb.Transfer{{ID: id("deposit", depID), DebitAccountID: acct(pence, "operator"),
		CreditAccountID: acct(pence, "fund:"+fund), Amount: tb.ToUint128(uint64(amount)), Ledger: pence, Code: 1}})
	if err != nil {
		return err
	}
	if s, good := ok(rs); !good {
		return fmt.Errorf("tigerbeetle deposit: %v", s)
	}
	return nil
}

// limit makes sure a limit's two accounts exist and hold their caps (once per key).
func (t *TigerBeetle) limit(l Limit) error {
	if _, done := t.made.Load("l\x00" + l.Key); done {
		return nil
	}
	if err := t.accounts(pence, "operator", "sink", "limit:"+l.Key); err != nil {
		return err
	}
	if err := t.accounts(count, "operator", "sink", "limit:"+l.Key); err != nil {
		return err
	}
	rs, err := t.Client.CreateTransfers([]tb.Transfer{
		{ID: id("cap", "pence", l.Key), DebitAccountID: acct(pence, "operator"), CreditAccountID: acct(pence, "limit:"+l.Key), Amount: tb.ToUint128(uint64(l.Pence)), Ledger: pence, Code: 2},
		{ID: id("cap", "count", l.Key), DebitAccountID: acct(count, "operator"), CreditAccountID: acct(count, "limit:"+l.Key), Amount: tb.ToUint128(uint64(l.Count)), Ledger: count, Code: 2},
	})
	if err != nil {
		return err
	}
	if s, good := ok(rs); !good {
		return fmt.Errorf("tigerbeetle limit: %v", s)
	}
	t.made.Store("l\x00"+l.Key, true)
	return nil
}

func (t *TigerBeetle) Hold(_ context.Context, h Hold) error {
	if len(h.Limits) > maxLimits {
		return errors.New("too many limits")
	}
	if err := t.accounts(pence, "fund:"+h.Fund, "paid"); err != nil {
		return err
	}
	for _, l := range h.Limits {
		if err := t.limit(l); err != nil {
			return err
		}
	}
	amt := tb.ToUint128(uint64(h.Amount))
	xs := []tb.Transfer{{ID: id("hold", h.ID, "0"), DebitAccountID: acct(pence, "fund:"+h.Fund), CreditAccountID: acct(pence, "paid"), Amount: amt, Ledger: pence, Code: 3}}
	for i, l := range h.Limits {
		xs = append(xs,
			tb.Transfer{ID: id("hold", h.ID, strconv.Itoa(2*i+1)), DebitAccountID: acct(pence, "limit:"+l.Key), CreditAccountID: acct(pence, "sink"), Amount: amt, Ledger: pence, Code: 4},
			tb.Transfer{ID: id("hold", h.ID, strconv.Itoa(2*i+2)), DebitAccountID: acct(count, "limit:"+l.Key), CreditAccountID: acct(count, "sink"), Amount: tb.ToUint128(1), Ledger: count, Code: 4})
	}
	for i := range xs {
		xs[i].Flags = tb.TransferFlags{Pending: true, Linked: i < len(xs)-1}.ToUint16()
	}
	rs, err := t.Client.CreateTransfers(xs)
	if err != nil {
		return err
	}
	for i, r := range rs {
		switch {
		case r.Status == tb.TransferCreated || r.Status == tb.TransferExists || r.Status == tb.TransferLinkedEventFailed:
		case r.Status == tb.TransferExceedsCredits && i == 0:
			return ErrFunds
		case r.Status == tb.TransferExceedsCredits:
			return ErrLimit
		default:
			return fmt.Errorf("tigerbeetle hold: %v", r.Status)
		}
	}
	return nil
}

// finish posts or voids every pending transfer of a hold, in one linked batch.
func (t *TigerBeetle) finish(holdID string, post bool) error {
	var ids []tb.Uint128
	for i := 0; i <= 2*maxLimits; i++ {
		ids = append(ids, id("hold", holdID, strconv.Itoa(i)))
	}
	found, err := t.Client.LookupTransfers(ids)
	if err != nil {
		return err
	}
	if len(found) == 0 {
		return ErrState
	}
	var xs []tb.Transfer
	for i, p := range found {
		f := tb.TransferFlags{PostPendingTransfer: post, VoidPendingTransfer: !post, Linked: i < len(found)-1}.ToUint16()
		amt := tb.ToUint128(0)
		if post {
			amt = tb.AmountMax // post the whole pending amount
		}
		op := "void"
		if post {
			op = "post"
		}
		xs = append(xs, tb.Transfer{ID: id(op, holdID, strconv.Itoa(i)), PendingID: p.ID, DebitAccountID: p.DebitAccountID,
			CreditAccountID: p.CreditAccountID, Amount: amt, Ledger: p.Ledger, Code: p.Code, Flags: f})
	}
	rs, err := t.Client.CreateTransfers(xs)
	if err != nil {
		return err
	}
	for _, r := range rs {
		switch r.Status {
		case tb.TransferCreated, tb.TransferExists, tb.TransferLinkedEventFailed:
		case tb.TransferPendingTransferAlreadyPosted, tb.TransferPendingTransferAlreadyVoided, tb.TransferExistsWithDifferentFlags:
			return ErrState // finished the other way already
		default:
			return fmt.Errorf("tigerbeetle finish: %v", r.Status)
		}
	}
	return nil
}

func (t *TigerBeetle) Settle(_ context.Context, id string) error  { return t.finish(id, true) }
func (t *TigerBeetle) Release(_ context.Context, id string) error { return t.finish(id, false) }

func (t *TigerBeetle) Balance(_ context.Context, fund string) (int64, int64, int64, error) {
	as, err := t.Client.LookupAccounts([]tb.Uint128{acct(pence, "fund:"+fund)})
	if err != nil || len(as) == 0 {
		return 0, 0, 0, err
	}
	a := as[0]
	u := func(x tb.Uint128) int64 { b := x.BigInt(); return b.Int64() }
	credits, paid, held := u(a.CreditsPosted), u(a.DebitsPosted), u(a.DebitsPending)
	return credits - paid - held, held, paid, nil
}
