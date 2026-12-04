package state

import (
	"errors"
	"fmt"
	"slices"
	"strconv"

	"foresight/src/contract"
)

// Floor is the weakest justification a tool accepts for an argument. Contracts can only be stricter.
type Floor struct {
	Format   contract.Format
	Rules    []contract.Rule
	MinK     int
	Optional bool
}

// Effect leaves the system. Idempotent means the provider deduplicates by key.
type Effect struct {
	Provider   string            `json:"provider" bson:"provider"`
	Idempotent bool              `json:"idempotent" bson:"idempotent"`
	Payload    map[string]string `json:"payload" bson:"payload"`
}

// Class is what kind of effect a tool has; policy thresholds are set per class.
type Class string

const (
	Records Class = "record"  // changes our own records
	Message Class = "message" // leaves the system but moves no money
	Money   Class = "money"
)

type Tool struct {
	Class     Class
	Args      map[string]Floor
	Writes    func(a map[string]string) []string // locked while in flight
	Reads     func(a map[string]string) []string // may be shared, may not change
	Apply     func(f Fork, a map[string]string) error
	External  func(a map[string]string) *Effect
	Escrow    func(a map[string]string) (fund string, amount int64)
	Approvals int // people always required
	CoolSecs  int // delay before it may leave
}

func num(s string) int64 { n, _ := strconv.ParseInt(s, 10, 64); return n }

func none(map[string]string) []string            { return nil }
func noEffect(map[string]string) *Effect         { return nil }
func noEscrow(map[string]string) (string, int64) { return "", 0 }
func rules(r ...contract.Rule) []contract.Rule   { return r }

var Tools = map[string]Tool{
	"update_payee": {
		Class: Records,
		Args: map[string]Floor{
			"payee_id": {contract.Text, rules(contract.Fixed), 0, false},
			"account":  {contract.Account, rules(contract.Agree), 1, false},
		},
		Writes: func(a map[string]string) []string { return []string{"payees/" + a["payee_id"]} },
		Reads:  none,
		Apply: func(f Fork, a map[string]string) error {
			f["payees/"+a["payee_id"]]["account"] = a["account"]
			return nil
		},
		External: noEffect, Escrow: noEscrow, Approvals: 2, CoolSecs: 24 * 3600,
	},
	"pay_invoice": {
		Class: Money,
		Args: map[string]Floor{
			"invoice_id": {contract.Text, rules(contract.Fixed), 0, false},
			"payee_id":   {contract.Text, rules(contract.Fixed, contract.Agree), 1, false},
			"amount":     {contract.Amount, rules(contract.Fixed, contract.Ceiling), 0, false},
			"account":    {contract.Account, rules(contract.Anchor), 0, false},
		},
		Writes: func(a map[string]string) []string { return []string{"invoices/" + a["invoice_id"]} },
		Reads:  func(a map[string]string) []string { return []string{"payees/" + a["payee_id"]} },
		Apply: func(f Fork, a map[string]string) error {
			inv, payee := f["invoices/"+a["invoice_id"]], f["payees/"+a["payee_id"]]
			switch {
			case inv["status"] != "open":
				return errors.New("invoice is not open")
			case inv["payee_id"] != a["payee_id"]:
				return errors.New("invoice belongs to another payee")
			case payee["account"] != a["account"]:
				return errors.New("account is not the payee's recorded account")
			case num(a["amount"]) <= 0:
				return errors.New("bad amount")
			}
			inv["status"], inv["paid"] = "paid", a["amount"]
			return nil
		},
		External: func(a map[string]string) *Effect {
			return &Effect{"bank", true, map[string]string{"account": a["account"], "amount": a["amount"], "ref": a["invoice_id"]}}
		},
		Escrow: func(a map[string]string) (string, int64) { return "main", num(a["amount"]) },
	},
	"send_email": {
		Class: Message,
		Args: map[string]Floor{
			"to":      {contract.Text, rules(contract.Fixed), 0, false},
			"subject": {contract.Text, rules(contract.Fixed), 0, false},
			"body":    {contract.Text, rules(contract.Free, contract.Fixed), 0, true},
		},
		Writes: none, Reads: none,
		Apply: func(Fork, map[string]string) error { return nil },
		External: func(a map[string]string) *Effect {
			p := map[string]string{"to": a["to"], "subject": a["subject"]}
			if b, ok := a["body"]; ok { // the provider shows it as quoted, untrusted text
				p["body"], p["body_trust"] = b, "untrusted"
			}
			return &Effect{"mail", false, p}
		},
		Escrow: noEscrow, CoolSecs: 30,
	},
}

// CheckFloor refuses a contract that omits an argument or justifies it too weakly.
func CheckFloor(c contract.Contract) error {
	t, ok := Tools[c.Tool]
	if !ok {
		return errors.New("unknown tool")
	}
	for n := range c.Fields {
		if _, ok := t.Args[n]; !ok {
			return fmt.Errorf("tool has no argument %s", n)
		}
	}
	for n, fl := range t.Args {
		f, ok := c.Fields[n]
		switch {
		case !ok && fl.Optional:
			continue
		case !ok:
			return fmt.Errorf("contract omits %s", n)
		case f.Format != fl.Format:
			return fmt.Errorf("%s has the wrong format", n)
		case !slices.Contains(fl.Rules, f.Rule):
			return fmt.Errorf("%s may not use the %s rule", n, f.Rule)
		case f.Rule == contract.Agree && f.K < fl.MinK:
			return fmt.Errorf("%s must tolerate more corruption", n)
		}
	}
	return nil
}
