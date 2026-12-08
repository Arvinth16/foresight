package bank

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Connect pays suppliers through Stripe Connect: a payment becomes a Transfer from the platform's balance
// to the supplier's connected account, which Stripe pays out to the supplier's bank. Accounts maps each
// trusted account (the anchored value Foresight checked) to its connected account, and is administrator
// configuration: an agent never names a connected account. The action id is the Idempotency-Key and the
// transfer_group, so a retry returns the first transfer and Known finds it with one exact query.
//
// Stripe Connect does not check the payee's name (Confirmation of Payee); a UK payouts provider does.
type Connect struct {
	*Stripe
	Accounts map[string]string
}

func (c *Connect) Send(ctx context.Context, provider, key string, p map[string]string) error {
	if provider != "bank" {
		return ErrRejected
	}
	dest, ok := c.Accounts[p["account"]]
	amt, err := strconv.ParseInt(p["amount"], 10, 64)
	if !ok || err != nil || amt <= 0 {
		return ErrRejected // no connected account for this trusted account: nothing was sent
	}
	f := url.Values{"amount": {strconv.FormatInt(amt, 10)}, "currency": {"gbp"}, "destination": {dest}, "transfer_group": {key},
		"description": {"Foresight " + p["ref"]}, "metadata[foresight_action]": {key}, "metadata[account]": {p["account"]}, "metadata[ref]": {p["ref"]}}
	res, err := c.req(ctx, "POST", "/v1/transfers", f, key)
	if err != nil {
		return err // ambiguous: it may have arrived
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	var m map[string]json.RawMessage
	var id string
	ok = json.Unmarshal(b, &m) == nil && json.Unmarshal(m["id"], &id) == nil && strings.HasPrefix(id, "tr_")
	switch {
	case res.StatusCode == 200 && ok:
		return nil
	case res.StatusCode == 400 || res.StatusCode == 402:
		return ErrRejected // refused (for example, not enough balance): no money moved
	}
	return errors.New("stripe transfer status " + strconv.Itoa(res.StatusCode)) // ambiguous
}

// transfer is the part of a Stripe Transfer that reconciliation compares.
type transfer struct {
	ID             string            `json:"id"`
	Amount         int64             `json:"amount"`
	AmountReversed int64             `json:"amount_reversed"`
	Currency       string            `json:"currency"`
	Created        int64             `json:"created"`
	Destination    string            `json:"destination"`
	TransferGroup  string            `json:"transfer_group"`
	Metadata       map[string]string `json:"metadata"`
}

func (c *Connect) transfers(ctx context.Context, q url.Values) ([]transfer, error) {
	var out []transfer
	for page := 0; page < 100; page++ {
		res, err := c.req(ctx, "GET", "/v1/transfers?"+q.Encode(), nil, "")
		if err != nil {
			return nil, err
		}
		b, err := io.ReadAll(io.LimitReader(res.Body, 8<<20))
		res.Body.Close()
		var v struct {
			Data    []transfer `json:"data"`
			HasMore bool       `json:"has_more"`
		}
		if err != nil || res.StatusCode != 200 || json.Unmarshal(b, &v) != nil {
			return nil, errors.New("stripe transfer list failed, status " + strconv.Itoa(res.StatusCode))
		}
		out = append(out, v.Data...)
		if !v.HasMore || len(v.Data) == 0 {
			return out, nil
		}
		q.Set("starting_after", v.Data[len(v.Data)-1].ID)
	}
	return nil, errors.New("stripe transfer list: too many pages")
}

// Known looks the payment up by its transfer group, an exact filter on Stripe's side.
func (c *Connect) Known(ctx context.Context, key string) (bool, map[string]string, error) {
	ts, err := c.transfers(ctx, url.Values{"transfer_group": {key}, "limit": {"10"}})
	if err != nil {
		return false, nil, err
	}
	for _, t := range ts {
		if t.Metadata["foresight_action"] == key && t.AmountReversed == 0 && c.Accounts[t.Metadata["account"]] == t.Destination {
			return true, map[string]string{"account": t.Metadata["account"], "amount": strconv.FormatInt(t.Amount, 10), "ref": t.Metadata["ref"]}, nil
		}
	}
	return false, nil, nil
}

// Moved lists the transfers Stripe made between from and to, by Foresight action id ("" when a transfer
// names none), for the daily reconciliation to compare with what the executor settled.
func (c *Connect) Moved(ctx context.Context, from, to time.Time) (map[string]int64, []string, error) {
	ts, err := c.transfers(ctx, url.Values{"created[gte]": {strconv.FormatInt(from.Unix(), 10)}, "created[lt]": {strconv.FormatInt(to.Unix(), 10)}, "limit": {"100"}})
	if err != nil {
		return nil, nil, err
	}
	byAction, foreign := map[string]int64{}, []string{}
	for _, t := range ts {
		if a := t.Metadata["foresight_action"]; a != "" && a == t.TransferGroup {
			byAction[a] += t.Amount - t.AmountReversed
		} else {
			foreign = append(foreign, t.ID)
		}
	}
	return byAction, foreign, nil
}

// Event is a verified Stripe webhook event.
type Event struct {
	ID   string `json:"id"`
	Type string `json:"type"`
	Data struct {
		Object json.RawMessage `json:"object"`
	} `json:"data"`
	Created int64 `json:"created"`
}

// VerifyWebhook checks a Stripe webhook against the endpoint's signing secret, on the raw body: a v1
// HMAC-SHA256 of "<t>.<body>", with t within tolerance of now, so a replayed old event is refused.
func VerifyWebhook(body []byte, header, secret string, now time.Time, tolerance time.Duration) (Event, error) {
	var t int64
	var sigs []string
	for _, kv := range strings.Split(header, ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(kv), "=")
		switch k {
		case "t":
			t, _ = strconv.ParseInt(v, 10, 64)
		case "v1":
			sigs = append(sigs, v)
		}
	}
	if t == 0 || len(sigs) == 0 || secret == "" || tolerance <= 0 {
		return Event{}, errors.New("webhook: missing signature")
	}
	if d := now.Sub(time.Unix(t, 0)); d > tolerance || d < -tolerance {
		return Event{}, errors.New("webhook: outside the time tolerance")
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(strconv.FormatInt(t, 10) + "."))
	mac.Write(body)
	want := mac.Sum(nil)
	for _, s := range sigs {
		if got, err := hex.DecodeString(s); err == nil && hmac.Equal(got, want) {
			var e Event
			if err := json.Unmarshal(body, &e); err != nil || e.ID == "" || e.Type == "" {
				return Event{}, errors.New("webhook: not an event")
			}
			return e, nil
		}
	}
	return Event{}, errors.New("webhook: signature does not match")
}

// ReversedAction reports the Foresight action a transfer.reversed event concerns, if any.
func ReversedAction(e Event) (string, bool) {
	if e.Type != "transfer.reversed" {
		return "", false
	}
	var t transfer
	if json.Unmarshal(e.Data.Object, &t) != nil || t.Metadata["foresight_action"] == "" {
		return "", false
	}
	return t.Metadata["foresight_action"], true
}
