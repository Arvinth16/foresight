package bank

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Stripe sends payments to Stripe's test mode as PaymentIntents: a real provider's API, its idempotency
// keys and its records, with no real money. Foresight's action id is the Idempotency-Key, so a retry under
// the same key returns the first answer instead of paying twice. Live keys are refused.
type Stripe struct {
	Key  string // sk_test_... or rk_test_...
	URL  string // https://api.stripe.com, or a test double
	HTTP *http.Client
	Gap  time.Duration // minimum spacing between requests; Stripe's test mode allows about 25 a second

	pace sync.Mutex
	next time.Time

	look  sync.Mutex
	taken time.Time     // when the listing in seen was started
	seen  map[string]pi // recent PaymentIntents by Foresight action id
}

type pi struct {
	ID       string            `json:"id"`
	Amount   int64             `json:"amount"`
	Status   string            `json:"status"`
	Metadata map[string]string `json:"metadata"`
}

// LoadStripe reads a test-mode key from a file. It refuses anything but a test key.
func LoadStripe(path string) (*Stripe, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	k := strings.TrimSpace(string(b))
	if !strings.HasPrefix(k, "sk_test_") && !strings.HasPrefix(k, "rk_test_") {
		return nil, errors.New("only a Stripe test-mode key (sk_test_ or rk_test_) is accepted")
	}
	return &Stripe{Key: k, URL: "https://api.stripe.com", HTTP: &http.Client{Timeout: 20 * time.Second}, Gap: 50 * time.Millisecond}, nil
}

// wait holds a request until its slot, so many workers together stay under Stripe's rate limit.
func (s *Stripe) wait(ctx context.Context) error {
	s.pace.Lock()
	now := time.Now()
	at := s.next
	if at.Before(now) {
		at = now
	}
	s.next = at.Add(s.Gap)
	s.pace.Unlock()
	t := time.NewTimer(time.Until(at))
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// req sends one request. A 429 means Stripe did not process it, so it is sent again, with the same
// Idempotency-Key, after a pause; anything else is returned as it came.
func (s *Stripe) req(ctx context.Context, method, path string, form url.Values, key string) (*http.Response, error) {
	for pause := 250 * time.Millisecond; ; pause *= 2 {
		if err := s.wait(ctx); err != nil {
			return nil, err
		}
		var body io.Reader
		if form != nil {
			body = strings.NewReader(form.Encode())
		}
		r, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(s.URL, "/")+path, body)
		if err != nil {
			return nil, err
		}
		r.Header.Set("Authorization", "Bearer "+s.Key)
		if form != nil {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		r.GetBody = nil // net/http must never replay this by itself
		res, err := s.HTTP.Do(r)
		if err != nil || res.StatusCode != http.StatusTooManyRequests || pause > 4*time.Second {
			return res, err
		}
		res.Body.Close()
		t := time.NewTimer(pause)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		}
	}
}

// Send charges Stripe's always-successful test card for the payment and records the payee's account and
// invoice in the PaymentIntent's metadata, which is what Known compares against.
func (s *Stripe) Send(ctx context.Context, provider, key string, p map[string]string) error {
	if provider != "bank" {
		return ErrRejected
	}
	amt, err := strconv.ParseInt(p["amount"], 10, 64)
	if err != nil || amt <= 0 {
		return ErrRejected
	}
	f := url.Values{
		"amount": {strconv.FormatInt(amt, 10)}, "currency": {"gbp"}, "confirm": {"true"},
		"payment_method": {"pm_card_visa"}, "automatic_payment_methods[enabled]": {"true"},
		"automatic_payment_methods[allow_redirects]": {"never"},
		"description":                {"Foresight " + p["ref"]},
		"metadata[foresight_action]": {key},
		"metadata[account]":          {p["account"]},
		"metadata[ref]":              {p["ref"]},
	}
	res, err := s.req(ctx, "POST", "/v1/payment_intents", f, key)
	if err != nil {
		return err // ambiguous: it may have arrived
	}
	defer res.Body.Close()
	var v struct {
		Status string `json:"status"`
	}
	json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&v)
	switch {
	case res.StatusCode == 200 && (v.Status == "succeeded" || v.Status == "processing"):
		return nil
	case res.StatusCode == 400 || res.StatusCode == 402:
		return ErrRejected // invalid or declined: no money moved
	}
	return errors.New("stripe status " + strconv.Itoa(res.StatusCode) + " " + v.Status) // ambiguous
}

// Known looks for this action's PaymentIntent in a listing of the last 7 days. Listing is read-your-writes,
// unlike Stripe's search, which can lag and would report a payment missing. Lookups share one listing:
// a payment found in it is reused, but "not found" is only answered from a listing started after the
// question was asked, so a payment made just before is never missed.
func (s *Stripe) Known(ctx context.Context, key string) (bool, map[string]string, error) {
	asked := time.Now()
	s.look.Lock()
	defer s.look.Unlock()
	p, ok := s.seen[key]
	if !ok && s.taken.Before(asked) {
		seen, err := s.list(ctx)
		if err != nil {
			return false, nil, err
		}
		s.seen, s.taken = seen, asked
		p, ok = seen[key]
	}
	if !ok || (p.Status != "succeeded" && p.Status != "processing") { // missing, or declined or cancelled
		return false, nil, nil
	}
	return true, map[string]string{"account": p.Metadata["account"], "amount": strconv.FormatInt(p.Amount, 10), "ref": p.Metadata["ref"]}, nil
}

func (s *Stripe) list(ctx context.Context) (map[string]pi, error) {
	seen := map[string]pi{}
	after := ""
	since := strconv.FormatInt(time.Now().Add(-7*24*time.Hour).Unix(), 10)
	for page := 0; page < 50; page++ {
		q := url.Values{"limit": {"100"}, "created[gte]": {since}}
		if after != "" {
			q.Set("starting_after", after)
		}
		res, err := s.req(ctx, "GET", "/v1/payment_intents?"+q.Encode(), nil, "")
		if err != nil {
			return nil, err
		}
		var v struct {
			Data    []pi `json:"data"`
			HasMore bool `json:"has_more"`
		}
		err = json.NewDecoder(io.LimitReader(res.Body, 8<<20)).Decode(&v)
		res.Body.Close()
		if err != nil || res.StatusCode != 200 {
			return nil, errors.New("stripe lookup failed, status " + strconv.Itoa(res.StatusCode))
		}
		for _, p := range v.Data {
			if a := p.Metadata["foresight_action"]; a != "" {
				if _, dup := seen[a]; !dup || p.Status == "succeeded" { // newest first; keep any that paid
					seen[a] = p
				}
			}
		}
		if !v.HasMore || len(v.Data) == 0 {
			return seen, nil
		}
		after = v.Data[len(v.Data)-1].ID
	}
	return nil, errors.New("stripe lookup: too many payments to search")
}

// Route sends payments to one provider and everything else (email) to another.
type Route struct {
	Bank, Other interface {
		Send(ctx context.Context, provider, key string, p map[string]string) error
		Known(ctx context.Context, key string) (bool, map[string]string, error)
	}
}

func (r Route) Send(ctx context.Context, provider, key string, p map[string]string) error {
	if provider == "bank" {
		return r.Bank.Send(ctx, provider, key, p)
	}
	return r.Other.Send(ctx, provider, key, p)
}

func (r Route) Known(ctx context.Context, key string) (bool, map[string]string, error) {
	return r.Bank.Known(ctx, key)
}
