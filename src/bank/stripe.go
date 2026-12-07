package bank

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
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
	status := strictStatus(res.Body)
	switch {
	case res.StatusCode == 200 && (status == "succeeded" || status == "processing"):
		return nil
	case res.StatusCode == 400 || res.StatusCode == 402:
		return ErrRejected // invalid or declined: no money moved
	}
	return errors.New("stripe status " + strconv.Itoa(res.StatusCode) + " " + status) // ambiguous
}

// Known looks this action's PaymentIntents up by the action id in their metadata, one request however many
// payments there are. Stripe's search can lag a newly made payment by up to a minute, so a "no" here is not
// proof: the executor asks only about payments two minutes old and raises an incident only when one stays
// missing for ten (engine.ProviderLag, engine.ProviderMissing). A "yes" is proof.
func (s *Stripe) Known(ctx context.Context, key string) (bool, map[string]string, error) {
	if !actionID.MatchString(key) {
		return false, nil, errors.New("not an action id")
	}
	q := url.Values{"query": {"metadata['foresight_action']:'" + key + "'"}, "limit": {"10"}}
	res, err := s.req(ctx, "GET", "/v1/payment_intents/search?"+q.Encode(), nil, "")
	if err != nil {
		return false, nil, err
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	res.Body.Close()
	var v struct {
		Data []pi `json:"data"`
	}
	if err != nil || res.StatusCode != 200 || json.Unmarshal(b, &v) != nil { // the whole body: trailing bytes are an error
		return false, nil, errors.New("stripe lookup failed, status " + strconv.Itoa(res.StatusCode))
	}
	for _, p := range v.Data {
		if p.Metadata["foresight_action"] == key && (p.Status == "succeeded" || p.Status == "processing") {
			return true, map[string]string{"account": p.Metadata["account"], "amount": strconv.FormatInt(p.Amount, 10), "ref": p.Metadata["ref"]}, nil
		}
	}
	return false, nil, nil // none, or only declined or cancelled ones
}

// actionID keeps the search query to the ids Foresight makes, so nothing can be injected into it.
var actionID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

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

// strictStatus reads a PaymentIntent's status only from a body that is one JSON object with a key spelled
// exactly "status". Anything else reads as no status, which is never taken for a payment.
func strictStatus(r io.Reader) string {
	b, err := io.ReadAll(io.LimitReader(r, 1<<20))
	if err != nil {
		return ""
	}
	var m map[string]json.RawMessage
	var st string
	if json.Unmarshal(b, &m) != nil || json.Unmarshal(m["status"], &st) != nil {
		return ""
	}
	return st
}
