package stripe_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"foresight/src/bank"
)

// connectDouble answers /v1/transfers like Stripe: a repeated Idempotency-Key returns the first transfer.
func connectDouble(t *testing.T, balance int64) (*bank.Connect, func() int) {
	var mu sync.Mutex
	var all []map[string]any
	byKey := map[string]map[string]any{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method == "POST" {
			r.ParseForm()
			if tr, ok := byKey[r.Header.Get("Idempotency-Key")]; ok {
				json.NewEncoder(w).Encode(tr)
				return
			}
			amt, _ := strconv.ParseInt(r.PostForm.Get("amount"), 10, 64)
			if amt > balance {
				w.WriteHeader(400)
				json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": "balance_insufficient"}})
				return
			}
			balance -= amt
			tr := map[string]any{"id": "tr_" + strconv.Itoa(len(all)+1), "amount": amt, "amount_reversed": 0, "currency": "gbp", "created": time.Now().Unix(),
				"destination": r.PostForm.Get("destination"), "transfer_group": r.PostForm.Get("transfer_group"),
				"metadata": map[string]string{"foresight_action": r.PostForm.Get("metadata[foresight_action]"), "account": r.PostForm.Get("metadata[account]"), "ref": r.PostForm.Get("metadata[ref]")}}
			all, byKey[r.Header.Get("Idempotency-Key")] = append(all, tr), tr
			json.NewEncoder(w).Encode(tr)
			return
		}
		g := r.URL.Query().Get("transfer_group")
		out := []map[string]any{}
		for _, tr := range all {
			if g == "" || tr["transfer_group"] == g {
				out = append(out, tr)
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"data": out, "has_more": false})
	}))
	t.Cleanup(srv.Close)
	s := &bank.Stripe{Key: "sk_test_double", URL: srv.URL, HTTP: srv.Client()}
	return &bank.Connect{Stripe: s, Accounts: map[string]string{"GB12ACME": "acct_acme"}}, func() int { mu.Lock(); defer mu.Unlock(); return len(all) }
}

func TestConnectPaysTheTrustedAccountsSupplierOnce(t *testing.T) {
	c, count := connectDouble(t, 10000)
	p := map[string]string{"account": "GB12ACME", "amount": "1000", "ref": "INV-1"}
	for i := 0; i < 2; i++ { // the retry returns the first transfer
		if err := c.Send(ctx, "bank", "act_c1", p); err != nil {
			t.Fatal(err)
		}
	}
	if count() != 1 {
		t.Fatalf("%d transfers", count())
	}
	ok, got, err := c.Known(ctx, "act_c1")
	if err != nil || !ok || got["amount"] != "1000" || got["account"] != "GB12ACME" {
		t.Fatal(ok, got, err)
	}
	if err := c.Send(ctx, "bank", "act_c2", map[string]string{"account": "GB99EVIL", "amount": "1000"}); !errors.Is(err, bank.ErrRejected) {
		t.Fatal("paid an account with no connected supplier:", err)
	}
	if err := c.Send(ctx, "bank", "act_c3", map[string]string{"account": "GB12ACME", "amount": "900000"}); !errors.Is(err, bank.ErrRejected) {
		t.Fatal("not enough balance must be a certain refusal:", err)
	}
	moved, foreign, err := c.Moved(ctx, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	if err != nil || moved["act_c1"] != 1000 || len(foreign) != 0 {
		t.Fatal(moved, foreign, err)
	}
}

func sign(body []byte, secret string, at int64) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(strconv.FormatInt(at, 10) + "."))
	m.Write(body)
	return "t=" + strconv.FormatInt(at, 10) + ",v1=" + hex.EncodeToString(m.Sum(nil))
}

func TestWebhookSignature(t *testing.T) {
	body := []byte(`{"id":"evt_1","type":"transfer.reversed","created":1,"data":{"object":{"id":"tr_1","transfer_group":"act_x","metadata":{"foresight_action":"act_x"}}}}`)
	now := time.Now()
	e, err := bank.VerifyWebhook(body, sign(body, "whsec_a", now.Unix()), "whsec_a", now, 5*time.Minute)
	if err != nil || e.ID != "evt_1" {
		t.Fatal(e, err)
	}
	if a, ok := bank.ReversedAction(e); !ok || a != "act_x" {
		t.Fatal(a, ok)
	}
	for name, c := range map[string]struct {
		body   []byte
		header string
	}{
		"other secret": {body, sign(body, "whsec_b", now.Unix())},
		"replayed":     {body, sign(body, "whsec_a", now.Add(-10*time.Minute).Unix())},
		"altered body": {append([]byte{' '}, body...), sign(body, "whsec_a", now.Unix())},
		"no signature": {body, "t=" + strconv.FormatInt(now.Unix(), 10)},
	} {
		if _, err := bank.VerifyWebhook(c.body, c.header, "whsec_a", now, 5*time.Minute); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
