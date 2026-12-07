// Package stripe_test checks the Stripe test-mode adapter: against a double that keeps Stripe's
// idempotency and listing rules, and, when config/local/stripe_test_key exists, against Stripe itself.
package stripe_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"foresight/src/bank"
)

var ctx = context.Background()

// tooMany makes the double answer the next n requests with 429, processing nothing, as Stripe does.
var tooMany atomic.Int32

type pi struct {
	ID       string            `json:"id"`
	Amount   int64             `json:"amount"`
	Status   string            `json:"status"`
	Metadata map[string]string `json:"metadata"`
}

// double answers like Stripe: a repeated Idempotency-Key returns the first result and creates nothing, and
// search finds PaymentIntents by their metadata.
func double(t *testing.T) (*bank.Stripe, func() int) {
	var mu sync.Mutex
	var all []pi
	byKey := map[string]pi{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for n := tooMany.Load(); n > 0; n = tooMany.Load() {
			if tooMany.CompareAndSwap(n, n-1) {
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
		}
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer sk_test_double" {
			w.WriteHeader(401)
			return
		}
		switch r.Method {
		case "POST":
			r.ParseForm()
			k := r.Header.Get("Idempotency-Key")
			if p, ok := byKey[k]; ok {
				json.NewEncoder(w).Encode(p)
				return
			}
			amt, _ := strconv.ParseInt(r.PostForm.Get("amount"), 10, 64)
			p := pi{ID: "pi_" + strconv.Itoa(len(all)+1), Amount: amt, Status: "succeeded", Metadata: map[string]string{
				"foresight_action": r.PostForm.Get("metadata[foresight_action]"), "account": r.PostForm.Get("metadata[account]"), "ref": r.PostForm.Get("metadata[ref]")}}
			if r.PostForm.Get("payment_method") == "pm_card_chargeDeclined" || amt > 99999999 {
				w.WriteHeader(402)
				json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"type": "card_error"}})
				return
			}
			all, byKey[k] = append(all, p), p
			json.NewEncoder(w).Encode(p)
		case "GET":
			if strings.HasSuffix(r.URL.Path, "/search") { // metadata['foresight_action']:'<id>'
				q := r.URL.Query().Get("query")
				want := strings.TrimSuffix(strings.TrimPrefix(q, "metadata['foresight_action']:'"), "'")
				out := []pi{}
				for _, p := range all {
					if p.Metadata["foresight_action"] == want {
						out = append(out, p)
					}
				}
				json.NewEncoder(w).Encode(map[string]any{"data": out, "has_more": false})
				return
			}
			// newest first, two per page
			after, out, i := r.URL.Query().Get("starting_after"), []pi{}, len(all)-1
			for ; after != "" && i >= 0 && all[i].ID != after; i-- {
			}
			if after != "" {
				i--
			}
			for ; i >= 0 && len(out) < 2; i-- {
				out = append(out, all[i])
			}
			json.NewEncoder(w).Encode(map[string]any{"data": out, "has_more": i >= 0})
		}
	}))
	t.Cleanup(srv.Close)
	return &bank.Stripe{Key: "sk_test_double", URL: srv.URL, HTTP: srv.Client()}, func() int { mu.Lock(); defer mu.Unlock(); return len(all) }
}

func pay(ref string) map[string]string {
	return map[string]string{"account": "GB12ACME", "amount": "1000", "ref": ref}
}

func TestRetryUnderTheSameKeyPaysOnce(t *testing.T) {
	s, count := double(t)
	for i := 0; i < 3; i++ {
		if err := s.Send(ctx, "bank", "act_1", pay("inv-1")); err != nil {
			t.Fatal(err)
		}
	}
	if count() != 1 {
		t.Fatalf("%d payments for one key", count())
	}
}

func TestKnownFindsItBySearch(t *testing.T) {
	s, _ := double(t)
	for i := 1; i <= 5; i++ {
		if err := s.Send(ctx, "bank", "act_"+strconv.Itoa(i), pay("inv-"+strconv.Itoa(i))); err != nil {
			t.Fatal(err)
		}
	}
	known, p, err := s.Known(ctx, "act_1")
	if err != nil || !known || p["account"] != "GB12ACME" || p["amount"] != "1000" || p["ref"] != "inv-1" {
		t.Fatal(known, p, err)
	}
	if known, _, err := s.Known(ctx, "act_never"); err != nil || known {
		t.Fatal("an unsent key is known", err)
	}
	if _, _, err := s.Known(ctx, "act_1' OR status:'succeeded"); err == nil {
		t.Fatal("a key that could change the search query was used")
	}
}

func TestDeclineIsARejection(t *testing.T) {
	s, count := double(t)
	err := s.Send(ctx, "bank", "act_big", map[string]string{"account": "GB12ACME", "amount": "100000000", "ref": "inv-x"})
	if !errors.Is(err, bank.ErrRejected) || count() != 0 {
		t.Fatal("a declined payment must be a certain rejection", err)
	}
}

func TestLiveKeysAreRefused(t *testing.T) {
	f := filepath.Join(t.TempDir(), "k")
	os.WriteFile(f, []byte("sk_live_x\n"), 0o600)
	if _, err := bank.LoadStripe(f); err == nil {
		t.Fatal("a live key was accepted")
	}
}

// TestStripeTestMode runs against Stripe itself when a test key is present. Test mode moves no money.
func TestStripeTestMode(t *testing.T) {
	s, err := bank.LoadStripe(filepath.Join("..", "..", "config", "local", "stripe_test_key"))
	if errors.Is(err, os.ErrNotExist) {
		t.Skip("no config/local/stripe_test_key")
	}
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 6)
	rand.Read(b)
	key := "act_live_" + hex.EncodeToString(b)
	for i := 0; i < 2; i++ { // the second send is a retry: Stripe must return the first result
		if err := s.Send(ctx, "bank", key, pay("inv-live")); err != nil {
			t.Fatal(err)
		}
	}
	var known bool
	var p map[string]string
	t0 := time.Now()
	for time.Since(t0) < 90*time.Second && !known && err == nil { // Stripe's search shows a payment within about a minute
		time.Sleep(3 * time.Second)
		known, p, err = s.Known(ctx, key)
	}
	if err != nil || !known || p["amount"] != "1000" || p["account"] != "GB12ACME" {
		t.Fatal("Stripe does not hold the payment as sent:", known, p, err)
	}
	t.Logf("paid %s once in Stripe test mode; search found it after %s", key, time.Since(t0).Round(time.Second))
}

// A 429 means Stripe did nothing; the client waits and sends the same request again, and it pays once.
func TestTooManyRequestsIsRetriedAndPaysOnce(t *testing.T) {
	s, count := double(t)
	tooMany.Store(3)
	c, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	if err := s.Send(c, "bank", "act_busy", pay("INV-9")); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 1 {
		t.Fatalf("%d payments, want 1", n)
	}
	tooMany.Store(2)
	if ok, _, err := s.Known(c, "act_busy"); err != nil || !ok {
		t.Fatalf("known %v %v", ok, err)
	}
}

// A payment is found by the very next lookup after it was made, with many made at once.
func TestFoundRightAfterPaying(t *testing.T) {
	s, _ := double(t)
	if ok, _, err := s.Known(ctx, "act_late"); err != nil || ok {
		t.Fatalf("before paying: %v %v", ok, err)
	}
	if err := s.Send(ctx, "bank", "act_late", pay("INV-10")); err != nil {
		t.Fatal(err)
	}
	if ok, _, err := s.Known(ctx, "act_late"); err != nil || !ok {
		t.Fatalf("after paying: %v %v", ok, err)
	}
	var wg sync.WaitGroup
	miss := atomic.Int32{}
	for i := range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			k := "act_many_" + strconv.Itoa(i)
			if s.Send(ctx, "bank", k, pay(k)) != nil {
				miss.Add(1)
				return
			}
			if ok, _, err := s.Known(ctx, k); err != nil || !ok {
				miss.Add(1)
			}
		}()
	}
	wg.Wait()
	if miss.Load() != 0 {
		t.Fatalf("%d payments not found right after they were made", miss.Load())
	}
}
