// Package bank is a simulated provider that obeys only the executor, with fault injection, and its client.
package bank

import (
	"bytes"
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"foresight/src/telemetry"
	"io"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"foresight/src/sign"
)

type order struct {
	Provider string            `json:"provider"`
	Key      string            `json:"key"`
	Payload  map[string]string `json:"payload"`
	At       int64             `json:"at"`
}

// Server counts real effects so tests can detect duplicates. State is in memory.
type Server struct {
	Executor sign.Key
	mu       sync.Mutex
	seen     map[string]map[string]string
	effects  []map[string]string
	fault    func() string // "", drop, lost, reject, slow
}

func (s *Server) SetFault(f func() string) { s.mu.Lock(); s.fault = f; s.mu.Unlock() }
func (s *Server) Count() int               { s.mu.Lock(); defer s.mu.Unlock(); return len(s.effects) }
func (s *Server) Effects() []map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]map[string]string{}, s.effects...)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" {
		fmt.Fprint(w, "ok")
		return
	}
	var o order
	if json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&o) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if age := time.Now().Unix() - o.At; age > maxAge || age < -maxAge || !sign.Verify(s.Executor, "order", o, r.Header.Get("X-Signature")) {
		http.Error(w, "only the executor may instruct this bank", http.StatusForbidden)
		return
	}
	if r.URL.Path == "/lookup" {
		s.mu.Lock()
		p, ok := s.seen[o.Key]
		s.mu.Unlock()
		json.NewEncoder(w).Encode(map[string]any{"known": ok, "payload": p})
		return
	}
	s.mu.Lock()
	inject := s.fault
	s.mu.Unlock()
	f := ""
	if inject != nil {
		f = inject()
	}
	hang := func() {
		if h, ok := w.(http.Hijacker); ok {
			if c, _, err := h.Hijack(); err == nil {
				c.Close()
			}
		}
	}
	switch f {
	case "drop":
		hang()
		return
	case "reject":
		http.Error(w, "rejected", http.StatusUnprocessableEntity)
		return
	case "slow":
		time.Sleep(300 * time.Millisecond)
	}
	s.mu.Lock()
	if s.seen == nil {
		s.seen = map[string]map[string]string{}
	}
	old, dup := s.seen[o.Key]
	if dup && o.Provider == "bank" && !maps.Equal(old, o.Payload) {
		s.mu.Unlock()
		http.Error(w, "key reused with different content", http.StatusConflict)
		return
	}
	if o.Provider != "bank" || !dup { // only the bank deduplicates
		s.seen[o.Key] = o.Payload
		s.effects = append(s.effects, o.Payload)
	}
	s.mu.Unlock()
	if f == "lost" {
		hang()
		return
	}
	fmt.Fprint(w, `{"ok":true}`)
}

// MaxOrderAge is how long an order stays acceptable: the bank refuses one signed longer ago (or that far
// in the future), so after it an order still in flight can no longer take effect.
const MaxOrderAge = 60 * time.Second

const maxAge = int64(MaxOrderAge / time.Second)

// ErrRejected means the provider certainly did nothing. Any other error is ambiguous.
var ErrRejected = errors.New("provider rejected the request")

type Client struct {
	URL  string
	HTTP *http.Client
	Key  crypto.Signer
}

var errNotSigned = errors.New("could not sign the order")

func (c Client) do(ctx context.Context, path string, o order) (*http.Response, error) {
	o.At = time.Now().Unix()
	b, _ := json.Marshal(o)
	req, err := http.NewRequestWithContext(ctx, "POST", strings.TrimRight(c.URL, "/")+path, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	sig := sign.Sign(c.Key, "order", o)
	if sig == "" {
		return nil, errNotSigned // nothing was sent, so the same key is safely retried
	}
	req.Header.Set("X-Signature", sig)
	req.Header.Set("Idempotency-Key", o.Key)
	req.GetBody = nil // net/http must never replay this by itself
	telemetry.Inject(ctx, req.Header)
	return c.HTTP.Do(req)
}

func (c Client) Send(ctx context.Context, provider, key string, payload map[string]string) error {
	res, err := c.do(ctx, "/"+provider, order{Provider: provider, Key: key, Payload: payload})
	if err != nil {
		return err
	}
	defer res.Body.Close()
	io.Copy(io.Discard, io.LimitReader(res.Body, 1<<16))
	switch res.StatusCode {
	case 200:
		return nil
	case 400, 422:
		return ErrRejected
	}
	return errors.New("provider status " + strconv.Itoa(res.StatusCode))
}

// Known asks whether the provider holds an order with this key.
func (c Client) Known(ctx context.Context, key string) (bool, map[string]string, error) {
	res, err := c.do(ctx, "/lookup", order{Key: key})
	if err != nil {
		return false, nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return false, nil, errors.New("lookup failed")
	}
	var v struct {
		Known   bool
		Payload map[string]string
	}
	err = json.NewDecoder(io.LimitReader(res.Body, 1<<16)).Decode(&v)
	return v.Known, v.Payload, err
}
