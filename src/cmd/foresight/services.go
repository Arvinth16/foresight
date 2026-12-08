package main

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"foresight/src/metrics"
	"foresight/src/vault"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"foresight/src/auth"
	"foresight/src/bank"
	"foresight/src/engine"
	"foresight/src/gateway"
	"foresight/src/kube"
	"foresight/src/policy"
	"foresight/src/queue"
	"foresight/src/registry"
	"foresight/src/sandbox"
	"foresight/src/sign"
	"foresight/src/trace"

	"github.com/redis/go-redis/v9"
)

// tlsConfig trusts only our own authority, when one is configured.
func tlsConfig() (*tls.Config, error) {
	f := os.Getenv("CA_FILE")
	if f == "" {
		return nil, nil
	}
	b, err := os.ReadFile(f)
	if err != nil {
		return nil, err
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(b) {
		return nil, errors.New("CA_FILE holds no certificate")
	}
	return &tls.Config{RootCAs: p, MinVersion: tls.VersionTLS13}, nil
}

func client(timeout time.Duration) (*http.Client, error) {
	t, err := tlsConfig()
	return &http.Client{Timeout: timeout, Transport: &http.Transport{TLSClientConfig: t, MaxIdleConnsPerHost: 64}}, err
}

// reg loads the administrator-signed registry. The administrator's public key is pinned separately:
// ADMIN_KEY (base64), or the file ADMIN_KEY_FILE (default config/local/admin.pub).
func reg() (*registry.Registry, error) {
	pin := os.Getenv("ADMIN_KEY")
	if pin == "" {
		b, err := os.ReadFile(env("ADMIN_KEY_FILE", "config/local/admin.pub"))
		if err != nil {
			return nil, errors.New("ADMIN_KEY, the administrator's public key, is required")
		}
		pin = strings.TrimSpace(string(b))
	}
	var k sign.Key
	if err := k.UnmarshalText([]byte(pin)); err != nil {
		return nil, err
	}
	return registry.LoadSigned(env("REGISTRY", "config/local/registry.json"), k)
}

func store(ctx context.Context) (*engine.Store, error) {
	r, err := reg()
	if err != nil {
		return nil, err
	}
	return engine.Open(ctx, env("MONGO_URI", "mongodb://127.0.0.1:27117/?directConnection=true"), env("MONGO_DB", "foresight"), r)
}

func redisClient() (*redis.Client, error) {
	o, err := redis.ParseURL(env("REDIS_URL", "redis://127.0.0.1:6390"))
	if err != nil {
		return nil, err
	}
	if o.TLSConfig != nil {
		t, err := tlsConfig()
		if err != nil {
			return nil, err
		}
		if t != nil {
			t.ServerName = o.TLSConfig.ServerName
			o.TLSConfig = t
		}
	}
	return redis.NewClient(o), nil
}

func policyClient() (policy.Client, error) {
	h, err := client(5 * time.Second)
	return policy.Client{URL: env("POLICY_URL", "http://127.0.0.1:8091"), Token: os.Getenv("POLICY_TOKEN"), HTTP: h}, err
}

func runGateway(ctx context.Context) error {
	seed, err := sign.Seed(os.Getenv("TOKEN_SEED"))
	if err != nil {
		return err
	}
	au, err := auth.Load(env("CLIENTS", "config/local/clients.json"), seed.Seed())
	if err != nil {
		return err
	}
	if r := os.Getenv("TOKEN_RESOURCES"); r != "" { // RFC 8707: other services clients may get tokens for, such as the MCP server
		au.Resources = strings.Fields(strings.ReplaceAll(r, ",", " "))
	}
	if f := os.Getenv("ISSUERS"); f != "" { // upstream platforms for RFC 8693 token exchange
		if err := au.LoadIssuers(f); err != nil {
			return err
		}
	}
	st, err := store(ctx)
	if err != nil {
		return err
	}
	rd, err := redisClient()
	if err != nil {
		return err
	}
	pc, err := policyClient()
	if err != nil {
		return err
	}
	fast, err := sandbox.New(ctx, 4, st.Reg)
	if err != nil {
		return err
	}
	in := &engine.Intake{Store: st, Policy: pc, Runner: fast, MaxHeld: 20, Notify: queue.Notify(rd)}
	if img := os.Getenv("REHEARSAL_IMAGE"); img != "" {
		if in.Strict, err = kube.InCluster(img); err != nil {
			return err
		}
	}
	g := &gateway.Gateway{Engine: in, Auth: au, Redis: rd, Limit: 6000, TokenLimit: 300}
	if url := os.Getenv("OLLAMA_URL"); url != "" {
		model := env("OLLAMA_MODEL", "qwen3:4b-instruct-2507-q4_K_M")
		hc := &http.Client{Timeout: 2 * time.Minute}
		g.Model = func(tool string, f []string) *trace.Ollama {
			return &trace.Ollama{URL: url, Model: model, Fields: f, Tool: tool, HTTP: hc}
		}
	}
	if dir := os.Getenv("CONSOLE_DIR"); dir != "" {
		g.Static = http.FileServer(http.Dir(dir))
	}
	h := g.Handler()
	if addr := os.Getenv("CONSOLE_ADDR"); addr != "" { // HTTPS for people's browsers; ADDR stays for in-cluster scrapes
		go func() {
			if err := listenTLS(ctx, addr, h, os.Getenv("CONSOLE_CERT"), os.Getenv("CONSOLE_KEY")); err != nil {
				slog.Error("console", "err", err)
			}
		}()
	}
	return listen(ctx, env("ADDR", "127.0.0.1:8088"), h)
}

func listenTLS(ctx context.Context, addr string, h http.Handler, cert, key string) error {
	s := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, IdleTimeout: time.Minute, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13}}
	go func() {
		<-ctx.Done()
		c, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		s.Shutdown(c)
	}()
	if err := s.ListenAndServeTLS(cert, key); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// signer is the service's key: in Vault when VAULT_ADDR is set (the private key never leaves it),
// otherwise the local seed. Either way it must be the key the signed registry names for this service.
func signer(ctx context.Context, name, seedEnv string, want func(*registry.Registry) sign.Key) (crypto.Signer, error) {
	var k crypto.Signer
	if addr := os.Getenv("VAULT_ADDR"); addr != "" {
		h, err := client(10 * time.Second)
		if err != nil {
			return nil, err
		}
		if k, err = vault.Open(ctx, addr, os.Getenv("VAULT_TOKEN"), name, h); err != nil {
			return nil, err
		}
	} else {
		s, err := sign.Seed(os.Getenv(seedEnv))
		if err != nil {
			return nil, err
		}
		k = s
	}
	r, err := reg()
	if err != nil {
		return nil, err
	}
	if !sign.Public(k).Equal(want(r)) {
		return nil, fmt.Errorf("the %s key is not the one the registry names", name)
	}
	return k, nil
}

func runPolicy(ctx context.Context) error {
	k, err := signer(ctx, "policy", "POLICY_SEED", func(r *registry.Registry) sign.Key { return r.Policy })
	if err != nil {
		return err
	}
	st, err := store(ctx)
	if err != nil {
		return err
	}
	if os.Getenv("POLICY_TOKEN") == "" {
		return errors.New("POLICY_TOKEN is required")
	}
	return listen(ctx, env("ADDR", "127.0.0.1:8091"), (&policy.Service{Reg: st.Reg, Key: k, Read: st}).Handler(os.Getenv("POLICY_TOKEN")))
}

func runExecutor(ctx context.Context) error {
	k, err := signer(ctx, "executor", "EXECUTOR_SEED", func(r *registry.Registry) sign.Key { return r.Executor })
	if err != nil {
		return err
	}
	st, err := store(ctx)
	if err != nil {
		return err
	}
	rd, err := redisClient()
	if err != nil {
		return err
	}
	pc, err := policyClient()
	if err != nil {
		return err
	}
	fast, err := sandbox.New(ctx, 4, st.Reg)
	if err != nil {
		return err
	}
	h, err := client(10 * time.Second)
	if err != nil {
		return err
	}
	var send engine.Sender = bank.Client{URL: env("BANK_URL", "http://127.0.0.1:8089"), HTTP: h, Key: k}
	timeout := 5 * time.Second
	var connect *bank.Connect
	if f := os.Getenv("STRIPE_KEY_FILE"); f != "" { // payments go to Stripe's test mode; email stays simulated
		s, err := bank.LoadStripe(f)
		if err != nil {
			return err
		}
		send, timeout = bank.Route{Bank: s, Other: send}, 20*time.Second // a real API over the internet
		if cf := os.Getenv("STRIPE_CONNECT_FILE"); cf != "" {            // supplier payouts: transfers to connected accounts
			b, err := os.ReadFile(cf)
			if err != nil {
				return err
			}
			connect = &bank.Connect{Stripe: s}
			if err := json.Unmarshal(b, &connect.Accounts); err != nil {
				return errors.New("STRIPE_CONNECT_FILE must map trusted accounts to connected account ids")
			}
			send = bank.Route{Bank: connect, Other: send.(bank.Route).Other}
			slog.Info("payments go to suppliers through Stripe Connect (test mode)", "payees", len(connect.Accounts))
		} else {
			slog.Info("payments go to Stripe test mode")
		}
	}
	e := &engine.Executor{Store: st, Policy: pc, Runner: fast, Sender: send, SendTimeout: timeout, Workers: 16}
	go func() {
		for ctx.Err() == nil {
			if err := e.Reconcile(ctx); err != nil && ctx.Err() == nil {
				slog.Warn("reconcile", "err", err)
			}
			if err := e.Observe(ctx); err != nil && ctx.Err() == nil {
				slog.Warn("observe", "err", err)
			}
			time.Sleep(5 * time.Second)
		}
	}()
	health := http.NewServeMux()
	health.Handle("GET /metrics", metrics.Handler()) // counts only, no values
	health.HandleFunc("GET /readyz", ready(st))
	if connect != nil {
		go func() { // once a day, the day before: what Stripe moved against what was settled
			for ctx.Err() == nil {
				if err := e.ReconcileDay(ctx, connect.Moved, time.Now().UTC().Add(-24*time.Hour)); err != nil && ctx.Err() == nil {
					slog.Warn("daily reconciliation", "err", err)
				}
				select {
				case <-ctx.Done():
				case <-time.After(24 * time.Hour):
				}
			}
		}()
	}
	if f := os.Getenv("STRIPE_WEBHOOK_SECRET_FILE"); f != "" { // Stripe's events, verified and recorded once
		b, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		secret := strings.TrimSpace(string(b))
		health.HandleFunc("POST /webhooks/stripe", func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
			ev, verr := bank.VerifyWebhook(body, r.Header.Get("Stripe-Signature"), secret, time.Now(), 5*time.Minute)
			if err != nil || verr != nil {
				http.Error(w, "bad signature", http.StatusBadRequest)
				return
			}
			rev, _ := bank.ReversedAction(ev)
			if _, err := e.ProviderEvent(r.Context(), ev.ID, ev.Type, rev); err != nil {
				http.Error(w, "try again", http.StatusServiceUnavailable) // Stripe retries for three days
				return
			}
			w.WriteHeader(http.StatusOK)
		})
	}
	health.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "ok") })
	go listen(ctx, env("ADDR", "127.0.0.1:8092"), health)
	queue.Work(ctx, rd, e, 16, 2*time.Second)
	return nil
}

func runSealer(ctx context.Context) error {
	k, err := signer(ctx, "sealer", "SEALER_SEED", func(r *registry.Registry) sign.Key { return r.Sealer })
	if err != nil {
		return err
	}
	st, err := store(ctx)
	if err != nil {
		return err
	}
	s := &engine.Sealer{Store: st, Key: k}
	health := http.NewServeMux()
	health.HandleFunc("GET /readyz", ready(st))
	health.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "ok") })
	go listen(ctx, env("ADDR", "127.0.0.1:8093"), health)
	for ctx.Err() == nil {
		if n, err := s.Seal(ctx); err != nil {
			slog.Error("seal", "sealed", n, "err", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(3 * time.Second):
		}
	}
	return nil
}

func runBank(ctx context.Context) error {
	r, err := reg()
	if err != nil {
		return err
	}
	return listen(ctx, env("ADDR", "127.0.0.1:8089"), &bank.Server{Executor: r.Executor})
}

func listen(ctx context.Context, addr string, h http.Handler) error {
	s := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, IdleTimeout: time.Minute, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13}}
	go func() {
		<-ctx.Done()
		c, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		s.Shutdown(c)
	}()
	slog.Info("listening", "addr", addr)
	var err error
	if cert := os.Getenv("TLS_CERT"); cert != "" {
		err = s.ListenAndServeTLS(cert, os.Getenv("TLS_KEY"))
	} else {
		err = s.ListenAndServe()
	}
	if !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// ready answers a readiness probe: 200 while the database answers, 503 otherwise, so Kubernetes stops
// sending work to a replica that cannot reach it.
func ready(st *engine.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := st.Ready(r.Context()); err != nil {
			http.Error(w, "database unreachable", http.StatusServiceUnavailable)
			return
		}
		fmt.Fprint(w, "ok")
	}
}
