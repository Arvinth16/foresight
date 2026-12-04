package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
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

func reg() (*registry.Registry, error) {
	return registry.Load(env("REGISTRY", "config/local/registry.json"))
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
	return listen(ctx, env("ADDR", "127.0.0.1:8088"), g.Handler())
}

func runPolicy(ctx context.Context) error {
	k, err := sign.Seed(os.Getenv("POLICY_SEED"))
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
	k, err := sign.Seed(os.Getenv("EXECUTOR_SEED"))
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
	e := &engine.Executor{Store: st, Policy: pc, Runner: fast, Sender: bank.Client{URL: env("BANK_URL", "http://127.0.0.1:8089"), HTTP: h, Key: k}, SendTimeout: 5 * time.Second, Workers: 16}
	go func() {
		for ctx.Err() == nil {
			if err := e.Reconcile(ctx); err != nil && ctx.Err() == nil {
				slog.Warn("reconcile", "err", err)
			}
			time.Sleep(5 * time.Second)
		}
	}()
	go listen(ctx, env("ADDR", "127.0.0.1:8092"), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "ok") }))
	queue.Work(ctx, rd, e, 16, 2*time.Second)
	return nil
}

func runSealer(ctx context.Context) error {
	k, err := sign.Seed(os.Getenv("SEALER_SEED"))
	if err != nil {
		return err
	}
	st, err := store(ctx)
	if err != nil {
		return err
	}
	s := &engine.Sealer{Store: st, Key: k}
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
