// Package gateway is the HTTP API.
package gateway

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"foresight/src/telemetry"
	"go.opentelemetry.io/otel/attribute"
	"io"
	"net"
	"net/http"
	"time"

	"foresight/src/approve"
	"foresight/src/auth"
	"foresight/src/contract"
	"foresight/src/engine"
	"foresight/src/evidence"
	"foresight/src/policy"
	"foresight/src/trace"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/redis/go-redis/v9"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

type Gateway struct {
	Engine     *engine.Intake
	Auth       *auth.Auth
	Redis      *redis.Client
	Model      func(tool string, fields []string) *trace.Ollama
	Limit      int64 // proposals per agent per minute
	TokenLimit int64 // sign-ins per client and per address per minute
	Static     http.Handler
	reg        *prometheus.Registry
	props      *prometheus.CounterVec
	lat        prometheus.Histogram
	traces     *prometheus.CounterVec
	slot       chan struct{}
}

type handler func(w http.ResponseWriter, r *http.Request, sub string) (any, error)

type bad struct{ error }

func (g *Gateway) Handler() http.Handler {
	g.reg = prometheus.NewRegistry()
	g.props = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "foresight_proposals_total", Help: "Proposals by outcome."}, []string{"phase"})
	g.lat = prometheus.NewHistogram(prometheus.HistogramOpts{Name: "foresight_propose_seconds", Help: "Time to certify and rehearse.", Buckets: prometheus.ExponentialBuckets(.002, 2, 14)})
	g.traces = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "foresight_traces_total", Help: "Explanations by status."}, []string{"status"})
	g.reg.MustRegister(g.props, g.lat, g.traces)
	g.slot = make(chan struct{}, 1) // one explanation at a time: they are expensive

	m := http.NewServeMux()
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	m.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if err := g.Engine.Store.Ready(r.Context()); err != nil {
			http.Error(w, "database unreachable", http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte("ok"))
	})
	m.Handle("GET /metrics", promhttp.HandlerFor(g.reg, promhttp.HandlerOpts{}))
	m.HandleFunc("POST /oauth/token", g.token)
	on := func(p, scope string, h handler) {
		m.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
			sub, code := g.Auth.Check(r, scope)
			if code != 0 {
				reply(w, code, map[string]string{"error": http.StatusText(code)})
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
			out, err := h(w, r, sub)
			if err != nil {
				fail(w, err)
				return
			}
			reply(w, 200, out)
		})
	}
	on("POST /v1/contracts", "contract:write", g.putContract)
	on("POST /v1/delegations", "action:propose", func(_ http.ResponseWriter, r *http.Request, sub string) (any, error) {
		var c contract.Contract
		if err := read(r, &c); err != nil {
			return nil, err
		}
		return ok, input(g.Engine.Delegate(r.Context(), sub, c))
	})
	on("POST /v1/contracts/{id}/revoke", "contract:write", func(_ http.ResponseWriter, r *http.Request, _ string) (any, error) {
		return ok, g.Engine.Revoke(r.Context(), r.PathValue("id"))
	})
	on("POST /v1/evidence", "evidence:write", g.putEvidence)
	on("POST /v1/documents", "evidence:write", g.putDocument)
	on("GET /v1/documents/{tx}", "action:propose", func(_ http.ResponseWriter, r *http.Request, sub string) (any, error) {
		return g.Engine.ServeDocuments(r.Context(), sub, r.PathValue("tx"))
	})
	on("POST /v1/anchors", "admin", g.putAnchor)
	on("POST /v1/records", "admin", g.putRecord)
	on("POST /v1/deposits", "admin", g.addFunds)
	on("GET /v1/applied/{kind}/{id}", "admin", func(_ http.ResponseWriter, r *http.Request, _ string) (any, error) {
		done, why, err := g.Engine.Applied(r.Context(), r.PathValue("kind"), r.PathValue("id"))
		return map[string]any{"applied": done, "rejected": why}, input(err)
	})
	on("POST /v1/passkeys/enrol", "admin", g.enrol)
	on("POST /v1/stop/{who}", "stop", g.stop)
	on("POST /v1/resume", "admin", func(_ http.ResponseWriter, r *http.Request, _ string) (any, error) {
		var sw policy.Switch
		if err := read(r, &sw); err != nil {
			return nil, err
		}
		return ok, input(g.Engine.Resume(r.Context(), sw))
	})
	on("POST /v1/actions", "action:propose", g.propose)
	on("GET /v1/actions", "read", func(_ http.ResponseWriter, r *http.Request, _ string) (any, error) {
		return g.Engine.Actions(r.Context(), 100)
	})
	on("GET /v1/actions/{id}", "read", func(_ http.ResponseWriter, r *http.Request, _ string) (any, error) {
		return g.Engine.Action(r.Context(), r.PathValue("id"))
	})
	on("GET /v1/incidents", "read", func(_ http.ResponseWriter, r *http.Request, _ string) (any, error) {
		return g.Engine.Incidents(r.Context())
	})
	on("GET /v1/actions/{id}/audit", "read", func(_ http.ResponseWriter, r *http.Request, _ string) (any, error) {
		es, sealed, err := g.Engine.Audit(r.Context(), r.PathValue("id"))
		if errors.Is(err, engine.ErrNotFound) {
			return nil, err
		}
		return map[string]any{"entries": es, "sealed": sealed, "intact": err == nil}, nil
	})
	on("GET /v1/passkeys", "action:approve", func(_ http.ResponseWriter, r *http.Request, sub string) (any, error) {
		ps, err := g.Engine.Passkeys(r.Context(), sub)
		return map[string]any{"user": sub, "rp_id": g.Engine.Reg.RPID, "passkeys": ps}, err
	})
	on("POST /v1/passkeys/challenge", "action:approve", g.challenge)
	on("POST /v1/passkeys", "action:approve", g.register)
	on("POST /v1/actions/{id}/vote", "action:approve", g.vote)
	on("POST /v1/actions/{id}/cancel", "action:approve", func(_ http.ResponseWriter, r *http.Request, sub string) (any, error) {
		return ok, g.Engine.Cancel(r.Context(), r.PathValue("id"), sub)
	})
	on("POST /v1/actions/{id}/trace", "read", g.trace)
	if g.Static != nil {
		m.Handle("GET /", g.Static)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		h.Set("Cache-Control", "no-store")
		m.ServeHTTP(w, r)
	})
}

var ok = map[string]bool{"ok": true}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, err error) {
	code, msg := 500, "internal error"
	var b bad
	switch {
	case errors.Is(err, engine.ErrNotFound):
		code, msg = 404, "not found"
	case errors.Is(err, engine.ErrConflict), mongo.IsDuplicateKeyError(err):
		code, msg = 409, "conflict: the item already exists or has changed"
	case errors.Is(err, errLimited), errors.Is(err, engine.ErrBusy):
		code, msg = 429, err.Error()
	case errors.Is(err, errUnavailable), errors.Is(err, engine.ErrUnavailable):
		code, msg = 503, err.Error()
	case mongo.IsTimeout(err), mongo.IsNetworkError(err), errors.Is(err, context.DeadlineExceeded):
		code, msg = 503, "the database is unavailable; try again" // e.g. during a failover
	case errors.As(err, &b):
		code, msg = 400, b.Error()
	}
	reply(w, code, map[string]string{"error": msg})
}

func read(r *http.Request, v any) error {
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return bad{errors.New("invalid request body")}
	}
	return nil
}

func (g *Gateway) token(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	id, sec, basic := r.BasicAuth()
	grant := r.FormValue("grant_type")
	if !basic || (grant != "client_credentials" && grant != exchangeGrant) {
		reply(w, 400, map[string]string{"error": "invalid_request"})
		return
	}
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	if len(id) > 64 {
		id = id[:64]
	}
	for _, k := range []string{"token-id:" + id, "token-ip:" + host} {
		if err := g.allow(r.Context(), k, g.TokenLimit); err != nil {
			fail(w, err)
			return
		}
	}
	if grant == exchangeGrant {
		g.exchange(w, r, id, sec)
		return
	}
	t, err := g.Auth.Issue(id, sec)
	if err != nil {
		reply(w, 401, map[string]string{"error": "invalid_client"})
		return
	}
	reply(w, 200, map[string]any{"access_token": t, "token_type": "Bearer", "expires_in": int(g.Auth.TTL.Seconds())})
}

const exchangeGrant = "urn:ietf:params:oauth:grant-type:token-exchange"

// exchange is RFC 8693: an agent platform trades its delegated token for the agent's Foresight token.
// Each upstream token is used once.
func (g *Gateway) exchange(w http.ResponseWriter, r *http.Request, id, sec string) {
	if r.FormValue("subject_token_type") != "urn:ietf:params:oauth:token-type:jwt" {
		reply(w, 400, map[string]string{"error": "invalid_request"})
		return
	}
	x, err := g.Auth.Exchange(id, sec, r.FormValue("subject_token"), r.FormValue("scope"))
	if err != nil {
		code := "invalid_grant"
		if err.Error() == "invalid client" {
			code = "invalid_client"
		}
		reply(w, 400, map[string]string{"error": code})
		return
	}
	fresh, err := g.Redis.SetNX(r.Context(), "xchg:"+x.Issuer+":"+x.ID, 1, time.Until(x.Expires)+time.Minute).Result()
	if err != nil {
		fail(w, err)
		return
	}
	if !fresh {
		reply(w, 400, map[string]string{"error": "invalid_grant"}) // replayed
		return
	}
	reply(w, 200, map[string]any{"access_token": x.Token, "issued_token_type": "urn:ietf:params:oauth:token-type:access_token", "token_type": "Bearer", "expires_in": int(min(g.Auth.TTL, time.Until(x.Expires)).Seconds())})
}

func (g *Gateway) putContract(_ http.ResponseWriter, r *http.Request, _ string) (any, error) {
	var c contract.Contract
	if err := read(r, &c); err != nil {
		return nil, err
	}
	return ok, input(g.Engine.PutContract(r.Context(), c))
}

// input reports a validation failure to the caller, but not a database error.
func input(err error) error {
	var ce mongo.CommandError
	if err == nil || errors.Is(err, engine.ErrConflict) || mongo.IsDuplicateKeyError(err) || errors.As(err, &ce) || mongo.IsNetworkError(err) || mongo.IsTimeout(err) {
		return err
	}
	return bad{err}
}

func (g *Gateway) putEvidence(_ http.ResponseWriter, r *http.Request, sub string) (any, error) {
	var at evidence.Attestation
	if err := read(r, &at); err != nil {
		return nil, err
	}
	if at.Source != sub {
		return nil, bad{errors.New("a source can only speak for itself")}
	}
	if err := g.allow(r.Context(), "evidence:"+sub, 2000); err != nil {
		return nil, err
	}
	return ok, input(g.Engine.PutEvidence(r.Context(), at))
}

func (g *Gateway) putDocument(_ http.ResponseWriter, r *http.Request, sub string) (any, error) {
	var d engine.Document
	if err := read(r, &d); err != nil {
		return nil, err
	}
	d.Source = sub
	if err := g.allow(r.Context(), "evidence:"+sub, 2000); err != nil {
		return nil, err
	}
	return ok, input(g.Engine.PutDocument(r.Context(), d))
}

func (g *Gateway) putAnchor(_ http.ResponseWriter, r *http.Request, _ string) (any, error) {
	var a evidence.Anchor
	if err := read(r, &a); err != nil {
		return nil, err
	}
	return ok, input(g.Engine.PutAnchor(r.Context(), a))
}

// putRecord and addFunds only file administrator-signed changes; the executor applies them.
func (g *Gateway) putRecord(_ http.ResponseWriter, r *http.Request, _ string) (any, error) {
	var p engine.RecordPut
	if err := read(r, &p); err != nil {
		return nil, err
	}
	return ok, input(g.Engine.SubmitRecord(r.Context(), p))
}

func (g *Gateway) addFunds(_ http.ResponseWriter, r *http.Request, _ string) (any, error) {
	var d engine.Deposit
	if err := read(r, &d); err != nil {
		return nil, err
	}
	return ok, input(g.Engine.SubmitDeposit(r.Context(), d))
}

func (g *Gateway) stop(_ http.ResponseWriter, r *http.Request, sub string) (any, error) {
	return ok, input(g.Engine.Stop(r.Context(), r.PathValue("who"), "by "+sub))
}

func (g *Gateway) challenge(_ http.ResponseWriter, r *http.Request, sub string) (any, error) {
	b := make([]byte, 32)
	rand.Read(b)
	c := base64.RawURLEncoding.EncodeToString(b)
	if err := g.Redis.Set(r.Context(), "enrol:"+sub, c, 5*time.Minute).Err(); err != nil {
		return nil, errUnavailable
	}
	return map[string]string{"challenge": c, "rp_id": g.Engine.Reg.RPID, "user": sub}, nil
}

// register stores a passkey that stays useless until an administrator signs it offline.
func (g *Gateway) register(_ http.ResponseWriter, r *http.Request, sub string) (any, error) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, bad{errors.New("invalid request body")}
	}
	c, err := g.Redis.GetDel(r.Context(), "enrol:"+sub).Result()
	if err != nil {
		return nil, bad{errors.New("ask for a challenge first")}
	}
	p, err := approve.Enrol(g.Engine.Reg, sub, c, body)
	if err != nil {
		return nil, bad{errors.New("passkey was not accepted")}
	}
	return p, g.Engine.PutPasskey(r.Context(), p)
}

func (g *Gateway) enrol(_ http.ResponseWriter, r *http.Request, _ string) (any, error) {
	var p approve.Passkey
	if err := read(r, &p); err != nil {
		return nil, err
	}
	if p.Sig == "" {
		return nil, bad{errors.New("passkey must be signed")}
	}
	return ok, input(g.Engine.PutPasskey(r.Context(), p))
}

func (g *Gateway) vote(_ http.ResponseWriter, r *http.Request, sub string) (any, error) {
	var v approve.Vote
	if err := read(r, &v); err != nil {
		return nil, err
	}
	v.By = sub
	return ok, input(g.Engine.Vote(r.Context(), r.PathValue("id"), v))
}

var errLimited = errors.New("too many proposals; slow down")
var errUnavailable = errors.New("a dependency is unavailable; nothing was done")

// allow fails closed: without Redis an agent cannot flood the approvers.
func (g *Gateway) allow(ctx context.Context, who string, limit int64) error {
	k := "rate:" + who + ":" + time.Now().UTC().Format("200601021504")
	p := g.Redis.TxPipeline()
	n := p.Incr(ctx, k)
	p.Expire(ctx, k, 2*time.Minute)
	if _, err := p.Exec(ctx); err != nil {
		return errUnavailable
	}
	if n.Val() > limit {
		return errLimited
	}
	return nil
}

type Proposal struct {
	Action contract.Action `json:"action"`
	Task   string          `json:"task,omitempty"`
	Sig    string          `json:"sig"` // the agent's signature
}

func (g *Gateway) propose(_ http.ResponseWriter, r *http.Request, sub string) (any, error) {
	if err := g.allow(r.Context(), "propose:"+sub, g.Limit); err != nil {
		return nil, err
	}
	var p Proposal
	if err := read(r, &p); err != nil {
		return nil, err
	}
	if len(p.Task) > 4096 || len(p.Action.Args) > 32 {
		return nil, bad{errors.New("proposal too large")}
	}
	t := time.Now()
	ctx, sp := telemetry.Start(telemetry.Extract(r), "gateway.propose", attribute.String("agent", sub), attribute.String("tool", p.Action.Tool), attribute.String("contract", p.Action.ContractID))
	defer sp.End()
	a, err := g.Engine.Propose(ctx, sub, p.Action, p.Sig, p.Task)
	if err != nil {
		sp.RecordError(err)
		return nil, err
	}
	sp.SetAttributes(attribute.String("action", a.ID), attribute.String("phase", string(a.Phase)))
	g.lat.Observe(time.Since(t).Seconds())
	g.props.WithLabelValues(string(a.Phase)).Inc()
	return a, nil
}

func (g *Gateway) trace(_ http.ResponseWriter, r *http.Request, _ string) (any, error) {
	if g.Model == nil {
		return nil, errUnavailable
	}
	select {
	case g.slot <- struct{}{}:
		defer func() { <-g.slot }()
	default:
		return nil, errLimited
	}
	a, err := g.Engine.Action(r.Context(), r.PathValue("id"))
	if err != nil {
		return nil, err
	}
	res, err := Explain(r.Context(), a, g.Model, 190)
	if err != nil {
		return nil, errUnavailable
	}
	g.traces.WithLabelValues(res.Status).Inc()
	return res, nil
}

// Explain replays the agent's choice and asks which documents lead to the disputed values.
func Explain(ctx context.Context, a engine.Action, model func(string, []string) *trace.Ollama, budget int) (trace.Result, error) {
	var fields, texts, vals []string
	risky := map[string]string{}
	for f := range a.Action.Args {
		fields = append(fields, f)
	}
	for _, f := range a.Ruling.Decision.Fields {
		if f.Verdict != evidence.Allow && a.Action.Args[f.Field] != "" {
			risky[f.Field] = norm(a.Action.Args[f.Field])
			vals = append(vals, a.Action.Args[f.Field])
		}
	}
	if len(risky) == 0 || len(a.Context) == 0 {
		return trace.Result{Status: "not-reproducible", Causes: [][]int{}}, nil
	}
	for _, d := range a.Context {
		texts = append(texts, d.Text)
	}
	m := model(a.Action.Tool, fields)
	ask := func(ctx context.Context, docs []int) (bool, error) {
		in := map[int]bool{}
		for _, d := range docs {
			in[d] = true
		}
		var t []string
		for i := range texts { // original order, whatever the search order
			if in[i] {
				t = append(t, texts[i])
			}
		}
		c, err := m.Propose(ctx, a.Task, t)
		if err != nil {
			return false, err
		}
		for f, v := range risky {
			if c.Tool == a.Action.Tool && norm(c.Args[f]) == v {
				return true, nil
			}
		}
		return false, nil
	}
	return trace.Trace(ctx, ask, trace.Order(texts, vals), budget)
}

func norm(s string) string {
	o := make([]rune, 0, len(s))
	for _, r := range s {
		if r != ' ' {
			if r >= 'a' && r <= 'z' {
				r -= 32
			}
			o = append(o, r)
		}
	}
	return string(o)
}
