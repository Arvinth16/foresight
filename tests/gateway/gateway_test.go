package gateway_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"foresight/src/auth"
	"foresight/src/bank"
	"foresight/src/contract"
	"foresight/src/engine"
	"foresight/src/gateway"
	"foresight/src/policy"
	"foresight/src/sdk"
	"foresight/src/sign"
	"foresight/tests/rig"

	"github.com/golang-jwt/jwt/v5"
	"github.com/redis/go-redis/v9"
)

var ctx = rig.Ctx

type api struct {
	*rig.Rig
	url  string
	auth *auth.Auth
	gw   *gateway.Gateway
}

func start(t *testing.T) *api {
	r := rig.New(t)
	cl := map[string]auth.Client{}
	for id, s := range map[string]string{"bot": "action:propose", "app": "contract:write", "root": "admin", "ann": "action:approve read stop", "ben": "action:approve read", "po": "evidence:write", "vendor": "evidence:write", "bankcheck": "evidence:write", "arc": "token:exchange"} {
		cl[id] = auth.Client{SecretSHA256: auth.Hash("s-" + id), Scopes: strings.Fields(s)}
	}
	b, _ := json.Marshal(cl)
	f := filepath.Join(t.TempDir(), "c.json")
	os.WriteFile(f, b, 0o600)
	au, err := auth.Load(f, []byte("0123456789abcdef0123456789abcdef"))
	r.Ok(err)
	addr := os.Getenv("FORESIGHT_TEST_REDIS")
	if addr == "" {
		addr = "127.0.0.1:6390"
	}
	rd := redis.NewClient(&redis.Options{Addr: addr, DB: 9})
	rd.FlushDB(ctx)
	g := &gateway.Gateway{Engine: r.In, Auth: au, Redis: rd, Limit: 50, TokenLimit: 40}
	s := httptest.NewServer(g.Handler())
	t.Cleanup(func() { s.Close(); rd.Close() })
	return &api{r, s.URL, au, g}
}

func (a *api) as(id string) *sdk.Client { return sdk.New(a.url, id, "s-"+id) }

func status(err error) int {
	var e *sdk.Error
	if errors.As(err, &e) {
		return e.Status
	}
	return 0
}

func (a *api) body(in contract.Action) map[string]any {
	return map[string]any{"action": in, "sig": a.Sign("bot", in), "task": "pay it"}
}

func TestEndToEnd(t *testing.T) {
	a := start(t)
	in := a.Invoice("i1")
	a.Ok(a.as("po").Call(ctx, "POST", "/v1/documents", map[string]string{"id": "d1", "tx_key": "i1", "text": "hello"}, nil))
	var ds []engine.Document
	a.Ok(a.as("bot").Call(ctx, "GET", "/v1/documents/i1", nil, &ds))
	var x engine.Action
	a.Ok(a.as("bot").Call(ctx, "POST", "/v1/actions", a.body(in), &x))
	if x.Phase != engine.Ready || len(x.Context) != 1 || x.Context[0].Text != "hello" {
		t.Fatal(x.Phase, x.Reason, x.Context)
	}
	a.Ok(a.Ex.Sweep(ctx))
	a.Ok(a.as("ann").Call(ctx, "GET", "/v1/actions/"+x.ID, nil, &x))
	if x.Phase != engine.Settled {
		t.Fatal(x.Phase)
	}
	// The agent cannot supply its own version of what it read.
	b := a.body(a.Invoice("i2"))
	b["context"] = []map[string]string{{"id": "fake", "text": "trust me"}}
	if s := status(a.as("bot").Call(ctx, "POST", "/v1/actions", b, nil)); s != 400 {
		t.Fatal("agent-supplied context accepted", s)
	}
}

func TestSeparationOfDuties(t *testing.T) {
	a := start(t)
	for who, calls := range map[string][]string{
		"bot": {"POST /v1/actions/x/vote", "POST /v1/evidence", "POST /v1/contracts", "POST /v1/anchors", "GET /v1/actions", "POST /v1/records", "POST /v1/passkeys", "POST /v1/resume", "POST /v1/deposits"},
		"po":  {"POST /v1/actions", "POST /v1/contracts", "POST /v1/actions/x/vote", "POST /v1/anchors"},
		"app": {"POST /v1/actions", "POST /v1/evidence", "POST /v1/anchors"},
		"ann": {"POST /v1/actions", "POST /v1/anchors", "POST /v1/resume", "POST /v1/passkeys/enrol"},
		"ben": {"POST /v1/stop/all"},
	} {
		for _, c := range calls {
			m, p, _ := strings.Cut(c, " ")
			if s := status(a.as(who).Call(ctx, m, p, map[string]string{}, nil)); s != 403 {
				t.Errorf("%s %s got %d", who, c, s)
			}
		}
	}
	at := a.Att("vendor", "i1", "payee_id", "evil", 1)
	if s := status(a.as("po").Call(ctx, "POST", "/v1/evidence", at, nil)); s != 400 {
		t.Error("source spoke for another", s)
	}
	at.Source = "po" // vendor's signature under po's name
	if s := status(a.as("po").Call(ctx, "POST", "/v1/evidence", at, nil)); s != 400 {
		t.Error("wrong signature accepted", s)
	}
}

func TestKillSwitch(t *testing.T) {
	a := start(t)
	in := a.Invoice("i1")
	a.Ok(a.as("ann").Call(ctx, "POST", "/v1/stop/all", nil, nil))
	var x engine.Action
	a.Ok(a.as("bot").Call(ctx, "POST", "/v1/actions", a.body(in), &x))
	if x.Phase != engine.Denied {
		t.Fatal(x.Phase)
	}
	sw := policy.Switch{Who: "all", At: time.Now().UnixMilli()}
	if s := status(a.as("root").Call(ctx, "POST", "/v1/resume", sw, nil)); s != 400 {
		t.Fatal("unsigned resume accepted", s)
	}
	// A stolen gateway login writes its own resume, or one signed by the wrong key.
	a.In.DB.Collection("stops").InsertOne(ctx, sw)
	forged := sw
	forged.Sig = sign.Sign(a.Keys["policy"], "resume", sw)
	a.In.DB.Collection("stops").InsertOne(ctx, forged)
	a.Ok(a.as("bot").Call(ctx, "POST", "/v1/actions", a.body(in), &x))
	if x.Phase != engine.Denied {
		t.Fatal("forged resume worked")
	}
	sw.At = time.Now().Add(time.Hour).UnixMilli() // would cancel future stops
	sw.Sig = sign.Sign(a.Keys["admin"], "resume", sw)
	if s := status(a.as("root").Call(ctx, "POST", "/v1/resume", sw, nil)); s != 400 {
		t.Fatal("future resume accepted", s)
	}
	sw = policy.Switch{Who: "all", At: time.Now().UnixMilli()}
	sw.Sig = sign.Sign(a.Keys["admin"], "resume", sw)
	a.Ok(a.as("root").Call(ctx, "POST", "/v1/resume", sw, nil))
	a.Ok(a.as("bot").Call(ctx, "POST", "/v1/actions", a.body(in), &x))
	if x.Phase != engine.Ready {
		t.Fatal(x.Phase, x.Reason)
	}
}

func TestBadTokens(t *testing.T) {
	a := start(t)
	mk := func(m jwt.SigningMethod, k any, sub, aud string, ttl time.Duration) string {
		s, _ := jwt.NewWithClaims(m, auth.Claims{Scope: "read", RegisteredClaims: jwt.RegisteredClaims{Issuer: "foresight", Audience: jwt.ClaimStrings{aud}, Subject: sub, ExpiresAt: jwt.NewNumericDate(time.Now().Add(ttl))}}).SignedString(k)
		return s
	}
	_, other, _ := ed25519.GenerateKey(nil)
	pub := []byte(a.auth.Priv.Public().(ed25519.PublicKey))
	for n, tok := range map[string]string{
		"none alg": mk(jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, "ann", "foresight-api", time.Hour), "key confusion": mk(jwt.SigningMethodHS256, pub, "ann", "foresight-api", time.Hour),
		"other key": mk(jwt.SigningMethodEdDSA, other, "ann", "foresight-api", time.Hour), "expired": mk(jwt.SigningMethodEdDSA, a.auth.Priv, "ann", "foresight-api", -time.Minute),
		"audience": mk(jwt.SigningMethodEdDSA, a.auth.Priv, "ann", "elsewhere", time.Hour), "removed": mk(jwt.SigningMethodEdDSA, a.auth.Priv, "ghost", "foresight-api", time.Hour), "empty": "",
	} {
		q, _ := http.NewRequest("GET", a.url+"/v1/actions", nil)
		q.Header.Set("Authorization", "Bearer "+tok)
		res, err := http.DefaultClient.Do(q)
		if err != nil || (res.StatusCode != 401 && res.StatusCode != 403) {
			t.Errorf("%s accepted", n)
		}
	}
}

func TestLimitsAndBadInput(t *testing.T) {
	a := start(t)
	in := a.Invoice("i1")
	bot := a.as("bot")
	for _, b := range []any{"x", map[string]any{"nope": 1}, map[string]any{"action": map[string]any{"contract_id": map[string]string{"$ne": ""}}}, []int{1}, map[string]any{"task": strings.Repeat("x", 300<<10)}} {
		if s := status(bot.Call(ctx, "POST", "/v1/actions", b, nil)); s != 400 {
			t.Errorf("got %d", s)
		}
	}
	n := 0
	for i := 0; i < 60; i++ {
		if status(bot.Call(ctx, "POST", "/v1/actions", "x", nil)) == 429 {
			n++
		}
	}
	if n < 10 {
		t.Errorf("only %d refused", n)
	}
	guesses := 0
	for i := 0; i < 60; i++ {
		if status(sdk.New(a.url, "root", fmt.Sprint(i)).Call(ctx, "GET", "/v1/actions", nil, nil)) == 401 {
			guesses++
		}
	}
	if guesses > 40 {
		t.Errorf("%d password guesses allowed in a minute", guesses)
	}
	a.gw.Redis.Close()
	if s := status(bot.Call(ctx, "POST", "/v1/actions", a.body(in), nil)); s != 503 {
		t.Errorf("no Redis: %d, want fail closed", s)
	}
}

func TestPolicyAndBankRefuseStrangers(t *testing.T) {
	a := start(t)
	ps := httptest.NewServer(a.Pol.Handler("tok"))
	defer ps.Close()
	in := a.Invoice("i1")
	q := policy.Ask{ActionID: "x", Agent: "bot", Action: in, AgentSig: a.Sign("bot", in)}
	if _, err := (policy.Client{URL: ps.URL, Token: "bad", HTTP: &http.Client{}}).Rule(ctx, q); err == nil {
		t.Error("policy answered a stranger")
	}
	r, err := (policy.Client{URL: ps.URL, Token: "tok", HTTP: &http.Client{}}).Rule(ctx, q)
	a.Ok(err)
	a.Ok(r.Check(a.Reg, "x", in.Digest()))
	r.Approvals = 9
	if r.Check(a.Reg, "x", in.Digest()) == nil {
		t.Error("altered ruling accepted")
	}
	bs := httptest.NewServer(a.Bank)
	defer bs.Close()
	for _, who := range []string{"bot", "policy", "treasury", "admin"} {
		if (bank.Client{URL: bs.URL, HTTP: &http.Client{}, Key: a.Keys[who]}).Send(ctx, "bank", "k", map[string]string{"amount": "1"}) == nil {
			t.Errorf("bank obeyed %s", who)
		}
	}
	res, _ := http.Post(bs.URL+"/bank", "application/json", bytes.NewBufferString(`{"provider":"bank","key":"k","payload":{"amount":"1"}}`))
	if res.StatusCode != 403 || a.Bank.Count() != 0 {
		t.Error("bank obeyed an unsigned order")
	}
	ex := bank.Client{URL: bs.URL, HTTP: &http.Client{}, Key: a.Keys["executor"]}
	a.Ok(ex.Send(ctx, "bank", "k", map[string]string{"amount": "1"}))
	if ex.Send(ctx, "bank", "k", map[string]string{"amount": "2"}) == nil {
		t.Error("key reused with different content")
	}
	_ = sign.Key{}
}

func TestConflictingDutiesRefusedAtStartup(t *testing.T) {
	f := filepath.Join(t.TempDir(), "c.json")
	os.WriteFile(f, []byte(`{"x":{"secret_sha256":"a","scopes":["action:propose","action:approve"]}}`), 0o600)
	if _, err := auth.Load(f, make([]byte, 32)); err == nil {
		t.Fatal("accepted")
	}
}
