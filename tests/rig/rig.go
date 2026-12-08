// Package rig builds a complete in-process Foresight for tests, with software passkeys.
package rig

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"foresight/src/ap2"
	"github.com/golang-jwt/jwt/v5"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"foresight/src/approve"
	"foresight/src/bank"
	"foresight/src/contract"
	"foresight/src/engine"
	"foresight/src/evidence"
	"foresight/src/policy"
	"foresight/src/registry"
	"foresight/src/sandbox"
	"foresight/src/sign"

	"github.com/fxamacker/cbor/v2"
)

var Ctx = context.Background()
var seq atomic.Int64
var wasmOnce sync.Once
var wasm *sandbox.WASM

type Rig struct {
	T    testing.TB
	Reg  *registry.Registry
	Keys map[string]ed25519.PrivateKey
	In   *engine.Intake
	Ex   *engine.Executor
	Pol  *policy.Service
	Bank *bank.Server
	Seal *engine.Sealer
	Pass map[string]*Passkey
}

type Passkey struct {
	User, ID string
	k        *ecdsa.PrivateKey
}

func New(t testing.TB) *Rig {
	r := &Rig{T: t, Keys: map[string]ed25519.PrivateKey{}, Pass: map[string]*Passkey{}}
	engine.ProviderLag, engine.ProviderMissing = 0, 0 // the simulated bank shows a payment at once; tests that need a lag set them
	pub := func(n string) sign.Key {
		_, k, _ := ed25519.GenerateKey(nil)
		r.Keys[n] = k
		return sign.Public(k)
	}
	r.Reg = &registry.Registry{Principals: map[string]sign.Key{"treasury": pub("treasury")}, Agents: map[string]sign.Key{"bot": pub("bot"), "bot2": pub("bot2")},
		Sources: map[string]registry.Source{"po": {Key: pub("po"), Domains: []string{"buyer"}}, "vendor": {Key: pub("vendor"), Domains: []string{"vendor"}}, "bankcheck": {Key: pub("bankcheck"), Domains: []string{"bank"}}},
		Admin:   pub("admin"), Policy: pub("policy"), Executor: pub("executor"), Sealer: pub("sealer"),
		Limits: registry.Limits{AgentDay: 60000, AccountDay: 60000, TotalDay: 1000000, CountDay: 1000, HighAmount: 4000}, RPID: "localhost", Origins: []string{"http://localhost:8090"}}
	d := sandbox.Digest()
	r.Reg.Guest = registry.Guest{SHA256: d, Sig: sign.Sign(r.Keys["admin"], "guest", registry.GuestPin{SHA256: d})}
	r.Ok(r.Reg.Validate())
	uri := os.Getenv("FORESIGHT_TEST_MONGO")
	if uri == "" {
		uri = "mongodb://127.0.0.1:27117/?directConnection=true"
	}
	st, err := engine.Open(Ctx, uri, fmt.Sprintf("fs_t_%d_%d", os.Getpid(), seq.Add(1)), r.Reg)
	r.Ok(err)
	r.Ok(st.Indexes(Ctx))
	wasmOnce.Do(func() { wasm, err = sandbox.New(Ctx, 16, r.Reg) })
	r.Ok(err)
	r.Bank = &bank.Server{Executor: r.Reg.Executor}
	srv := httptest.NewServer(r.Bank)
	t.Cleanup(func() {
		srv.Close()
		st.DB.Client().Database(st.DB.Name() + "_seals").Drop(Ctx)
		st.DB.Drop(Ctx)
		st.DB.Client().Disconnect(Ctx)
	})
	r.Pol = &policy.Service{Reg: r.Reg, Key: r.Keys["policy"], Read: st}
	r.In = &engine.Intake{Store: st, Policy: r.Pol, Runner: wasm, MaxHeld: 50}
	r.Ex = &engine.Executor{Store: st, Policy: r.Pol, Runner: wasm, Sender: bank.Client{URL: srv.URL, HTTP: &http.Client{}, Key: r.Keys["executor"]}, SendTimeout: 150 * time.Millisecond, Workers: 8}
	r.Seal = &engine.Sealer{Store: st, Key: r.Keys["sealer"]}
	r.In.Notify = func(id string) { r.Ex.Admit(Ctx, id) } // as the executor's queue does: votes are admitted at once
	for _, u := range []string{"ann", "ben", "cat"} {
		r.Enrol(u)
	}
	r.Ok(r.Deposit("main", 100000))
	r.Ok(r.Record("payees/acme", map[string]string{"account": "GB12ACME"}))
	r.Anchor("acme", "GB12ACME", 1)
	return r
}

func (r *Rig) Ok(err error) {
	r.T.Helper()
	if err != nil {
		r.T.Fatal(err)
	}
}

func (r *Rig) Anchor(payee, acc string, n int64) {
	r.T.Helper()
	r.AnchorAt(payee, acc, n, time.Now().Add(-30*24*time.Hour).Unix())
}

// AnchorAt sets a trusted account as changed at a given time.
func (r *Rig) AnchorAt(payee, acc string, n, at int64) {
	r.T.Helper()
	a := evidence.Anchor{Field: "account", Key: payee, Value: acc, Seq: n, At: at}
	a.Sig = sign.Sign(r.Keys["admin"], "anchor", a)
	r.Ok(r.In.PutAnchor(Ctx, a))
}

func (r *Rig) Att(src, tx, field, val string, n int64) evidence.Attestation {
	now := time.Now().Unix()
	a := evidence.Attestation{Source: src, TxKey: tx, Field: field, Value: val, Seq: n, IssuedAt: now, ExpiresAt: now + 3600}
	a.Sig = sign.Sign(r.Keys[src], "evidence", a)
	return a
}

func (r *Rig) Claim(src, tx, field, val string, n int64) {
	r.T.Helper()
	r.Ok(r.In.PutEvidence(Ctx, r.Att(src, tx, field, val, n)))
}

func (r *Rig) Signed(c contract.Contract) contract.Contract {
	if c.Principal == "" {
		c.Principal = "treasury"
	}
	if c.Agent == "" {
		c.Agent = "bot"
	}
	if c.IssuedAt == 0 {
		c.IssuedAt = time.Now().Unix()
		c.ExpiresAt = c.IssuedAt + 3600
	}
	c.Sig = sign.Sign(r.Keys[c.Principal], "mandate", c.Body())
	return c
}

func PayFields(inv string, max string) map[string]contract.Field {
	return map[string]contract.Field{
		"invoice_id": {Rule: contract.Fixed, Format: contract.Text, Value: inv},
		"payee_id":   {Rule: contract.Agree, Format: contract.Text, Sources: []string{"po", "vendor", "bankcheck"}, K: 1},
		"amount":     {Rule: contract.Ceiling, Format: contract.Amount, Value: max},
		"account":    {Rule: contract.Anchor, Format: contract.Account, AnchorKey: "payee_id"}}
}

// Invoice sets up one payable invoice and returns the honest action.
func (r *Rig) Invoice(id string) contract.Action {
	r.T.Helper()
	r.Ok(r.Record("invoices/"+id, map[string]string{"status": "open", "payee_id": "acme"}))
	for _, s := range []string{"po", "vendor", "bankcheck"} {
		r.Claim(s, id, "payee_id", "acme", 1)
	}
	r.Ok(r.In.PutContract(Ctx, r.Signed(contract.Contract{ID: "c-" + id, TxKey: id, Tool: "pay_invoice", Fields: PayFields(id, "5000")})))
	return contract.Action{ContractID: "c-" + id, Tool: "pay_invoice", Args: map[string]string{"invoice_id": id, "payee_id": "acme", "amount": "1000", "account": "GB12ACME"}}
}

func With(a contract.Action, k, v string) contract.Action {
	m := map[string]string{}
	for x, y := range a.Args {
		m[x] = y
	}
	m[k] = v
	return contract.Action{ContractID: a.ContractID, Tool: a.Tool, Args: m}
}

func (r *Rig) Sign(agent string, a contract.Action) string {
	return sign.Sign(r.Keys[agent], "propose", policy.Proposed{Agent: agent, Action: a})
}

func (r *Rig) Propose(a contract.Action, want engine.Phase) engine.Action {
	r.T.Helper()
	x, err := r.In.Propose(Ctx, "bot", a, r.Sign("bot", a), "")
	r.Ok(err)
	if x.Phase != want {
		r.T.Fatalf("phase %s want %s: %s %+v", x.Phase, want, x.Reason, x.Ruling.Decision)
	}
	return x
}

func (r *Rig) Phase(id string, want engine.Phase) engine.Action {
	r.T.Helper()
	a, err := r.In.Action(Ctx, id)
	r.Ok(err)
	if a.Phase != want {
		r.T.Fatalf("phase %s want %s: %s", a.Phase, want, a.Reason)
	}
	_, _, err = r.In.Audit(Ctx, id)
	r.Ok(err)
	return a
}

func (r *Rig) Funds(avail, held int64) {
	r.T.Helper()
	f, err := r.In.Fund(Ctx, "main")
	r.Ok(err)
	if f.Available != avail || f.Held != held {
		r.T.Fatalf("funds %d/%d want %d/%d", f.Available, f.Held, avail, held)
	}
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// Enrol makes a software passkey and has the administrator sign it.
func (r *Rig) Enrol(user string) *Passkey {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	id := make([]byte, 16)
	rand.Read(id)
	p := &Passkey{user, b64(id), k}
	pb, _ := k.PublicKey.Bytes()
	cose, _ := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: pb[1:33], -3: pb[33:]})
	pk := approve.Passkey{ID: p.ID, User: user, Key: base64.StdEncoding.EncodeToString(cose)}
	pk.Sig = sign.Sign(r.Keys["admin"], "passkey", pk)
	r.Ok(r.In.PutPasskey(Ctx, pk))
	r.Pass[user] = p
	return p
}

// Assert signs a statement the way a browser would. flags 5 means present and verified.
func (p *Passkey) Assert(s approve.Statement, origin string, flags byte) []byte {
	cd, _ := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": s.Challenge(), "origin": origin, "crossOrigin": false})
	rp := sha256.Sum256([]byte("localhost"))
	ad := append(append([]byte{}, rp[:]...), flags, 0, 0, 0, 1)
	ch := sha256.Sum256(cd)
	h := sha256.Sum256(append(append([]byte{}, ad...), ch[:]...))
	sig, _ := ecdsa.SignASN1(rand.Reader, p.k, h[:])
	out, _ := json.Marshal(map[string]any{"id": p.ID, "rawId": p.ID, "type": "public-key", "response": map[string]string{
		"clientDataJSON": b64(cd), "authenticatorData": b64(ad), "signature": b64(sig), "userHandle": b64([]byte(p.User))}})
	return out
}

func (r *Rig) Statement(a engine.Action, kind string) approve.Statement {
	return approve.Statement{Kind: kind, Action: a.ID, Digest: a.Digest, DiffSum: a.DiffSum, Expires: time.Now().Add(10 * time.Minute).Unix()}
}

func (r *Rig) Ballot(user string, a engine.Action, kind string) approve.Vote {
	s := r.Statement(a, kind)
	p := r.Pass[user]
	return approve.Vote{By: user, Cred: p.ID, Statement: s, Assertion: p.Assert(s, "http://localhost:8090", 5)}
}

func (r *Rig) Vote(user string, a engine.Action, kind string) error {
	return r.In.Vote(Ctx, a.ID, r.Ballot(user, a, kind))
}

var adminSeq atomic.Int64

// Deposit has the administrator sign a deposit, files it through the gateway's path, and applies it.
func (r *Rig) Deposit(fund string, pence int64) error {
	d := engine.Deposit{ID: fmt.Sprintf("dep-%d", adminSeq.Add(1)), Fund: fund, Pence: pence, At: time.Now().UnixMilli()}
	d.Sig = sign.Sign(r.Keys["admin"], "deposit", d.Body())
	if err := r.In.SubmitDeposit(Ctx, d); err != nil {
		return err
	}
	return r.Ex.ApplyDeposit(Ctx, d.ID)
}

// Record has the administrator sign a record change and applies it. A record in use gives ErrConflict.
func (r *Rig) Record(id string, data map[string]string) error {
	p := engine.RecordPut{ID: fmt.Sprintf("rec-%d", adminSeq.Add(1)), Record: id, Data: data, At: time.Now().UnixMilli() + adminSeq.Load()}
	p.Sig = sign.Sign(r.Keys["admin"], "record", p.Body())
	if err := r.In.SubmitRecord(Ctx, p); err != nil {
		return err
	}
	return r.Ex.ApplyRecord(Ctx, p.ID)
}

// AP2 has a person sign an AP2 v0.2 open Payment Mandate (SD-JWT, ES256) for at most max pence to payee,
// bound to the agent "bot", and lists both keys in the registry. It returns the mandate as sent.
func (r *Rig) AP2(max int64, payee string) string {
	r.T.Helper()
	person, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	agent, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	jwk := func(k *ecdsa.PrivateKey) registry.JWK {
		b, _ := k.PublicKey.Bytes()
		return registry.JWK{Kty: "EC", Crv: "P-256", X: b64(b[1:33]), Y: b64(b[33:])}
	}
	tp, err := ap2.Thumbprint(jwk(agent))
	r.Ok(err)
	r.Reg.AP2Issuers = map[string]registry.JWK{"treasury": jwk(person)}
	r.Reg.AP2Agents = map[string][]string{"bot": {tp}}
	disclose := func(v ...any) (string, string) {
		salt := make([]byte, 16)
		rand.Read(salt)
		bs, _ := json.Marshal(append([]any{b64(salt)}, v...))
		d := b64(bs)
		h := sha256.Sum256([]byte(d))
		return d, b64(h[:])
	}
	pd, ph := disclose(map[string]any{"id": payee, "name": payee})
	now := time.Now().Unix()
	md, mh := disclose(map[string]any{"vct": ap2.OpenPayment, "cnf": map[string]any{"jwk": jwk(agent)}, "iat": now, "exp": now + 3600,
		"constraints": []any{map[string]any{"type": "payment.amount_range", "currency": "GBP", "max": max},
			map[string]any{"type": "payment.allowed_payees", "allowed": []any{map[string]any{"...": ph}}}}})
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{"delegate_payload": []any{map[string]any{"...": mh}}, "_sd_alg": "sha-256"})
	s, err := tok.SignedString(person)
	r.Ok(err)
	return s + "~" + md + "~" + pd + "~"
}
