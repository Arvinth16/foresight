// Package fuzz_test throws generated input at the parts of Foresight that read untrusted bytes: canonical
// JSON, an agent's action arguments, a browser's passkey assertion and a payment provider's replies.
// Each target states a property that must hold for every input, not just "does not crash".
//
// go test ./tests/fuzz runs the seeds; go test -fuzz=FuzzName -fuzztime=60s ./tests/fuzz searches further.
package fuzz_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"reflect"
	"strconv"
	"testing"
	"time"

	"foresight/src/approve"
	"foresight/src/bank"
	"foresight/src/canon"
	"foresight/src/contract"
	"foresight/src/registry"
	"foresight/src/sign"

	"github.com/fxamacker/cbor/v2"
)

// Canonical JSON: anything accepted comes out stable (canonicalising twice changes nothing) and means
// the same as what went in.
func FuzzCanonTransform(f *testing.F) {
	for _, s := range []string{`{"b":1,"a":[true,null,"x"]}`, `{"n":1E30,"m":-0.0,"s":"€"}`, `[1,2,{"a":{}}]`, `"😀"`, `{"a":1,"a":2}`, `1e400`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		out, err := canon.Transform(in)
		if err != nil {
			return
		}
		again, err := canon.Transform(out)
		if err != nil || string(again) != string(out) {
			t.Fatalf("not stable: %q -> %q -> %q %v", in, out, again, err)
		}
		var a, b any
		if json.Unmarshal(in, &a) != nil || json.Unmarshal(out, &b) != nil || !reflect.DeepEqual(a, b) {
			t.Fatalf("meaning changed: %q -> %q", in, out)
		}
	})
}

// Number formatting: every finite double round-trips exactly.
func FuzzCanonNumber(f *testing.F) {
	for _, v := range []float64{0, -0.0, 1e21, 1e-7, 333333333.33333329, math.MaxFloat64, math.SmallestNonzeroFloat64} {
		f.Add(v)
	}
	f.Fuzz(func(t *testing.T, v float64) {
		s, err := canon.Number(v)
		if math.IsNaN(v) || math.IsInf(v, 0) {
			if err == nil {
				t.Fatalf("%v accepted", v)
			}
			return
		}
		if err != nil {
			t.Fatalf("%v: %v", v, err)
		}
		if back, err := strconv.ParseFloat(s, 64); err != nil || back != v {
			t.Fatalf("%v -> %q -> %v", v, s, back)
		}
	})
}

var mandate = contract.Contract{ID: "c-1", Tool: "pay_invoice", Fields: map[string]contract.Field{
	"amount":     {Rule: contract.Ceiling, Format: contract.Amount, Value: "5000"},
	"account":    {Rule: contract.Anchor, Format: contract.Account, AnchorKey: "payee_id"},
	"payee_id":   {Rule: contract.Agree, Format: contract.Text, Sources: []string{"po", "vendor"}},
	"invoice_id": {Rule: contract.Fixed, Format: contract.Text, Value: "inv-1"},
	"note":       {Rule: contract.Free, Format: contract.Text},
}}

// An agent's arguments: whatever is accepted is already in normal form, keeps exactly the mandate's
// fields, respects the length bounds and gives one digest. A look-alike can never canonicalise to a
// different value on a second pass.
func FuzzCanonicalise(f *testing.F) {
	f.Add("1000", "GB12 ACME", "acme", "inv-1", "hello", "")
	f.Add("1,000", "gb12acme", "ACME", "inv-1", "", "extra")
	f.Add("1e3", "GB12ＡCME", "acme​", "inv-1", "x", "")
	f.Fuzz(func(t *testing.T, amount, account, payee, invoice, note, extra string) {
		args := map[string]string{"amount": amount, "account": account, "payee_id": payee, "invoice_id": invoice, "note": note}
		if extra != "" {
			args[extra] = "x"
		}
		a := contract.Action{ContractID: "c-1", Tool: "pay_invoice", Args: args}
		out, err := mandate.Canonicalise(a)
		if err != nil {
			return
		}
		if len(out.Args) != len(mandate.Fields) {
			t.Fatalf("kept %d arguments for %d fields", len(out.Args), len(mandate.Fields))
		}
		for n, v := range out.Args {
			max := 512
			if mandate.Fields[n].Rule == contract.Free {
				max = contract.MaxFree
			}
			if len(v) > max*4 {
				t.Fatalf("%s is %d bytes", n, len(v))
			}
		}
		again, err := mandate.Canonicalise(out)
		if err != nil || !reflect.DeepEqual(again, out) || again.Digest() != out.Digest() {
			t.Fatalf("not stable: %v -> %v -> %v %v", args, out.Args, again.Args, err)
		}
	})
}

// A passkey approval: change any signed byte of the assertion, or any field of the statement, and it is
// refused. Only the untouched approval passes.
func FuzzPasskeyApproval(f *testing.F) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, admin, _ := ed25519.GenerateKey(rand.Reader)
	reg := &registry.Registry{Admin: sign.Public(admin), RPID: "localhost", Origins: []string{"http://localhost:8090"}}
	pb, _ := k.PublicKey.Bytes()
	cose, _ := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: pb[1:33], -3: pb[33:]})
	pk := approve.Passkey{ID: b64([]byte("cred-0123456789ab")), User: "ana", Key: base64.StdEncoding.EncodeToString(cose)}
	pk.Sig = sign.Sign(admin, "passkey", pk)
	st := approve.Statement{Kind: "approve", Action: "act_1", Digest: "d1", DiffSum: "s1", Expires: time.Now().Add(10 * time.Minute).Unix()}
	good := assertion(k, pk.ID, "ana", st)
	if err := approve.Verify(reg, approve.Vote{By: "ana", Cred: pk.ID, Statement: st, Assertion: good}, pk); err != nil {
		f.Fatalf("the untouched approval is refused: %v", err)
	}
	f.Add(uint(0), byte(0), "", "")
	f.Add(uint(120), byte('A'), "d2", "")
	f.Add(uint(300), byte('z'), "", "not-happened")
	f.Fuzz(func(t *testing.T, pos uint, b byte, digest, kind string) {
		as := append([]byte{}, good...)
		as[pos%uint(len(as))] = b
		s := st
		if digest != "" {
			s.Digest = digest
		}
		if kind != "" {
			s.Kind = kind
		}
		err := approve.Verify(reg, approve.Vote{By: "ana", Cred: pk.ID, Statement: s, Assertion: as}, pk)
		if err != nil {
			return
		}
		if s != st || signedPartsDiffer(good, as) {
			t.Fatalf("a changed approval was accepted: statement %+v", s)
		}
	})
}

// A payment provider's reply: Foresight counts a payment as made only on a clear success, and as known
// only when the listing really holds a paid PaymentIntent for that action with the same details.
func FuzzStripeReplies(f *testing.F) {
	f.Add(200, []byte(`{"status":"succeeded"}`))
	f.Add(200, []byte(`{"data":[{"id":"pi_1","amount":1000,"status":"succeeded","metadata":{"foresight_action":"act_f","account":"GB12ACME","ref":"INV"}}],"has_more":false}`))
	f.Add(402, []byte(`{"error":{}}`))
	f.Add(500, []byte(`{"status":"succeeded"}`))
	f.Add(200, []byte(`{"status":"requires_action"}`))
	f.Fuzz(func(t *testing.T, code int, body []byte) {
		if code < 200 || code > 599 || code == http.StatusTooManyRequests {
			return
		}
		// In memory: a real server per input would use up the machine's ports.
		reply := roundTrip(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: code, Body: io.NopCloser(bytes.NewReader(body)), Header: http.Header{}, Request: r}, nil
		})
		s := &bank.Stripe{Key: "sk_test_fuzz", URL: "https://stripe.invalid", HTTP: &http.Client{Transport: reply}}
		err := s.Send(t.Context(), "bank", "act_f", map[string]string{"account": "GB12ACME", "amount": "1000", "ref": "INV"})
		var m map[string]json.RawMessage
		var st string
		if json.Unmarshal(body, &m) == nil {
			json.Unmarshal(m["status"], &st) // exact key only: Go's own decoder would also match "STATUS"
		}
		if err == nil && !(code == 200 && (st == "succeeded" || st == "processing")) {
			t.Fatalf("counted as paid: %d %q", code, body)
		}
		if errors.Is(err, bank.ErrRejected) && code != 400 && code != 402 {
			t.Fatalf("an unclear reply was taken as a refusal (it may have paid): %d %q", code, body)
		}
		ok, got, err := s.Known(t.Context(), "act_f")
		if err != nil || !ok {
			return
		}
		var l struct {
			Data []struct {
				Amount   int64             `json:"amount"`
				Status   string            `json:"status"`
				Metadata map[string]string `json:"metadata"`
			} `json:"data"`
		}
		if code != 200 || json.Unmarshal(body, &l) != nil {
			t.Fatalf("known from a bad listing: %d %q", code, body)
		}
		for _, p := range l.Data {
			if p.Metadata["foresight_action"] == "act_f" && (p.Status == "succeeded" || p.Status == "processing") &&
				got["amount"] == strconv.FormatInt(p.Amount, 10) && got["account"] == p.Metadata["account"] {
				return
			}
		}
		t.Fatalf("known without a paid PaymentIntent for it: %q -> %v", body, got)
	})
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func assertion(k *ecdsa.PrivateKey, id, user string, s approve.Statement) []byte {
	cd, _ := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": s.Challenge(), "origin": "http://localhost:8090", "crossOrigin": false})
	rp := sha256.Sum256([]byte("localhost"))
	ad := append(append([]byte{}, rp[:]...), 5, 0, 0, 0, 1)
	ch := sha256.Sum256(cd)
	h := sha256.Sum256(append(append([]byte{}, ad...), ch[:]...))
	sig, _ := ecdsa.SignASN1(rand.Reader, k, h[:])
	out, _ := json.Marshal(map[string]any{"id": id, "rawId": id, "type": "public-key", "response": map[string]string{
		"clientDataJSON": b64(cd), "authenticatorData": b64(ad), "signature": b64(sig), "userHandle": b64([]byte(user))}})
	return out
}

// signedPartsDiffer reports whether the client data, authenticator data or signature changed. The
// user handle and the JSON around them are not signed, so changing those alone may still verify.
func signedPartsDiffer(a, b []byte) bool {
	parts := func(x []byte) (out [3][]byte, ok bool) {
		var v struct {
			Response map[string]string `json:"response"`
		}
		if json.Unmarshal(x, &v) != nil {
			return out, false
		}
		for i, n := range []string{"clientDataJSON", "authenticatorData", "signature"} {
			d, ok := decode(v.Response[n])
			if !ok {
				return out, false
			}
			out[i] = d
		}
		return out, true
	}
	pa, _ := parts(a)
	pb, ok := parts(b)
	return !ok || !reflect.DeepEqual(pa, pb)
}

// decode accepts every base64 form a WebAuthn library might, so a re-encoding of the same bytes is not
// mistaken for a change.
func decode(s string) ([]byte, bool) {
	for _, e := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		if d, err := e.DecodeString(s); err == nil {
			return d, true
		}
	}
	return nil, false
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
