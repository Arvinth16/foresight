// Package ap2_test checks the AP2 importer with mandates built the way AP2 v0.2 describes them: an SD-JWT
// signed with ES256, the open Payment Mandate disclosed in delegate_payload, payees disclosed one by one.
package ap2_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"foresight/src/ap2"
	"foresight/src/contract"
	"foresight/src/registry"

	"github.com/golang-jwt/jwt/v5"
)

func jwk(k *ecdsa.PrivateKey) registry.JWK {
	b, _ := k.PublicKey.Bytes() // 0x04 || X || Y
	enc := base64.RawURLEncoding.EncodeToString
	return registry.JWK{Kty: "EC", Crv: "P-256", X: enc(b[1:33]), Y: enc(b[33:])}
}

// disclose returns an SD-JWT disclosure and its digest.
func disclose(v ...any) (string, string) {
	salt := make([]byte, 16)
	rand.Read(salt)
	b, _ := json.Marshal(append([]any{base64.RawURLEncoding.EncodeToString(salt)}, v...))
	d := base64.RawURLEncoding.EncodeToString(b)
	h := sha256.Sum256([]byte(d))
	return d, base64.RawURLEncoding.EncodeToString(h[:])
}

type keys struct {
	person, agent *ecdsa.PrivateKey
	reg           *registry.Registry
}

func setup(t *testing.T) keys {
	p, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	a, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tp, err := ap2.Thumbprint(jwk(a))
	if err != nil {
		t.Fatal(err)
	}
	return keys{p, a, &registry.Registry{AP2Issuers: map[string]registry.JWK{"treasury": jwk(p)}, AP2Agents: map[string][]string{"bot": {tp}}}}
}

// mandate builds an open Payment Mandate signed by signer, with constraints and the payees disclosed.
func mandate(k keys, signer *ecdsa.PrivateKey, constraints []any, payees ...string) string {
	var ds []string
	var allowed []any
	for _, p := range payees {
		d, h := disclose(map[string]any{"id": p, "name": strings.ToUpper(p)})
		ds = append(ds, d)
		allowed = append(allowed, map[string]any{"...": h})
	}
	if payees != nil {
		constraints = append(constraints, map[string]any{"type": "payment.allowed_payees", "allowed": allowed})
	}
	now := time.Now().Unix()
	m := map[string]any{"vct": ap2.OpenPayment, "constraints": constraints, "cnf": map[string]any{"jwk": jwk(k.agent)}, "iat": now, "exp": now + 3600}
	d, h := disclose(m)
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{"delegate_payload": []any{map[string]any{"...": h}}, "_sd_alg": "sha-256"})
	tok.Header["typ"] = "example+sd-jwt"
	s, _ := tok.SignedString(signer)
	return s + "~" + d + "~" + strings.Join(ds, "~") + "~"
}

func gbp(max int) map[string]any {
	return map[string]any{"type": "payment.amount_range", "currency": "GBP", "max": max}
}

func TestOpenPaymentMandateBecomesAForesightMandate(t *testing.T) {
	k := setup(t)
	tok := mandate(k, k.person, []any{gbp(5000)}, "acme")
	c, err := ap2.Derive(tok, k.reg, "treasury", "bot", "inv-1")
	if err != nil {
		t.Fatal(err)
	}
	f := c.Fields
	if f["amount"].Rule != contract.Ceiling || f["amount"].Value != "5000" || f["payee_id"].Value != "acme" || f["invoice_id"].Value != "inv-1" ||
		f["account"].Rule != contract.Anchor || c.Principal != "treasury" || c.Agent != "bot" || c.AP2 != tok {
		t.Fatalf("%+v", c)
	}
	if err := ap2.Matches(k.reg, c); err != nil {
		t.Fatal(err)
	}
	wider := c
	wider.Fields = map[string]contract.Field{}
	for n, x := range c.Fields {
		wider.Fields[n] = x
	}
	wider.Fields["amount"] = contract.Field{Rule: contract.Ceiling, Format: contract.Amount, Value: "500000"}
	if ap2.Matches(k.reg, wider) == nil {
		t.Fatal("a contract widened after import was accepted")
	}
}

func TestWhatAForesightMandateCannotHoldIsRefused(t *testing.T) {
	k := setup(t)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	stranger := k
	stranger.agent = other // cnf names a key the registry does not give to bot
	cases := map[string]string{
		"signed by someone else": mandate(k, other, []any{gbp(5000)}, "acme"),
		"unknown constraint":     mandate(k, k.person, []any{gbp(5000), map[string]any{"type": "payment.budget", "max": 9000, "currency": "GBP"}}, "acme"),
		"another currency":       mandate(k, k.person, []any{map[string]any{"type": "payment.amount_range", "currency": "USD", "max": 5000}}, "acme"),
		"a minimum amount":       mandate(k, k.person, []any{map[string]any{"type": "payment.amount_range", "currency": "GBP", "max": 5000, "min": 100}}, "acme"),
		"two payees":             mandate(k, k.person, []any{gbp(5000)}, "acme", "other"),
		"no payee":               mandate(k, k.person, []any{gbp(5000)}),
		"no amount":              mandate(k, k.person, nil, "acme"),
		"not the agent's key":    mandate(stranger, k.person, []any{gbp(5000)}, "acme"),
	}
	for name, tok := range cases {
		if _, err := ap2.Derive(tok, k.reg, "treasury", "bot", "inv-1"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	tok := mandate(k, k.person, []any{gbp(5000)}, "acme")
	parts := strings.Split(tok, "~")
	parts[1] = parts[1][:len(parts[1])-2] + "AA" // a disclosure changed after signing no longer matches its digest
	if _, err := ap2.Derive(strings.Join(parts, "~"), k.reg, "treasury", "bot", "inv-1"); err == nil {
		t.Error("altered disclosure: accepted")
	}
	if _, err := ap2.Derive(tok, k.reg, "someone", "bot", "inv-1"); err == nil {
		t.Error("an issuer the registry does not list: accepted")
	}
	hs := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"delegate_payload": []any{}})
	s, _ := hs.SignedString([]byte("k"))
	if _, err := ap2.Derive(s+"~", k.reg, "treasury", "bot", "inv-1"); err == nil {
		t.Error("an HS256 token: accepted")
	}
}
