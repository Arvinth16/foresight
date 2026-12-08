// Package ap2 turns an AP2 open Payment Mandate (Google's Agent Payments Protocol v0.2,
// https://ap2-protocol.org/ap2/payment_mandate/) into a Foresight pay_invoice mandate.
//
// The AP2 mandate is an SD-JWT signed with ES256 by the person (their principal key in the registry). Its
// constraints map onto Foresight field rules:
//
//	payment.amount_range {currency: GBP, max}  -> amount: ceiling max (minor units)
//	payment.allowed_payees {allowed: [one]}    -> payee_id: fixed to that payee's id
//	payment.execution_date {not_after}         -> the mandate expires no later
//	cnf.jwk                                    -> must be a key the registry lists for the agent
//
// and Foresight adds what AP2 does not have: the payee's account is anchored to the trusted record.
// Every other constraint is refused ("unresolved_constraint"): AP2 says an unknown constraint MUST fail.
// Derive is deterministic, so the policy service checks an AP2 contract by deriving it again.
package ap2

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"strconv"
	"strings"
	"time"

	"foresight/src/contract"
	"foresight/src/registry"

	"github.com/golang-jwt/jwt/v5"
)

const (
	OpenPayment = "mandate.payment.open.1"
	maxToken    = 64 << 10
)

// Derive verifies token as principal's AP2 open Payment Mandate for agent and returns the Foresight
// mandate for paying invoice tx under it.
func Derive(token string, reg *registry.Registry, principal, agent, tx string) (contract.Contract, error) {
	no := func(f string, a ...any) (contract.Contract, error) {
		return contract.Contract{}, fmt.Errorf("ap2: "+f, a...)
	}
	if len(token) > maxToken {
		return no("mandate too large")
	}
	jwk, ok := reg.AP2Issuers[principal]
	if !ok {
		return no("%s is not an AP2 issuer", principal)
	}
	pub, err := publicKey(jwk)
	if err != nil {
		return no("issuer key: %v", err)
	}
	m, err := open(token, pub)
	if err != nil {
		return no("%v", err)
	}
	if m["vct"] != OpenPayment {
		return no("not an open Payment Mandate (vct %v)", m["vct"])
	}
	cnf, _ := m["cnf"].(map[string]any)
	key, _ := cnf["jwk"].(map[string]any)
	tp, err := thumbprint(key)
	if err != nil {
		return no("cnf: %v", err)
	}
	if !contains(reg.AP2Agents[agent], tp) {
		return no("the mandate is bound to a key that is not %s's", agent)
	}
	iat, ok1 := whole(m["iat"])
	exp, ok2 := whole(m["exp"])
	if !ok1 || !ok2 {
		return no("Foresight needs iat and exp on the mandate")
	}
	var amount, payee string
	cs, _ := m["constraints"].([]any)
	for _, raw := range cs {
		c, _ := raw.(map[string]any)
		switch c["type"] {
		case "payment.amount_range":
			max, okMax := whole(c["max"])
			if c["currency"] != "GBP" || !okMax || max <= 0 {
				return no("unresolved_constraint: amount_range must be GBP with a whole max in pence")
			}
			if min, has := c["min"]; has {
				if v, ok := whole(min); !ok || v != 0 {
					return no("unresolved_constraint: Foresight cannot enforce a minimum amount")
				}
			}
			amount = strconv.FormatInt(max, 10)
		case "payment.allowed_payees":
			allowed, _ := c["allowed"].([]any)
			if len(allowed) != 1 {
				return no("unresolved_constraint: allowed_payees must disclose exactly one payee")
			}
			p, _ := allowed[0].(map[string]any)
			id, _ := p["id"].(string)
			if !contract.ValidID(id) {
				return no("unresolved_constraint: payee id is not usable")
			}
			payee = id
		case "payment.execution_date":
			if na, has := c["not_after"]; has {
				s, _ := na.(string)
				t, err := time.Parse(time.RFC3339, s)
				if err != nil {
					return no("unresolved_constraint: execution_date.not_after")
				}
				exp = min(exp, t.Unix())
			}
			if nb, has := c["not_before"]; has {
				s, _ := nb.(string)
				t, err := time.Parse(time.RFC3339, s)
				if err != nil {
					return no("unresolved_constraint: execution_date.not_before")
				}
				iat = max(iat, t.Unix())
			}
		default:
			return no("unresolved_constraint: %v", c["type"])
		}
	}
	if amount == "" || payee == "" {
		return no("unresolved_constraint: Foresight needs amount_range and allowed_payees")
	}
	h := sha256.Sum256([]byte(token))
	c := contract.Contract{ID: "ap2-" + base64.RawURLEncoding.EncodeToString(h[:15]), Principal: principal, Agent: agent, TxKey: tx, Tool: "pay_invoice",
		Fields: map[string]contract.Field{
			"invoice_id": {Rule: contract.Fixed, Format: contract.Text, Value: tx},
			"payee_id":   {Rule: contract.Fixed, Format: contract.Text, Value: payee},
			"amount":     {Rule: contract.Ceiling, Format: contract.Amount, Value: amount},
			"account":    {Rule: contract.Anchor, Format: contract.Account, AnchorKey: "payee_id"},
		},
		IssuedAt: iat, ExpiresAt: exp, AP2: token}
	return c, c.Validate()
}

// Matches reports whether c is exactly what its AP2 mandate derives to, so nobody between the person and
// the policy service (the gateway included) can widen it.
func Matches(reg *registry.Registry, c contract.Contract) error {
	d, err := Derive(c.AP2, reg, c.Principal, c.Agent, c.TxKey)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(d, c.Body()) {
		return errors.New("ap2: the contract is not what its AP2 mandate says")
	}
	return nil
}

// open verifies the issuer-signed JWT of an SD-JWT and returns the one disclosed AP2 mandate it carries in
// delegate_payload, with every selectively disclosed value it reveals put back in place.
func open(token string, pub *ecdsa.PublicKey) (map[string]any, error) {
	parts := strings.Split(token, "~")
	var claims jwt.MapClaims
	if _, err := jwt.ParseWithClaims(parts[0], &claims, func(*jwt.Token) (any, error) { return pub, nil },
		jwt.WithValidMethods([]string{"ES256"}), jwt.WithoutClaimsValidation()); err != nil {
		return nil, fmt.Errorf("signature: %v", err)
	}
	if alg, has := claims["_sd_alg"]; has && alg != "sha-256" {
		return nil, errors.New("only sha-256 disclosures are supported")
	}
	ds := map[string][]any{}
	for _, d := range parts[1:] {
		if d == "" || strings.Count(d, ".") == 2 { // the end of the token, or a key binding JWT (not needed for an open mandate)
			continue
		}
		b, err := base64.RawURLEncoding.DecodeString(d)
		var arr []any
		if err != nil || json.Unmarshal(b, &arr) != nil || len(arr) < 2 || len(arr) > 3 {
			return nil, errors.New("malformed disclosure")
		}
		h := sha256.Sum256([]byte(d))
		k := base64.RawURLEncoding.EncodeToString(h[:])
		if _, dup := ds[k]; dup {
			return nil, errors.New("repeated disclosure")
		}
		ds[k] = arr
	}
	used := map[string]bool{}
	var mandate map[string]any
	payload, _ := claims["delegate_payload"].([]any)
	for _, v := range resolve(payload, ds, used).([]any) {
		if m, ok := v.(map[string]any); ok && m["vct"] == OpenPayment {
			if mandate != nil {
				return nil, errors.New("more than one open Payment Mandate")
			}
			mandate = m
		}
	}
	if mandate == nil {
		return nil, errors.New("no open Payment Mandate is disclosed")
	}
	return mandate, nil
}

// resolve replaces SD-JWT digests with the values disclosed for them: "_sd" lists in objects and
// {"...": digest} elements in arrays. An undisclosed array element is left out.
func resolve(v any, ds map[string][]any, used map[string]bool) any {
	switch x := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, e := range x {
			if k != "_sd" && k != "_sd_alg" {
				out[k] = resolve(e, ds, used)
			}
		}
		sd, _ := x["_sd"].([]any)
		for _, d := range sd {
			s, _ := d.(string)
			if arr, ok := ds[s]; ok && len(arr) == 3 && !used[s] {
				if name, ok := arr[1].(string); ok && name != "_sd" && name != "..." {
					if _, clash := out[name]; !clash {
						used[s] = true
						out[name] = resolve(arr[2], ds, used)
					}
				}
			}
		}
		return out
	case []any:
		out := []any{}
		for _, e := range x {
			if m, ok := e.(map[string]any); ok && len(m) == 1 {
				if d, ok := m["..."].(string); ok {
					if arr, ok := ds[d]; ok && len(arr) == 2 && !used[d] {
						used[d] = true
						out = append(out, resolve(arr[1], ds, used))
					}
					continue
				}
			}
			out = append(out, resolve(e, ds, used))
		}
		return out
	}
	return v
}

func publicKey(k registry.JWK) (*ecdsa.PublicKey, error) {
	if k.Kty != "EC" || k.Crv != "P-256" {
		return nil, errors.New("must be an EC P-256 key")
	}
	x, err1 := base64.RawURLEncoding.DecodeString(k.X)
	y, err2 := base64.RawURLEncoding.DecodeString(k.Y)
	if err1 != nil || err2 != nil || len(x) != 32 || len(y) != 32 {
		return nil, errors.New("bad coordinates")
	}
	p := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
	if !p.Curve.IsOnCurve(p.X, p.Y) {
		return nil, errors.New("not on the curve")
	}
	return p, nil
}

// thumbprint is the RFC 7638 thumbprint of an EC public JWK.
func thumbprint(k map[string]any) (string, error) {
	var j registry.JWK
	b, _ := json.Marshal(k)
	if json.Unmarshal(b, &j) != nil {
		return "", errors.New("not a JWK")
	}
	if _, err := publicKey(j); err != nil {
		return "", err
	}
	h := sha256.Sum256([]byte(`{"crv":"` + j.Crv + `","kty":"` + j.Kty + `","x":"` + j.X + `","y":"` + j.Y + `"}`))
	return base64.RawURLEncoding.EncodeToString(h[:]), nil
}

// Thumbprint is the RFC 7638 thumbprint of a key, for listing an agent's keys in the registry.
func Thumbprint(k registry.JWK) (string, error) {
	return thumbprint(map[string]any{"kty": k.Kty, "crv": k.Crv, "x": k.X, "y": k.Y})
}

func whole(v any) (int64, bool) {
	f, ok := v.(float64)
	if !ok || f != float64(int64(f)) || f < 0 || f > 1<<53 {
		return 0, false
	}
	return int64(f), true
}

func contains(xs []string, x string) bool {
	for _, s := range xs {
		if s == x {
			return true
		}
	}
	return false
}
