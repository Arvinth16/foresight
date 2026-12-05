package gateway_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"foresight/src/auth"

	"github.com/golang-jwt/jwt/v5"
)

// An agent platform (here "arc") trades its delegated token for the agent's own Foresight token (RFC 8693).
func TestTokenExchange(t *testing.T) {
	a := start(t)
	pub, priv, _ := ed25519.GenerateKey(nil)
	f := filepath.Join(t.TempDir(), "issuers.json")
	b, _ := json.Marshal(map[string]any{"arc-platform": map[string]any{"key": base64.StdEncoding.EncodeToString(pub), "scopes": []string{"action:propose", "read"}}})
	os.WriteFile(f, b, 0o600)
	a.Ok(a.auth.LoadIssuers(f))
	n := 0
	upstream := func(edit func(*jwt.RegisteredClaims)) string {
		n++
		c := jwt.RegisteredClaims{Issuer: "arc-platform", Audience: jwt.ClaimStrings{"foresight"}, Subject: "bot", ID: "u" + string(rune('a'+n)),
			IssuedAt: jwt.NewNumericDate(time.Now()), ExpiresAt: jwt.NewNumericDate(time.Now().Add(2 * time.Minute))}
		if edit != nil {
			edit(&c)
		}
		s, _ := jwt.NewWithClaims(jwt.SigningMethodEdDSA, c).SignedString(priv)
		return s
	}
	swap := func(client, tok, scope string) (int, map[string]any) {
		f := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "subject_token": {tok},
			"subject_token_type": {"urn:ietf:params:oauth:token-type:jwt"}, "scope": {scope}}
		q, _ := http.NewRequest("POST", a.url+"/oauth/token", strings.NewReader(f.Encode()))
		q.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		q.SetBasicAuth(client, "s-"+client)
		res, err := http.DefaultClient.Do(q)
		a.Ok(err)
		defer res.Body.Close()
		var out map[string]any
		json.NewDecoder(res.Body).Decode(&out)
		return res.StatusCode, out
	}
	tok := upstream(nil)
	code, out := swap("arc", tok, "")
	if code != 200 {
		t.Fatalf("exchange refused: %d %v", code, out)
	}
	var c auth.Claims
	jwt.ParseWithClaims(out["access_token"].(string), &c, func(*jwt.Token) (any, error) { return a.auth.Priv.Public(), nil })
	if c.Subject != "bot" || c.Act == nil || c.Act.Sub != "arc" || c.Scope != "action:propose" {
		t.Fatalf("wrong token: sub %s act %v scope %q", c.Subject, c.Act, c.Scope)
	}
	// the exchanged token works as the agent's own
	q, _ := http.NewRequest("GET", a.url+"/v1/documents/x", nil)
	q.Header.Set("Authorization", "Bearer "+out["access_token"].(string))
	if res, _ := http.DefaultClient.Do(q); res.StatusCode == 401 || res.StatusCode == 403 {
		t.Fatalf("exchanged token refused: %d", res.StatusCode)
	}
	for name, try := range map[string]func() (int, map[string]any){
		"replayed upstream token": func() (int, map[string]any) { return swap("arc", tok, "") },
		"client without the duty": func() (int, map[string]any) { return swap("bot", upstream(nil), "") },
		"unknown issuer": func() (int, map[string]any) {
			return swap("arc", upstream(func(c *jwt.RegisteredClaims) { c.Issuer = "evil" }), "")
		},
		"wrong audience": func() (int, map[string]any) {
			return swap("arc", upstream(func(c *jwt.RegisteredClaims) { c.Audience = jwt.ClaimStrings{"other"} }), "")
		},
		"expired": func() (int, map[string]any) {
			return swap("arc", upstream(func(c *jwt.RegisteredClaims) { c.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-time.Minute)) }), "")
		},
		"agent the issuer cannot use": func() (int, map[string]any) {
			return swap("arc", upstream(func(c *jwt.RegisteredClaims) { c.Subject = "root" }), "")
		},
		"scope beyond the agent's": func() (int, map[string]any) { return swap("arc", upstream(nil), "admin") },
		"no token id": func() (int, map[string]any) {
			return swap("arc", upstream(func(c *jwt.RegisteredClaims) { c.ID = "" }), "")
		},
	} {
		if code, out := try(); code == 200 {
			t.Errorf("%s: exchanged (%v)", name, out)
		}
	}
	// signed by another key under the trusted issuer's name
	_, other, _ := ed25519.GenerateKey(nil)
	forged, _ := jwt.NewWithClaims(jwt.SigningMethodEdDSA, jwt.RegisteredClaims{Issuer: "arc-platform", Audience: jwt.ClaimStrings{"foresight"}, Subject: "bot", ID: "z",
		IssuedAt: jwt.NewNumericDate(time.Now()), ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute))}).SignedString(other)
	if code, _ := swap("arc", forged, ""); code == 200 {
		t.Error("a forged upstream token was exchanged")
	}
}
