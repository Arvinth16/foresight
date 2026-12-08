// Package auth issues and checks short-lived OAuth2 client-credentials tokens.
package auth

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Client is one caller. The secret is high-entropy, so a plain hash is enough.
type Client struct {
	SecretSHA256 string   `json:"secret_sha256"`
	Scopes       []string `json:"scopes"`
}

type Claims struct {
	Scope string `json:"scope"`
	Act   *Actor `json:"act,omitempty"` // RFC 8693: the platform that exchanged a token for this agent
	jwt.RegisteredClaims
}

type Actor struct {
	Sub string `json:"sub"`
}

// Issuer is an upstream agent platform whose delegated tokens may be exchanged (RFC 8693). Its tokens
// must be EdDSA JWTs for audience "foresight"; they can grant no scope outside Scopes.
type Issuer struct {
	Key    string   `json:"key"` // base64 Ed25519 public key
	Scopes []string `json:"scopes"`
	pub    ed25519.PublicKey
}

func (c Claims) Has(s string) bool { return slices.Contains(strings.Fields(c.Scope), s) }

type Auth struct {
	Clients map[string]Client
	Issuers map[string]*Issuer
	Priv    ed25519.PrivateKey
	TTL     time.Duration
	// Resources are the other services a client may ask a token for (RFC 8707 "resource"), such as the
	// MCP server's URL. Such a token names only that resource as its audience, so it is refused here.
	Resources []string
}

const issuer, audience = "foresight", "foresight-api"

// Scopes that must never be held together: proposing, proving and approving are separate duties.
var exclusive = []string{"action:propose", "evidence:write", "action:approve", "contract:write", "admin", "token:exchange"}

// "stop" is deliberately easy to hold: stopping is always safe, resuming needs admin.

func Load(clientsFile string, seed []byte) (*Auth, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("signing seed must be 32 bytes")
	}
	b, err := os.ReadFile(clientsFile)
	if err != nil {
		return nil, err
	}
	a := &Auth{Priv: ed25519.NewKeyFromSeed(seed), TTL: 5 * time.Minute}
	if err := json.Unmarshal(b, &a.Clients); err != nil {
		return nil, err
	}
	for id, c := range a.Clients {
		n := 0
		for _, s := range c.Scopes {
			if slices.Contains(exclusive, s) {
				n++
			}
		}
		if n > 1 {
			return nil, errors.New("client " + id + " holds conflicting duties")
		}
	}
	return a, nil
}

// LoadIssuers reads the upstream platforms whose tokens may be exchanged. Optional.
func (a *Auth) LoadIssuers(file string) error {
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, &a.Issuers); err != nil {
		return err
	}
	for n, is := range a.Issuers {
		k, err := base64.StdEncoding.DecodeString(is.Key)
		if err != nil || len(k) != ed25519.PublicKeySize || len(is.Scopes) == 0 {
			return errors.New("issuer " + n + " needs an Ed25519 key and at least one scope")
		}
		is.pub = k
	}
	return nil
}

func Hash(secret string) string { h := sha256.Sum256([]byte(secret)); return hex.EncodeToString(h[:]) }

func (a *Auth) Issue(id, secret string) (string, error) { return a.IssueFor(id, secret, "") }

// ErrResource means the client asked for a token for a resource this server does not issue for.
var ErrResource = errors.New("invalid_target")

// IssueFor issues a token whose audience is resource (RFC 8707), or this API when resource is "".
func (a *Auth) IssueFor(id, secret, resource string) (string, error) {
	c, ok := a.client(id, secret)
	if !ok {
		return "", errors.New("invalid client")
	}
	aud := audience
	if resource != "" {
		if !slices.Contains(a.Resources, resource) {
			return "", ErrResource
		}
		aud = resource
	}
	return a.signFor(id, c.Scopes, nil, time.Now().Add(a.TTL), aud)
}

func (a *Auth) client(id, secret string) (Client, bool) {
	c, ok := a.Clients[id]
	return c, subtle.ConstantTimeCompare([]byte(Hash(secret)), []byte(c.SecretSHA256)) == 1 && ok
}

func (a *Auth) sign(sub string, scopes []string, act *Actor, exp time.Time) (string, error) {
	return a.signFor(sub, scopes, act, exp, audience)
}

func (a *Auth) signFor(sub string, scopes []string, act *Actor, exp time.Time, aud string) (string, error) {
	j := make([]byte, 12)
	rand.Read(j)
	now := time.Now()
	return jwt.NewWithClaims(jwt.SigningMethodEdDSA, Claims{strings.Join(scopes, " "), act, jwt.RegisteredClaims{
		Issuer: issuer, Audience: jwt.ClaimStrings{aud}, Subject: sub, ID: hex.EncodeToString(j),
		IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(exp)}}).SignedString(a.Priv)
}

// Exchanged is what a token exchange produced, with the upstream token's identity for replay checks.
type Exchanged struct {
	Token, Issuer, ID string
	Expires           time.Time
}

// Exchange implements RFC 8693 for a platform client holding token:exchange. The upstream token names
// the agent (sub) it acts for; the result is that agent's token, narrowed to the scopes the agent, the
// issuer and the request all allow, marked with who acted, and never outliving the upstream token.
func (a *Auth) Exchange(actorID, actorSecret, subjectToken, want string) (Exchanged, error) {
	actor, ok := a.client(actorID, actorSecret)
	if !ok || !slices.Contains(actor.Scopes, "token:exchange") {
		return Exchanged{}, errors.New("invalid client")
	}
	var c jwt.RegisteredClaims
	var is *Issuer
	_, err := jwt.ParseWithClaims(subjectToken, &c, func(t *jwt.Token) (any, error) {
		iss, _ := t.Claims.GetIssuer()
		if is = a.Issuers[iss]; is == nil {
			return nil, errors.New("unknown issuer")
		}
		return is.pub, nil
	}, jwt.WithValidMethods([]string{"EdDSA"}), jwt.WithAudience("foresight"), jwt.WithExpirationRequired(), jwt.WithIssuedAt())
	if err != nil || c.ID == "" {
		return Exchanged{}, errors.New("invalid subject token")
	}
	agent, ok := a.Clients[c.Subject]
	if !ok || c.Subject == actorID {
		return Exchanged{}, errors.New("subject is not a registered agent")
	}
	var scopes []string
	for _, s := range agent.Scopes {
		if slices.Contains(is.Scopes, s) && (want == "" || slices.Contains(strings.Fields(want), s)) {
			scopes = append(scopes, s)
		}
	}
	if len(scopes) == 0 {
		return Exchanged{}, errors.New("no scope is allowed")
	}
	exp := time.Now().Add(a.TTL)
	if c.ExpiresAt.Time.Before(exp) {
		exp = c.ExpiresAt.Time
	}
	t, err := a.sign(c.Subject, scopes, &Actor{Sub: actorID}, exp)
	return Exchanged{Token: t, Issuer: c.Issuer, ID: c.ID, Expires: c.ExpiresAt.Time}, err
}

func (a *Auth) Check(r *http.Request, scope string) (string, int) {
	t, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return "", http.StatusUnauthorized
	}
	var c Claims
	_, err := jwt.ParseWithClaims(t, &c, func(*jwt.Token) (any, error) { return a.Priv.Public(), nil },
		jwt.WithValidMethods([]string{"EdDSA"}), jwt.WithIssuer(issuer), jwt.WithAudience(audience), jwt.WithExpirationRequired())
	if err != nil {
		return "", http.StatusUnauthorized
	}
	if _, live := a.Clients[c.Subject]; !live || !c.Has(scope) {
		return "", http.StatusForbidden
	}
	return c.Subject, 0
}

// Verify checks a token another service received: signed by this issuer's key, unexpired, and issued for
// exactly that service (its audience). It returns the client the token was issued to.
func Verify(pub ed25519.PublicKey, token, resource string) (Claims, error) {
	var c Claims
	_, err := jwt.ParseWithClaims(token, &c, func(*jwt.Token) (any, error) { return pub, nil },
		jwt.WithValidMethods([]string{"EdDSA"}), jwt.WithIssuer(issuer), jwt.WithAudience(resource), jwt.WithExpirationRequired())
	return c, err
}
