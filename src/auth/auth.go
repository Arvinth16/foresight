// Package auth issues and checks short-lived OAuth2 client-credentials tokens.
package auth

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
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
	jwt.RegisteredClaims
}

func (c Claims) Has(s string) bool { return slices.Contains(strings.Fields(c.Scope), s) }

type Auth struct {
	Clients map[string]Client
	Priv    ed25519.PrivateKey
	TTL     time.Duration
}

const issuer, audience = "foresight", "foresight-api"

// Scopes that must never be held together: proposing, proving and approving are separate duties.
var exclusive = []string{"action:propose", "evidence:write", "action:approve", "contract:write", "admin"}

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

func Hash(secret string) string { h := sha256.Sum256([]byte(secret)); return hex.EncodeToString(h[:]) }

func (a *Auth) Issue(id, secret string) (string, error) {
	c, ok := a.Clients[id]
	if subtle.ConstantTimeCompare([]byte(Hash(secret)), []byte(c.SecretSHA256)) != 1 || !ok {
		return "", errors.New("invalid client")
	}
	j := make([]byte, 12)
	rand.Read(j)
	now := time.Now()
	return jwt.NewWithClaims(jwt.SigningMethodEdDSA, Claims{strings.Join(c.Scopes, " "), jwt.RegisteredClaims{
		Issuer: issuer, Audience: jwt.ClaimStrings{audience}, Subject: id, ID: hex.EncodeToString(j),
		IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(a.TTL))}}).SignedString(a.Priv)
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
