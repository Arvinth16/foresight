// Package approve ties a person's passkey to one exact effect.
package approve

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"foresight/src/registry"
	"foresight/src/sign"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
)

// Passkey is trusted only once an administrator has signed it.
type Passkey struct {
	ID   string `json:"id" bson:"_id"`
	User string `json:"user" bson:"user"`
	Key  string `json:"key" bson:"key"` // COSE public key, base64
	Sig  string `json:"sig,omitempty" bson:"sig,omitempty"`
}

func (p Passkey) Body() Passkey { p.Sig = ""; return p }

// Statement is exactly what a person agrees to.
type Statement struct {
	Kind    string `json:"kind" bson:"kind"` // approve, happened, not-happened
	Action  string `json:"action" bson:"action"`
	Digest  string `json:"digest" bson:"digest"`
	DiffSum string `json:"diff_sum" bson:"diff_sum"`
	Expires int64  `json:"expires" bson:"expires"`
}

const TTL = 15 * time.Minute

func (s Statement) Challenge() string {
	h, _ := hex.DecodeString(sign.Digest("approval", s))
	return base64.RawURLEncoding.EncodeToString(h)
}

type Vote struct {
	By        string    `json:"by" bson:"by"`
	Cred      string    `json:"cred" bson:"cred"`
	Statement Statement `json:"statement" bson:"statement"`
	Assertion []byte    `json:"assertion" bson:"assertion"`
}

// Verify checks the passkey, the administrator's signature on it, and the exact statement.
func Verify(reg *registry.Registry, v Vote, p Passkey) error {
	now := time.Now().Unix()
	switch {
	case p.ID != v.Cred || p.User != v.By:
		return errors.New("passkey belongs to someone else")
	case !sign.Verify(reg.Admin, "passkey", p.Body(), p.Sig):
		return errors.New("passkey is not enrolled")
	case v.Statement.Expires < now || v.Statement.Expires > now+int64(TTL.Seconds())+5:
		return errors.New("approval expired")
	}
	a, err := protocol.ParseCredentialRequestResponseBytes(v.Assertion)
	if err != nil {
		return errors.New("unreadable approval")
	}
	if a.ID != p.ID {
		return errors.New("approval is from another passkey")
	}
	key, err := base64.StdEncoding.DecodeString(p.Key)
	if err != nil {
		return err
	}
	return a.Verify(v.Statement.Challenge(), reg.RPID, "", reg.Origins, nil, nil, protocol.TopOriginExplicitVerificationMode, false, true, true, key, protocol.SignaturePolicy{})
}

// Enrol reads a new passkey from a browser registration. It is inert until signed.
func Enrol(reg *registry.Registry, user, challenge string, body []byte) (Passkey, error) {
	c, err := protocol.ParseCredentialCreationResponseBytes(body)
	if err != nil {
		return Passkey{}, errors.New("unreadable registration")
	}
	if err := c.Response.CollectedClientData.Verify(challenge, protocol.CreateCeremony, reg.Origins, nil, nil, protocol.TopOriginExplicitVerificationMode, false); err != nil {
		return Passkey{}, err
	}
	rp := sha256.Sum256([]byte(reg.RPID))
	ad := c.Response.AttestationObject.AuthData
	if err := ad.Verify(rp[:], nil, true, true); err != nil {
		return Passkey{}, err
	}
	k := ad.AttData.CredentialPublicKey
	if _, err := webauthncose.ParsePublicKey(k); err != nil {
		return Passkey{}, fmt.Errorf("unsupported passkey: %w", err)
	}
	return Passkey{ID: c.ID, User: user, Key: base64.StdEncoding.EncodeToString(k)}, nil
}
