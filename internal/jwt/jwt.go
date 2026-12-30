// Package jwt reads and signs the tokens that a client signs with its private key, RS256 only: those of a GitHub App, and
// those of RFC 7523.
package jwt

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"time"
)

// Token is a JWT whose signature has not been looked at.
type Token struct {
	Issuer            string
	IssuedAt, Expires time.Time
	// ParseClient reads these too.
	Subject, Scope, KeyID string
	Audience              []string
	NotBefore             time.Time // zero when it is not there, as IssuedAt is

	signed    string
	signature []byte
}

// Parse reads a token of three parts with the algorithm RS256 and the claims iss, iat and exp. Its
// errors name what is missing, and never the token.
func Parse(text string) (*Token, error) {
	parts := strings.Split(text, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a JWT")
	}
	var header struct{ Alg string }
	var claims struct {
		Iss      any
		Iat, Exp *float64
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(signature) == 0 || !decode(parts[0], &header) || !decode(parts[1], &claims) {
		return nil, errors.New("not a JWT")
	}
	if header.Alg != "RS256" {
		return nil, errors.New("alg is not RS256")
	}
	t := &Token{signed: parts[0] + "." + parts[1], signature: signature}
	switch iss := claims.Iss.(type) { // GitHub takes the App's id as a number too
	case string:
		t.Issuer = iss
	case json.Number:
		t.Issuer = iss.String()
	}
	switch {
	case t.Issuer == "":
		return nil, errors.New("iss is missing")
	case claims.Iat == nil:
		return nil, errors.New("iat is missing")
	case claims.Exp == nil:
		return nil, errors.New("exp is missing")
	}
	t.IssuedAt, t.Expires = at(*claims.Iat), at(*claims.Exp)
	return t, nil
}

func decode(part string, v any) bool {
	data, err := base64.RawURLEncoding.DecodeString(part)
	if err != nil {
		return false
	}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.UseNumber()
	return dec.Decode(v) == nil
}

func at(seconds float64) time.Time {
	whole, part := math.Modf(seconds)
	return time.Unix(int64(whole), int64(part*1e9))
}

// SignedBy tells whether the owner of a key signed the token.
func (t *Token) SignedBy(key *rsa.PublicKey) bool {
	sum := sha256.Sum256([]byte(t.signed))
	return key != nil && rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], t.signature) == nil
}
