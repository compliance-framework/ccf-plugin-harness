package jwt

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"
)

// Is tells whether a credential can only be meant as a JWT: it has three parts. No token of the emulator has a dot.
func Is(text string) bool { return strings.Count(text, ".") == 2 }

// latest is the last second that a claim can name, in the year 36812. What is later does not fit a time.Time.
const latest = 1 << 40

// ParseClient reads the JWT of a client that signs for itself (RFC 7523), and takes less than Parse: a claim has its own
// name in its own letters and its own type, and nothing stands around the JSON. Its errors never hold a part of the
// token. Whether the claims are right it does not say, nor that iat is missing, which not every vendor asks for.
func ParseClient(text string) (*Token, error) {
	parts := strings.Split(text, ".")
	if len(parts) != 3 || strings.ContainsAny(text, "\r\n") { // which Go's base64 reads over
		return nil, errors.New("not a JWT")
	}
	header, claims := object(parts[0]), object(parts[1])
	switch {
	case header == nil || claims == nil:
		return nil, errors.New("not a JWT")
	case header["alg"] != "RS256":
		return nil, errors.New("alg is not RS256")
	case header["crit"] != nil:
		return nil, errors.New("crit names something that the harness does not know")
	}
	t := &Token{signed: parts[0] + "." + parts[1]}
	var err error
	if t.signature, err = base64.RawURLEncoding.Strict().DecodeString(parts[2]); err != nil || len(t.signature) == 0 {
		return nil, errors.New("not a JWT")
	}
	for _, one := range []struct {
		from map[string]any
		name string
		to   *string
	}{{claims, "iss", &t.Issuer}, {claims, "sub", &t.Subject}, {claims, "scope", &t.Scope}, {header, "kid", &t.KeyID}} {
		value, isText := one.from[one.name].(string)
		if one.from[one.name] != nil && !isText {
			return nil, errors.New(one.name + " is not a text")
		}
		*one.to = value
	}
	if t.Issuer == "" {
		return nil, errors.New("iss is missing")
	}
	if t.Audience, err = audience(claims["aud"]); err != nil {
		return nil, err
	}
	if claims["exp"] == nil {
		return nil, errors.New("exp is missing")
	}
	for name, to := range map[string]*time.Time{"iat": &t.IssuedAt, "nbf": &t.NotBefore, "exp": &t.Expires} {
		if claims[name] == nil {
			continue
		}
		number, isNumber := claims[name].(json.Number)
		seconds, err := number.Float64()
		if !isNumber || err != nil || seconds < 0 || seconds > latest {
			return nil, errors.New(name + " is not a time in seconds")
		}
		*to = at(seconds)
	}
	return t, nil
}

// Signed tells whether the owner of a key signed a JWT, whatever it says.
func Signed(text string, key *rsa.PublicKey) bool {
	parts := strings.Split(text, ".")
	if len(parts) != 3 {
		return false
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	return err == nil && (&Token{signed: parts[0] + "." + parts[1], signature: signature}).SignedBy(key)
}

// audience reads aud, which is a text or a list of texts. An empty text is none: Google's clients send one.
func audience(v any) (out []string, err error) {
	list, isList := v.([]any)
	if !isList && v != nil {
		list = []any{v}
	}
	for _, one := range list {
		text, isText := one.(string)
		if !isText {
			return nil, errors.New("aud is not a text")
		}
		if text != "" || isList {
			out = append(out, text)
		}
	}
	return out, nil
}

// object reads a part that has one JSON object and nothing else; nil when it does not.
func object(part string) (out map[string]any) {
	data, err := base64.RawURLEncoding.Strict().DecodeString(part)
	if err != nil {
		return nil
	}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.UseNumber()
	if dec.Decode(&out) != nil {
		return nil
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil
	}
	return out
}

// SignClaims makes a JWT with RS256. Without a key id it has no kid.
func SignClaims(key *rsa.PrivateKey, keyID string, claims map[string]any) (string, error) {
	header := map[string]string{"alg": "RS256", "typ": "JWT"}
	if keyID != "" {
		header["kid"] = keyID
	}
	var parts [2]string
	for i, v := range []any{header, claims} {
		data, err := json.Marshal(v)
		if err != nil {
			return "", err
		}
		parts[i] = base64.RawURLEncoding.EncodeToString(data)
	}
	text := parts[0] + "." + parts[1]
	sum := sha256.Sum256([]byte(text))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return text + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}
