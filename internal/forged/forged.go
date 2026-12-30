// Package forged makes signed JWTs that no part of the harness may take, for the tests of each part that judges one.
package forged

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/internal/jwt"
)

// JWT is one that has to be refused. Foreign tells that the client's key did not sign it as it is.
type JWT struct {
	Text    string
	Foreign bool
}

// Claims are those of a JWT.
type Claims = map[string]any

// Good gives the claims of a client's JWT that begins now and is good for an hour. aud can be empty.
func Good(client, aud string, now time.Time) Claims {
	return Claims{"iss": client, "sub": client, "aud": aud, "scope": "read write", "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()}
}

// Sign signs claims, with some of them changed; nil takes one away.
func Sign(t testing.TB, key *rsa.PrivateKey, keyID string, good, change Claims) string {
	t.Helper()
	all := maps.Clone(good)
	for name, value := range change {
		if all[name] = value; value == nil {
			delete(all, name)
		}
	}
	text, err := jwt.SignClaims(key, keyID, all)
	if err != nil {
		t.Fatal(err)
	}
	return text
}

// JWTs gives JWTs that differ from a good one in one thing each, by what that is.
func JWTs(t testing.TB, key *rsa.PrivateKey, keyID string, good Claims, now time.Time) map[string]JWT {
	t.Helper()
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	in := func(d time.Duration) int64 { return now.Add(d).Unix() }
	changed := func(change Claims) JWT { return JWT{Text: Sign(t, key, keyID, good, change)} }
	right := Sign(t, key, keyID, good, nil)
	parts := strings.Split(right, ".")
	encode := func(v any) string {
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(data)
	}
	more := maps.Clone(good)
	more["scope"] = "admin"
	out := map[string]JWT{
		"another key":              {Sign(t, other, keyID, good, nil), true},
		"another key and its id":   {Sign(t, other, "another", good, nil), true},
		"alg none":                 {encode(Claims{"alg": "none", "kid": keyID}) + "." + parts[1] + ".", true},
		"alg none and a signature": {encode(Claims{"alg": "none", "kid": keyID}) + "." + parts[1] + "." + parts[2], true},
		"another payload":          {parts[0] + "." + encode(more) + "." + parts[2], true},
		"another header":           {encode(Claims{"alg": "RS256", "kid": keyID, "typ": "x"}) + "." + parts[1] + "." + parts[2], true},
		"a signature cut short":    {right[:len(right)-8], true},
		"no signature":             {parts[0] + "." + parts[1] + ".", true},
		"an unknown key id":        {Text: Sign(t, key, "another", good, nil)},
		"another aud":              changed(Claims{"aud": "https://elsewhere.invalid/"}),
		"two auds":                 changed(Claims{"aud": []any{good["aud"], "https://elsewhere.invalid/"}}),
		"neither aud nor scope":    changed(Claims{"aud": nil, "scope": nil}),
		"a scope that is none":     changed(Claims{"scope": `read  "all"`}),
		"a scope that is a list":   changed(Claims{"scope": []string{"read"}}),
		"another iss":              changed(Claims{"iss": "other", "sub": "other"}),
		"no iss":                   changed(Claims{"iss": nil}),
		"another sub":              changed(Claims{"sub": "other"}),
		"run out":                  changed(Claims{"iat": in(-time.Hour), "exp": in(-time.Second)}),
		"dated ahead":              changed(Claims{"iat": in(5 * time.Minute), "exp": in(time.Hour)}),
		"good for too long":        changed(Claims{"exp": in(2 * time.Hour)}),
		"no exp":                   changed(Claims{"exp": nil}),
		"no iat, for too long":     changed(Claims{"iat": nil, "exp": in(2 * time.Hour)}),
		"not to be used yet":       changed(Claims{"nbf": in(5 * time.Minute)}),
		"nbf that is a text":       changed(Claims{"nbf": "x"}),
	}
	pkix, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	for name, secret := range map[string][]byte{
		"HS256 with the public key":           pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pkix}),
		"HS256 with the public key as PKCS 1": pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(&key.PublicKey)}),
		"HS256 with the public key's bytes":   pkix,
	} {
		text := encode(Claims{"alg": "HS256", "kid": keyID}) + "." + parts[1]
		mac := hmac.New(sha256.New, secret)
		mac.Write([]byte(text))
		out[name] = JWT{text + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), true}
	}
	return out
}
