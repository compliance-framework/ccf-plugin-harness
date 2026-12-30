package jwt

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
)

func sign(t *testing.T, key *rsa.PrivateKey, header, claims string) string {
	t.Helper()
	text := base64.RawURLEncoding.EncodeToString([]byte(header)) + "." + base64.RawURLEncoding.EncodeToString([]byte(claims))
	sum := sha256.Sum256([]byte(text))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return text + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func keys(t *testing.T) (a, b *rsa.PrivateKey) {
	t.Helper()
	a, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if b, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		t.Fatal(err)
	}
	return a, b
}

const rs256 = `{"alg":"RS256","typ":"JWT"}`

func TestParse(t *testing.T) {
	key, other := keys(t)
	for _, iss := range []string{`"1001"`, `1001`} {
		text := sign(t, key, rs256, `{"iss":`+iss+`,"iat":1700000000.5,"exp":1700000120}`)
		token, err := Parse(text)
		if err != nil {
			t.Fatal(err)
		}
		if token.Issuer != "1001" || token.IssuedAt.UnixMilli() != 1700000000500 || token.Expires.Unix() != 1700000120 {
			t.Errorf("got %+v", token)
		}
		if !token.SignedBy(&key.PublicKey) || token.SignedBy(&other.PublicKey) || token.SignedBy(nil) {
			t.Error("the signature is judged wrongly")
		}
		// Another claim under the same signature.
		forged, err := Parse(swapClaims(text))
		if err != nil || forged.SignedBy(&key.PublicKey) {
			t.Errorf("a token with other claims verifies, %v", err)
		}
	}
}

func swapClaims(text string) string {
	parts := strings.Split(text, ".")
	parts[1] = base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"2","iat":1,"exp":2}`))
	return strings.Join(parts, ".")
}

func TestParseRefuses(t *testing.T) {
	key, _ := keys(t)
	const claims = `{"iss":"1","iat":1,"exp":2}`
	good := sign(t, key, rs256, claims)
	for text, want := range map[string]string{
		"":                                       "not a JWT",
		"some-token":                             "not a JWT",
		"a.b.c":                                  "not a JWT",
		good + ".x":                              "not a JWT",
		good[:len(good)-342]:                     "not a JWT",
		sign(t, key, `{"alg":"none"}`, claims):   "alg is not RS256",
		sign(t, key, `{"alg":"HS256"}`, claims):  "alg is not RS256",
		sign(t, key, rs256, `{"iat":1,"exp":2}`): "iss is missing",
		sign(t, key, rs256, `{"iss":"1","exp":2}`):              "iat is missing",
		sign(t, key, rs256, `{"iss":"1","iat":1}`):              "exp is missing",
		sign(t, key, rs256, `{"iss":"1","iat":"soon","exp":2}`): "not a JWT",
		sign(t, key, rs256, `[]`):                               "not a JWT",
	} {
		if _, err := Parse(text); err == nil || err.Error() != want {
			t.Errorf("%.60s: got %v, want %s", text, err, want)
		}
	}
}
