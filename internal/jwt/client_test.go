package jwt

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"slices"
	"strings"
	"testing"
)

const clientClaims = `{"iss":"a","sub":"b","aud":"c","scope":"d e","iat":1700000000,"exp":1700003600.5,"other":[1]}`

func TestParseClient(t *testing.T) {
	key, other := keys(t)
	token, err := ParseClient(sign(t, key, `{"alg":"RS256","kid":"k"}`, clientClaims))
	if err != nil {
		t.Fatal(err)
	}
	if token.Issuer != "a" || token.Subject != "b" || token.Scope != "d e" || token.KeyID != "k" || token.IssuedAt.Unix() != 1700000000 || token.Expires.UnixMilli() != 1700003600500 {
		t.Errorf("got %+v", token)
	}
	if !token.SignedBy(&key.PublicKey) || token.SignedBy(&other.PublicKey) || token.SignedBy(nil) {
		t.Error("the signature is judged wrongly")
	}
	if !token.NotBefore.IsZero() {
		t.Errorf("nbf is not there, and it is %v", token.NotBefore)
	}
	if token, err := ParseClient(sign(t, key, rs256, strings.Replace(clientClaims, `"iat":`, `"nbf":`, 1))); err != nil || !token.IssuedAt.IsZero() || token.NotBefore.Unix() != 1700000000 {
		t.Errorf("with nbf in the place of iat: got %+v, %v", token, err)
	}
	for aud, want := range map[string][]string{`"c"`: {"c"}, `["c"]`: {"c"}, `["c","d"]`: {"c", "d"}, `["c",""]`: {"c", ""}, `""`: nil, `null`: nil, `[]`: nil} {
		if token, err := ParseClient(sign(t, key, rs256, strings.Replace(clientClaims, `"c"`, aud, 1))); err != nil || !slices.Equal(token.Audience, want) {
			t.Errorf("%s: got %+v, %v", aud, token, err)
		}
	}
}

func TestParseClientRefuses(t *testing.T) {
	key, _ := keys(t)
	good := sign(t, key, rs256, clientClaims)
	parts := strings.Split(good, ".")
	in := func(from, to string) string {
		t.Helper()
		if !strings.Contains(clientClaims, from) {
			t.Fatalf("no %s", from)
		}
		return sign(t, key, rs256, strings.Replace(clientClaims, from, to, 1))
	}
	// The public key is no secret, so a JWT that takes it for one proves nothing.
	public := pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(&key.PublicKey)})
	text := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + parts[1]
	mac := hmac.New(sha256.New, public)
	mac.Write([]byte(text))
	for name, tc := range map[string]struct{ text, want string }{
		"nothing":                 {"", "not a JWT"},
		"two parts":               {parts[0] + "." + parts[1], "not a JWT"},
		"no signature":            {parts[0] + "." + parts[1] + ".", "not a JWT"},
		"a line in it":            {parts[0] + "." + parts[1] + ".\n" + parts[2], "not a JWT"},
		"alg none":                {base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)) + "." + parts[1] + ".", "alg is not RS256"},
		"alg none, signed":        {sign(t, key, `{"alg":"none"}`, clientClaims), "alg is not RS256"},
		"the public key's secret": {text + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), "alg is not RS256"},
		"RS512":                   {sign(t, key, `{"alg":"RS512"}`, clientClaims), "alg is not RS256"},
		"alg by another name":     {sign(t, key, `{"ALG":"RS256"}`, clientClaims), "alg is not RS256"},
		"crit":                    {sign(t, key, `{"alg":"RS256","crit":["exp"]}`, clientClaims), "crit names something that the harness does not know"},
		"a kid that is a number":  {sign(t, key, `{"alg":"RS256","kid":1}`, clientClaims), "kid is not a text"},
		"something after it":      {sign(t, key, rs256, clientClaims+"{}"), "not a JWT"},
		"a list":                  {sign(t, key, rs256, "[]"), "not a JWT"},
		"null":                    {sign(t, key, rs256, "null"), "not a JWT"},
		"no iss":                  {in(`"iss":"a",`, ""), "iss is missing"},
		"iss by another name":     {in(`"iss"`, `"ISS"`), "iss is missing"},
		"iss that is a number":    {in(`"iss":"a"`, `"iss":1`), "iss is not a text"},
		"sub that is a list":      {in(`"sub":"b"`, `"sub":["b"]`), "sub is not a text"},
		"scope that is a list":    {in(`"d e"`, `["d","e"]`), "scope is not a text"},
		"aud that is a number":    {in(`"c"`, `1`), "aud is not a text"},
		"aud with a number":       {in(`"c"`, `["c",1]`), "aud is not a text"},
		"nbf that is a text":      {in(`"iat"`, `"nbf":"x","iat"`), "nbf is not a time in seconds"},
		"nbf for ever":            {in(`"iat"`, `"nbf":1e18,"iat"`), "nbf is not a time in seconds"},
		"no exp":                  {in(`"exp":1700003600.5,`, ""), "exp is missing"},
		"exp by another name":     {in(`"exp"`, `"Exp"`), "exp is missing"},
		"exp that is a text":      {in(`1700003600.5`, `"1700003600"`), "exp is not a time in seconds"},
		"exp for ever":            {in(`1700003600.5`, `1e300`), "exp is not a time in seconds"},
		"exp beyond a number":     {in(`1700003600.5`, `1e999`), "exp is not a time in seconds"},
		"iat before all time":     {in(`1700000000`, `-1`), "iat is not a time in seconds"},
	} {
		if _, err := ParseClient(tc.text); err == nil || err.Error() != tc.want {
			t.Errorf("%s: got %v, want %s", name, err, tc.want)
		}
	}
}

func TestSignClaims(t *testing.T) {
	key, _ := keys(t)
	for _, id := range []string{"", "k"} {
		text, err := SignClaims(key, id, map[string]any{"iss": "a", "iat": 1, "exp": 2})
		if err != nil {
			t.Fatal(err)
		}
		if token, err := ParseClient(text); err != nil || !token.SignedBy(&key.PublicKey) || token.KeyID != id || token.Issuer != "a" {
			t.Errorf("got %+v, %v", token, err)
		}
		var header map[string]any
		if data, err := base64.RawURLEncoding.DecodeString(strings.Split(text, ".")[0]); err != nil || json.Unmarshal(data, &header) != nil || (header["kid"] != nil) != (id != "") {
			t.Errorf("the header is %v", header)
		}
	}
	if _, err := SignClaims(key, "", map[string]any{"iss": func() {}}); err == nil {
		t.Error("claims that are no JSON are signed")
	}
}

func FuzzParseClient(f *testing.F) {
	encode := base64.RawURLEncoding.EncodeToString
	f.Add(encode([]byte(rs256)) + "." + encode([]byte(clientClaims)) + ".AAAA")
	f.Add("..")
	f.Fuzz(func(t *testing.T, text string) {
		token, err := ParseClient(text)
		if (token == nil) == (err == nil) {
			t.Errorf("got %v and %v", token, err)
		}
	})
}
