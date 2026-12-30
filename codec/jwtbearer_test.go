package codec

import (
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/jwt"
)

const (
	tokenURL = "https://auth.vendor.invalid/token"
	here     = "http://127.0.0.1:1234"
	jwtNow   = 1700000000
	marker   = "planted-value" // in every wrong claim: no finding may have it
)

type claims = map[string]any

func jwtCall(form string, uses ...string) *contract.JWTCall {
	call := &contract.JWTCall{JWTBearer: contract.JWTBearer{Uses: uses, CredentialsFile: form}, ExpiresIn: 3600, Hosts: []string{"api.vendor.invalid", "auth.vendor.invalid"}}
	if call.Takes(contract.JWTForGrant) || call.Takes(contract.JWTForClient) {
		call.TokenURL, call.Op, call.Path = tokenURL, contract.TokenOperation, "/token"
	}
	return call
}

func signer(t *testing.T) func(base, change claims) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return func(base, change claims) string {
		t.Helper()
		all := maps.Clone(base)
		for name, value := range change {
			if all[name] = value; value == nil {
				delete(all, name)
			}
		}
		text, err := jwt.SignClaims(key, "k", all)
		if err != nil {
			t.Fatal(err)
		}
		return text
	}
}

// What a JWT has to be for the API, and for the token address in each of its two uses.
func TestJudgeJWT(t *testing.T) {
	sign := signer(t)
	const google = contract.GoogleServiceAccount
	api := claims{"iss": "a", "sub": "a", "aud": "", "scope": "r w", "iat": jwtNow, "exp": jwtNow + 3600}
	token := claims{"iss": "a", "sub": "a", "aud": tokenURL, "scope": "r", "iat": jwtNow, "exp": jwtNow + 3600}
	for name, tc := range map[string]struct {
		base claims
		use  string
		form string
		add  claims
		want string // empty: it is good
	}{
		"a call with a scope":                    {api, "bearer", google, nil, ""},
		"a call without aud":                     {api, "bearer", google, claims{"aud": nil}, ""},
		"a call with an address":                 {api, "bearer", "", claims{"scope": nil, "aud": "https://api.vendor.invalid/"}, ""},
		"a call with an address in a list":       {api, "bearer", "", claims{"aud": []string{"https://api.vendor.invalid/"}}, ""},
		"a call with neither":                    {api, "bearer", google, claims{"scope": ""}, "has neither a scope nor an aud"},
		"a call with another address":            {api, "bearer", google, claims{"aud": "https://" + marker + "/"}, "has an aud that is not https://HOST/"},
		"a call with an address without a slash": {api, "bearer", google, claims{"aud": "https://api.vendor.invalid"}, "has an aud that is not https://HOST/"},
		"a call with two addresses":              {api, "bearer", google, claims{"aud": []string{"https://api.vendor.invalid/", marker}}, "has more than one aud"},
		"a call with an assertion":               {token, "bearer", google, nil, "has the token address as its aud"},
		"a call with an assertion for this run":  {token, "bearer", google, claims{"aud": here + "/token"}, "has the token address as its aud"},
		"a call with an assertion for another":   {token, "bearer", google, claims{"aud": "http://127.0.0.1:5678/token"}, "has the token address as its aud"},
		"a call without sub":                     {api, "bearer", google, claims{"sub": nil}, "has no sub"},
		"a call for somebody else":               {api, "bearer", google, claims{"sub": marker}, "has another sub than iss"},
		"a call without iss":                     {api, "bearer", google, claims{"iss": nil}, "iss is missing"},
		"a call with a scope that is none":       {api, "bearer", google, claims{"scope": `r  "` + marker}, "has a scope that is no list"},
		"a call with a scope that is empty":      {api, "bearer", google, claims{"scope": " "}, "has a scope that is no list"},
		"a long life":                            {api, "bearer", google, claims{"exp": jwtNow + 3601}, "is good for more than an hour"},
		"no life":                                {api, "bearer", google, claims{"exp": jwtNow}, "ends before it begins"},
		"a call without iat":                     {api, "bearer", "", claims{"iat": nil}, "has no iat"},
		"a call of Google's with both":           {api, "bearer", google, claims{"aud": "https://api.vendor.invalid/"}, "has both a scope and an aud"},
		"a call of Google's with an address":     {api, "bearer", google, claims{"scope": nil, "aud": "https://api.vendor.invalid/"}, ""},
		"a grant of Google's without iat":        {token, "grant", google, claims{"iat": nil}, "has no iat"},
		"a grant without iat":                    {token, "grant", "", claims{"iat": nil}, ""},
		"a client without iat":                   {token, "client", "", claims{"iat": nil}, ""},
		"a grant":                                {token, "grant", google, nil, ""},
		"a grant, by the address of this run":    {token, "grant", google, claims{"aud": here + "/token"}, ""},
		"a grant of Google's without sub":        {token, "grant", google, claims{"sub": nil}, ""},
		"a grant without sub":                    {token, "grant", "", claims{"sub": nil}, "has no sub"},
		"a grant for somebody else":              {token, "grant", google, claims{"sub": marker}, "has another sub than iss"},
		"a grant of Google's without a scope":    {token, "grant", google, claims{"scope": nil}, "has no scope"},
		"a grant without a scope":                {token, "grant", "", claims{"scope": nil}, ""},
		"a grant without aud":                    {token, "grant", google, claims{"aud": ""}, "has no aud"},
		"a grant for another address":            {token, "grant", google, claims{"aud": "https://" + marker + "/token"}, "has an aud that is not the token address"},
		"a grant for the API":                    {token, "grant", google, claims{"aud": "https://api.vendor.invalid/"}, "has an aud that is not the token address"},
		"a grant for two":                        {token, "grant", google, claims{"aud": []string{tokenURL, marker}}, "has more than one aud"},
		"a grant with a long life":               {token, "grant", google, claims{"exp": jwtNow + 3601}, "is good for more than an hour"},
		"a client":                               {token, "client", "", nil, ""},
		"a client without a scope":               {token, "client", "", claims{"scope": nil}, ""},
		"a client without sub":                   {token, "client", google, claims{"sub": nil}, "has no sub"},
		"a client for another address":           {token, "client", "", claims{"aud": marker}, "has an aud that is not the token address"},
		"a client that is another":               {token, "client", "", claims{"sub": marker}, "has another sub than iss"},
	} {
		call := jwtCall(tc.form, "bearer", "grant", "client")
		got, err := JudgeJWT(sign(tc.base, tc.add), tc.use, here+"/token", call)
		if (err == nil) != (tc.want == "") || err != nil && (!strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), marker)) || (got == nil) != (err != nil) {
			t.Errorf("%s: got %v, want %q", name, err, tc.want)
		}
	}
	for use, want := range map[string]string{"bearer": "at its token address only", "client": "does not list"} {
		if _, err := JudgeJWT(sign(api, nil), use, "", jwtCall("", "grant")); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s where the vendor has no such use: %v", use, err)
		}
	}
}

// A token address without a path ends as the address of every host does.
func TestATokenAddressWithoutAPath(t *testing.T) {
	sign, call := signer(t), jwtCall("", "bearer", "grant")
	call.TokenURL, call.Path = "https://signin.vendor.invalid/", "/"
	for aud, good := range map[string]bool{"https://api.vendor.invalid/": true, call.TokenURL: false} {
		if _, err := JudgeJWT(sign(claims{"iss": "a", "sub": "a", "aud": aud, "iat": jwtNow, "exp": jwtNow + 60}, nil), contract.JWTAsToken, "", call); (err == nil) != good {
			t.Errorf("%s: %v", aud, err)
		}
	}
}

func TestCheckClient(t *testing.T) {
	client := &contract.CredsJWT{ClientID: "a", KeyID: "k"}
	now := time.Unix(jwtNow, 0)
	good := jwt.Token{Issuer: "a", KeyID: "k", IssuedAt: now, Expires: now.Add(time.Hour)}
	for name, tc := range map[string]struct {
		change func(*jwt.Token)
		want   string
	}{
		"good":                 {func(*jwt.Token) {}, ""},
		"without a kid":        {func(t *jwt.Token) { t.KeyID = "" }, ""},
		"another kid":          {func(t *jwt.Token) { t.KeyID = marker }, "has a kid that is not"},
		"another iss":          {func(t *jwt.Token) { t.Issuer = marker }, "has an iss that is not"},
		"a minute ahead":       {func(t *jwt.Token) { t.IssuedAt = now.Add(time.Minute) }, ""},
		"more than that ahead": {func(t *jwt.Token) { t.IssuedAt = now.Add(time.Minute + time.Second) }, "has an iat that is more than a minute ahead"},
		"begins in a minute":   {func(t *jwt.Token) { t.NotBefore = now.Add(time.Minute) }, ""},
		"begins later":         {func(t *jwt.Token) { t.NotBefore = now.Add(time.Minute + time.Second) }, "has an nbf that is more than a minute ahead"},
		"without iat":          {func(t *jwt.Token) { t.IssuedAt, t.Expires = time.Time{}, now.Add(time.Hour+time.Minute) }, ""},
		"for long without iat": {func(t *jwt.Token) { t.IssuedAt, t.Expires = time.Time{}, now.Add(time.Hour+time.Minute+time.Second) }, "is good for more than an hour, and has no iat"},
		"in its last second":   {func(t *jwt.Token) { t.Expires = now.Add(time.Second) }, ""},
		"at its end":           {func(t *jwt.Token) { t.Expires = now }, "has run out"},
	} {
		token := good
		tc.change(&token)
		if got := CheckClient(&token, client, now); (got == "") != (tc.want == "") || !strings.HasPrefix(got, tc.want) || strings.Contains(got, marker) {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
}

func TestATokenOfACallWithJWTBearer(t *testing.T) {
	good := signer(t)(claims{"iss": "a", "sub": "a", "scope": "r", "iat": jwtNow, "exp": jwtNow + 60}, nil)
	const given = "emu_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	jwtOnly := []string{contract.AuthJWTBearer}
	for name, tc := range map[string]struct {
		lines []string
		kinds []string
		uses  []string
		want  string // empty: nothing is wrong
	}{
		"a JWT":                                   {[]string{"Bearer " + good}, jwtOnly, []string{"bearer"}, ""},
		"a JWT where a grant is possible too":     {[]string{"Bearer " + good}, jwtOnly, []string{"bearer", "grant"}, ""},
		"a JWT behind token":                      {[]string{"token " + good}, jwtOnly, []string{"bearer"}, "behind another word than Bearer"},
		"a JWT where only a grant is possible":    {[]string{"Bearer " + good}, jwtOnly, []string{"grant"}, "at its token address only"},
		"something with two dots":                 {[]string{"Bearer a.b.c"}, jwtOnly, []string{"bearer"}, "not a JWT"},
		"a token where a grant gives one":         {[]string{"Bearer " + given}, jwtOnly, []string{"grant"}, ""},
		"a token where nobody gives one":          {[]string{"Bearer " + given}, jwtOnly, []string{"bearer"}, "is no signed JWT, and the vendor takes nothing else"},
		"a token where the plan has another kind": {[]string{"Bearer " + given}, []string{contract.AuthJWTBearer, contract.AuthPAT}, []string{"bearer"}, ""},
		"nothing":                {nil, jwtOnly, []string{"bearer"}, "is missing"},
		"two":                    {[]string{"Bearer " + good, "Bearer " + good}, jwtOnly, []string{"bearer"}, "is there more than once"},
		"a JWT without a scheme": {[]string{good}, jwtOnly, []string{"bearer"}, "has no scheme"},
	} {
		h := http.Header{}
		if tc.lines != nil {
			h["Authorization"] = tc.lines
		}
		got := CheckAuth(h, contract.SignIn{Kinds: tc.kinds, JWT: jwtCall("", tc.uses...)}, "a", false)
		if tc.want == "" && len(got) != 0 || tc.want != "" && (len(got) != 1 || got[0].Kind != contract.ReqAuthShape || got[0].At != "header/authorization" || !strings.Contains(got[0].Rule, tc.want)) {
			t.Errorf("%s: got %v, want %q", name, got, tc.want)
		}
	}
	if got := CheckAuth(http.Header{"Authorization": {"Bearer a.b.c"}}, contract.SignIn{Kinds: []string{contract.AuthBearer}}, "a", false); got != nil {
		t.Errorf("a call without the kind: %v", got)
	}
}

func TestCheckAssertionRequest(t *testing.T) {
	sign := signer(t)
	base := claims{"iss": "a", "sub": "a", "aud": tokenURL, "scope": "r", "iat": jwtNow, "exp": jwtNow + 3600}
	good := sign(base, nil)
	form := func(pairs ...string) string {
		out := url.Values{}
		for i := 0; i < len(pairs); i += 2 {
			out.Add(pairs[i], pairs[i+1])
		}
		return out.Encode()
	}
	forGrant := func(text string, more ...string) string {
		return form(append([]string{"grant_type", jwtGrant, "assertion", text}, more...)...)
	}
	forClient := func(text string, more ...string) string {
		return form(append([]string{"grant_type", clientCredentials, "client_assertion_type", jwtAssertionType, "client_assertion", text}, more...)...)
	}
	asJSON := fmt.Sprintf(`{"grant_type": %q, "assertion": %q}`, jwtGrant, good)
	const shape, body = contract.ReqAuthShape, contract.ReqBodyInvalid
	for name, tc := range map[string]struct {
		body, query, auth string
		uses              string // grant and client when it is empty
		kind, at, rule    string // of the one finding; empty: nothing is wrong
		status            int
		code              string
	}{
		"a grant":                            {forGrant(good), "", "", "", "", "", "", 0, ""},
		"a grant in JSON":                    {asJSON, "", "", "", "", "", "", 0, ""}, // whether the vendor takes JSON the specification says
		"a client":                           {forClient(good), "", "", "", "", "", "", 0, ""},
		"a client with its id and a scope":   {forClient(good, "client_id", "a", "scope", "r w"), "", "", "", "", "", "", 0, ""},
		"a grant that the vendor has not":    {forGrant(good), "", "", "client", body, "/grant_type", "has no grant", 400, "unsupported_grant_type"},
		"a client that the vendor has not":   {forClient(good), "", "", "grant", body, "/grant_type", "has no client", 400, "unsupported_grant_type"},
		"no grant type":                      {form("assertion", good), "", "", "", body, "/grant_type", "is missing", 400, "invalid_request"},
		"a refresh token":                    {form("grant_type", "refresh_token", "assertion", good), "", "", "", body, "/grant_type", "refresh tokens, which the harness does not have", 400, "unsupported_grant_type"},
		"an exchanged token":                 {form("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange", "assertion", good), "", "", "", body, "/grant_type", "exchanged tokens", 400, "unsupported_grant_type"},
		"a grant that nobody knows":          {form("grant_type", marker, "assertion", good), "", "", "", body, "/grant_type", "is none that the harness knows", 400, "unsupported_grant_type"},
		"no assertion":                       {form("grant_type", jwtGrant), "", "", "", shape, "/assertion", "is missing", 400, "invalid_grant"},
		"no client assertion":                {form("grant_type", clientCredentials), "", "", "", shape, "/client_assertion", "is missing", 401, "invalid_client"},
		"an assertion of the other use":      {form("grant_type", clientCredentials, "assertion", good), "", "", "", shape, "/client_assertion", "is missing", 401, "invalid_client"},
		"both assertions":                    {forGrant(good, "client_assertion", good), "", "", "", shape, "/client_assertion", "is there beside assertion", 400, "invalid_request"},
		"both assertions of a client":        {forClient(good, "assertion", good), "", "", "", shape, "/assertion", "is there beside client_assertion", 400, "invalid_request"},
		"no JWT":                             {forGrant(marker), "", "", "", shape, "/assertion", "not a JWT", 400, "invalid_grant"},
		"a JWT for the API":                  {forGrant(sign(base, claims{"aud": ""})), "", "", "", shape, "/assertion", "has no aud", 400, "invalid_grant"},
		"a client with a JWT for the API":    {forClient(sign(base, claims{"aud": "https://api.vendor.invalid/"})), "", "", "", shape, "/client_assertion", "not the token address", 401, "invalid_client"},
		"another type of assertion":          {strings.Replace(forClient(good), "client-assertion-type%3Ajwt", "client-assertion-type%3Asaml2", 1), "", "", "", body, "/client_assertion_type", "must be " + jwtAssertionType, 400, "invalid_request"},
		"no type of assertion":               {form("grant_type", clientCredentials, "client_assertion", good), "", "", "", body, "/client_assertion_type", "must be " + jwtAssertionType, 400, "invalid_request"},
		"another id beside it":               {forClient(good, "client_id", marker), "", "", "", shape, "/client_id", "is not the client that client_assertion names", 401, "invalid_client"},
		"a secret beside it":                 {forGrant(good, "client_secret", marker), "", "", "", shape, "/client_secret", "allows one of the two", 400, "invalid_request"},
		"a credential in the header":         {forGrant(good), "", "Bearer " + good, "", shape, "header/authorization", "allows one of the two", 400, "invalid_request"},
		"an assertion twice":                 {forGrant(good, "assertion", good), "", "", "", body, "/assertion", "is there more than once", 400, "invalid_request"},
		"an assertion in the address too":    {forGrant(good), "assertion=" + good, "", "", shape, "query/assertion", "is in the address", 400, "invalid_request"},
		"a scope that is none":               {forClient(good, "scope", "r  "+marker), "", "", "", body, "/scope", "is no list of words", 400, "invalid_scope"},
		"a body that is no form":             {"%zz", "", "", "", body, "body", "is no form", 400, "invalid_request"},
		"a grant with a wrong type of claim": {forGrant(sign(base, claims{"scope": []string{marker}})), "", "", "", shape, "/assertion", "scope is not a text", 400, "invalid_grant"},
	} {
		uses := []string{"grant", "client"}
		if tc.uses != "" {
			uses = []string{tc.uses}
		}
		h := http.Header{"Content-Type": {formType}}
		if strings.HasPrefix(tc.body, "{") {
			h.Set("Content-Type", jsonType)
		}
		if tc.auth != "" {
			h.Set("Authorization", tc.auth)
		}
		got := CheckAssertionRequest(&Request{Base: here, Path: "/token", Header: h, Body: []byte(tc.body), RawQuery: tc.query}, jwtCall("", uses...))
		status, code, description := AssertionError(got)
		switch {
		case tc.rule == "" && len(got) != 0, tc.rule != "" && (len(got) != 1 || got[0].Kind != tc.kind || got[0].At != tc.at || !strings.Contains(got[0].Rule, tc.rule)):
			t.Errorf("%s: got %v, want %s %q at %q", name, got, tc.kind, tc.rule, tc.at)
		case status != tc.status || code != tc.code || !strings.Contains(description, tc.rule):
			t.Errorf("%s: the answer is %d %q, %q", name, status, code, description)
		}
		if strings.Contains(fmt.Sprint(got, description), marker) || strings.Contains(fmt.Sprint(got, description), good) {
			t.Errorf("%s: a finding has a value: %v", name, got)
		}
	}
}

func TestAssertion(t *testing.T) {
	h := http.Header{"Content-Type": {formType}}
	for body, want := range map[string][3]string{
		"grant_type=" + url.QueryEscape(jwtGrant) + "&assertion=a&client_assertion=b": {"a", "grant", "/assertion"},
		"grant_type=client_credentials&client_assertion=b":                            {"b", "client", "/client_assertion"},
		"assertion=a": {"a", "grant", "/assertion"},
		"":            {"", "grant", "/assertion"},
	} {
		if text, use, at := Assertion(&Request{Header: h, Body: []byte(body)}); [3]string{text, use, at} != want {
			t.Errorf("%s: got %q %q %q", body, text, use, at)
		}
	}
}
