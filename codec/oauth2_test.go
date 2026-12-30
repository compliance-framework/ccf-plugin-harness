package codec

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

const formType, jsonType = "application/x-www-form-urlencoded", "application/json"

func TestCheckTokenRequest(t *testing.T) {
	const good = "grant_type=client_credentials"
	const inForm = good + "&client_id=a&client_secret=b"
	both := contract.OAuth2{ClientAuth: []string{contract.InHeader, contract.InBody}}
	header := func(user, password string) string {
		r := &http.Request{Header: http.Header{}}
		r.SetBasicAuth(user, password)
		return r.Header.Get("Authorization")
	}
	for name, tc := range map[string]struct {
		body, auth string
		more       string // form by default; json, or a query that begins with ?
		call       contract.OAuth2
		at, rule   string // empty: nothing is wrong
		code       string
	}{
		"in the header":                        {good, header("a", "b"), "", both, "", "", ""},
		"in the header, and the id twice":      {good + "&client_id=a", header("a", "b"), "", both, "", "", ""},
		"in the header, encoded":               {good + "&client_id=a:b", header("a%3Ab", "c%2Bd"), "", both, "", "", ""},
		"in the body":                          {inForm, "", "", both, "", "", ""},
		"in a body of JSON":                    {`{"grant_type": "client_credentials", "client_id": "a", "client_secret": "b", "n": 1}`, "", "json", both, "", "", ""},
		"a parameter that nobody knows":        {inForm + "&resource=x", "", "", both, "", "", ""},
		"a scope that nobody asked for":        {inForm + "&scope=x", "", "", both, "", "", ""},
		"in both":                              {inForm, header("a", "b"), "", both, "/client_secret", "allows one of the two", "invalid_request"},
		"nowhere":                              {good, "", "", both, "header/authorization", "neither the client's id nor its secret", "invalid_client"},
		"nowhere, and the body only":           {good, "", "", contract.OAuth2{ClientAuth: []string{contract.InBody}}, "/client_secret", "neither the client's id nor its secret", "invalid_client"},
		"in the header, and the body only":     {good, header("a", "b"), "", contract.OAuth2{ClientAuth: []string{contract.InBody}}, "header/authorization", "AuthStyleInParams", "invalid_client"},
		"in the body, and the header only":     {inForm, "", "", contract.OAuth2{ClientAuth: []string{contract.InHeader}}, "/client_secret", "AuthStyleInHeader", "invalid_client"},
		"no secret":                            {good + "&client_id=a", "", "", both, "/client_secret", "is missing", "invalid_client"},
		"an empty secret":                      {good + "&client_id=a&client_secret=", "", "", both, "/client_secret", "is missing", "invalid_client"},
		"no id":                                {good + "&client_secret=b", "", "", both, "/client_id", "is missing", "invalid_client"},
		"no secret in the header":              {good, header("a", ""), "", both, "header/authorization", "lacks the client's id or its secret", "invalid_client"},
		"a token in the header":                {good, "Bearer x", "", both, "header/authorization", "is not Basic", "invalid_client"},
		"another id in the body":               {good + "&client_id=x", header("a", "b"), "", both, "/client_id", "is not the one in Authorization", "invalid_request"},
		"in the address":                       {inForm, "", "?client_secret=b", both, "query/client_secret", "is in the address", "invalid_request"},
		"no grant":                             {"client_id=a&client_secret=b", "", "", both, "/grant_type", "is missing", "invalid_request"},
		"a grant that nobody knows":            {strings.Replace(inForm, "client_cred", "x", 1), "", "", both, "/grant_type", "must be client_credentials", "unsupported_grant_type"},
		"an authorization code":                {strings.Replace(inForm, "client_credentials", "authorization_code", 1), "", "", both, "/grant_type", "the authorization code, which the harness does not have", "unsupported_grant_type"},
		"a refresh token":                      {strings.Replace(inForm, "client_credentials", "refresh_token", 1), "", "", both, "/grant_type", "refresh tokens, which the harness does not have", "unsupported_grant_type"},
		"a signed grant":                       {strings.Replace(inForm, "client_credentials", "urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer", 1), "", "", both, "/grant_type", "signed assertions, which the harness does not have", "unsupported_grant_type"},
		"a signed client":                      {good + "&client_id=a&client_assertion=x&client_assertion_type=y", "", "", both, "/client_assertion", "is a signed assertion, which the harness does not have", "invalid_client"},
		"something twice":                      {inForm + "&client_secret=c", "", "", both, "/client_secret", "is there more than once", "invalid_request"},
		"a body of another kind":               {"x", "", "json", both, "body", "is no form and no JSON object", "invalid_request"},
		"a form that cannot be read":           {"grant_type=%zz", "", "", both, "body", "is no form", "invalid_request"},
		"JSON with a list for a text":          {`{"grant_type": "client_credentials", "client_id": "a", "client_secret": ["b"]}`, "", "json", both, "body", "as texts", "invalid_request"},
		"a scope that the vendor has":          {inForm + "&scope=r+w", "", "", contract.OAuth2{ClientAuth: both.ClientAuth, Scopes: []string{"w", "r"}}, "", "", ""},
		"no scope, and the vendor wants one":   {inForm, "", "", contract.OAuth2{ClientAuth: both.ClientAuth, Scopes: []string{"r"}}, "/scope", "is missing", "invalid_scope"},
		"a scope that the vendor has not":      {inForm + "&scope=r+x", "", "", contract.OAuth2{ClientAuth: both.ClientAuth, Scopes: []string{"r"}}, "/scope", "does not list", "invalid_scope"},
		"an audience":                          {inForm + "&audience=x", "", "", contract.OAuth2{ClientAuth: both.ClientAuth, Audience: "x"}, "", "", ""},
		"no audience, and the vendor wants it": {inForm, "", "", contract.OAuth2{ClientAuth: both.ClientAuth, Audience: "x"}, "/audience", "is not the one", "invalid_request"},
	} {
		h := http.Header{"Content-Type": {map[bool]string{true: jsonType, false: formType}[tc.more == "json"]}}
		if tc.auth != "" {
			h.Set("Authorization", tc.auth)
		}
		query, _ := strings.CutPrefix(tc.more, "?")
		got := CheckTokenRequest(&Request{Header: h, Body: []byte(tc.body), RawQuery: query}, &contract.TokenCall{OAuth2: tc.call})
		_, code, description := TokenError(got)
		if tc.rule == "" && len(got) != 0 || tc.rule != "" && (len(got) != 1 || got[0].At != tc.at || !strings.Contains(got[0].Rule, tc.rule) || !strings.Contains(description, tc.rule)) || code != tc.code {
			t.Errorf("%s: got %v with %q, want %s at %q with %q", name, got, code, tc.rule, tc.at, tc.code)
		}
	}
	twice := &Request{Header: http.Header{"Content-Type": {formType}, "Authorization": {header("a", "b"), header("c", "d")}}, Body: []byte(good)}
	got := CheckTokenRequest(twice, &contract.TokenCall{OAuth2: both})
	if status, code, _ := TokenError(got); len(got) != 1 || !strings.HasPrefix(got[0].Rule, "is there more than once") || status != http.StatusBadRequest || code != "invalid_request" {
		t.Errorf("two headers: got %v with %d %s", got, status, code)
	}
}

func TestTokenErrors(t *testing.T) {
	of := func(kind, at string) Finding { return Finding{Kind: kind, At: at, Rule: "x"} }
	for code, tc := range map[string]struct {
		findings []Finding
		status   int
	}{
		"":                {[]Finding{of(contract.ReqBodyFieldUndeclared, "/n"), of(contract.ReqParamUndeclared, "query/n")}, 0},
		"invalid_client":  {[]Finding{of(contract.ReqBodyInvalid, "/scope"), of(contract.ReqAuthShape, "/client_id")}, 401},
		"invalid_request": {[]Finding{of(contract.ReqAuthShape, "/client_id"), of(contract.ReqContentType, "header/content-type")}, 400},
		"invalid_scope":   {[]Finding{of(contract.ReqBodyInvalid, "/scope")}, 400},
	} {
		if status, got, _ := TokenError(tc.findings); got != code || status != tc.status {
			t.Errorf("%v: got %d %q", tc.findings, status, got)
		}
	}
}

func TestTokenCredentials(t *testing.T) {
	r := &http.Request{Header: http.Header{"Content-Type": {formType}}}
	r.SetBasicAuth("a", "b%2B")
	got := TokenCredentials(&Request{Header: r.Header, Body: []byte("client_id=c&client_secret=&refresh_token=d&code=e&state=f"), RawQuery: "client_secret=g&page=1"})
	want := []Placed{{"header/authorization", "a"}, {"header/authorization", "b+"}, {"/client_id", "c"}, {"query/client_secret", "g"}, {"/refresh_token", "d"}, {"/code", "e"}}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestTokenClient(t *testing.T) {
	r := &http.Request{Header: http.Header{}}
	r.Header.Set("Content-Type", formType)
	r.SetBasicAuth(url.QueryEscape("a:b"), url.QueryEscape("c+d"))
	form := http.Header{"Content-Type": {formType + "; charset=utf-8"}}
	for name, req := range map[string]*Request{
		"header": {Header: r.Header, Body: []byte("client_id=x&scope=r+w")},
		"form":   {Header: form, Body: []byte("client_id=a%3Ab&client_secret=c%2Bd&scope=r+w")},
		"JSON":   {Header: http.Header{"Content-Type": {jsonType}}, Body: []byte(`{"client_id": "a:b", "client_secret": "c+d", "scope": "r w"}`)},
	} {
		if id, secret, scope := TokenClient(req); id != "a:b" || secret != "c+d" || scope != "r w" {
			t.Errorf("%s: got %q, %q and %q", name, id, secret, scope)
		}
	}
	if id, secret, _ := TokenClient(&Request{Header: http.Header{}, Body: []byte("client_id=a")}); id+secret != "" {
		t.Error("a body without a type is read")
	}
}
