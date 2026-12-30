package codec

import (
	"encoding/base64"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

func TestCheckAuth(t *testing.T) {
	part := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	jwt := part(`{"alg":"RS256"}`) + "." + part(`{"iss":"1","iat":1,"exp":2}`) + "." + part("signature")
	for _, tc := range []struct {
		name     string
		values   []string
		exchange bool
		rule     string // empty: well formed
	}{
		{"bearer", []string{"Bearer abc"}, false, ""},
		{"token", []string{"token abc"}, false, ""},
		{"the scheme in capitals", []string{"BEARER abc"}, false, ""},
		{"none", nil, false, "is missing"},
		{"empty", []string{""}, false, "is missing"},
		{"basic", []string{"Basic abc"}, false, "has a scheme that none of the plan's kinds of auth has"},
		{"no value", []string{"Bearer "}, false, "has no single value"},
		{"no scheme", []string{"abc"}, false, "has no scheme"},
		{"no scheme, two words", []string{"ghp_abc def"}, false, "has no scheme"},
		{"a tab", []string{"Bearer\tabc"}, false, "has a tab in it"},
		{"two words", []string{"Bearer a b"}, false, "has no single value"},
		{"twice", []string{"Bearer a", "Bearer b"}, false, "is there more than once"},
		{"exchange", []string{"Bearer " + jwt}, true, ""},
		{"exchange with the scheme token", []string{"token " + jwt}, true, "has a scheme that none of the plan's kinds of auth has"},
		{"exchange with a token", []string{"Bearer abc"}, true, "not a JWT"},
	} {
		h := http.Header{"Authorization": tc.values}
		got := CheckAuth(h, contract.SignIn{}, "", tc.exchange)
		want := Finding{Kind: contract.ReqAuthShape, At: "header/authorization", Rule: tc.rule}
		if tc.rule == "" && len(got) != 0 || tc.rule != "" && (len(got) != 1 || got[0] != want) {
			t.Errorf("%s: got %v, want %q", tc.name, got, tc.rule)
		}
	}
}

func TestCredentials(t *testing.T) {
	basic := func(s string) string { return "Basic " + base64.StdEncoding.EncodeToString([]byte(s)) }
	for _, tc := range []struct {
		line, scheme string
		presented    []string
		all          []string // what no report may hold, the line itself left out
	}{
		{"Bearer abc", "bearer", []string{"abc"}, []string{"abc"}},
		{"Bearer\tabc", "bearer", []string{"abc"}, []string{"abc"}},
		{"  token   abc ", "token", []string{"abc"}, []string{"abc"}},
		{"ghp_abc", "", []string{"ghp_abc"}, []string{"ghp_abc"}},
		{"abc", "", []string{"abc"}, []string{"abc"}},
		{"ghp_abc def", "", []string{"ghp_abc", "def"}, []string{"ghp_abc", "def"}},
		{"Bearer abc def", "bearer", []string{"abc", "def"}, []string{"abc def", "abc", "def"}},
		{"ApiKey abc", "apikey", []string{"abc"}, []string{"abc"}},
		{basic("user:pass"), "basic", []string{"pass"}, []string{"user:pass", "user", "pass"}},
		{basic("abc:x-oauth-basic"), "basic", []string{"abc"}, []string{"abc"}},
		{basic("abc:"), "basic", []string{"abc"}, []string{"abc"}},
		{"Basic ???", "basic", []string{"???"}, []string{"???"}},
		{"Bearer", "bearer", nil, nil},
		{"", "", nil, nil},
	} {
		h := http.Header{"Authorization": {tc.line}}
		if scheme, _ := Authorization(h); scheme != tc.scheme {
			t.Errorf("%q: the scheme is %q, want %q", tc.line, scheme, tc.scheme)
		}
		if got := Presented(contract.SignIn{}, "Authorization", tc.line); !slices.Equal(got, tc.presented) {
			t.Errorf("%q: presents %q, want %q", tc.line, got, tc.presented)
		}
		got := Credentials(http.Header{"Authorization": {"Bearer first", tc.line}, "X-Api-Key": {"other"}}, []string{"Authorization"})
		for _, want := range append([]string{"first"}, tc.all...) {
			if !slices.Contains(got, want) {
				t.Errorf("%q: %q does not have %q", tc.line, got, want)
			}
		}
	}
}

// The headers of a kind of auth are where everything that is asked of a credential is asked.
func TestAuthHeaders(t *testing.T) {
	keys := contract.SignIn{Kinds: []string{contract.AuthAPIKey}, Keys: map[string]string{"X-Api-Key": "", "X-Second": "Key "}}
	if got := AuthHeaders(keys); !slices.Equal(got, []string{"Authorization", "X-Api-Key", "X-Second"}) {
		t.Errorf("with keys: got %v", got)
	}
	if got := AuthHeaders(contract.SignIn{}); !slices.Equal(got, []string{"Authorization"}) {
		t.Errorf("no kind: got %v", got)
	}
	h := http.Header{"X-Api-Key": {" one two "}, "Authorization": {"Bearer three"}}
	if got := Credentials(h, []string{"X-Api-Key"}); !slices.Equal(got, []string{"one two", "one", "two"}) {
		t.Errorf("the credentials are %q", got)
	}
	basic, twice := "Basic "+base64.StdEncoding.EncodeToString([]byte("user:X")), "Basic "+base64.StdEncoding.EncodeToString([]byte("X:X"))
	for _, tc := range []struct {
		signIn       contract.SignIn
		header, line string
		want         []string
	}{
		{keys, "X-Api-Key", "one", []string{"one"}},
		{keys, "X-Second", "Key one", []string{"one"}},
		{keys, "X-Second", "one", []string{"one"}},
		{contract.SignIn{Keys: map[string]string{"Authorization": ""}}, "Authorization", "Token token=\"one\"", []string{"one"}},
		{contract.SignIn{Keys: map[string]string{"Authorization": "Token token="}}, "Authorization", "Token token=one", []string{"one"}},
		{contract.SignIn{Kinds: []string{contract.AuthBasic}}, "Authorization", basic, []string{"user", "X"}},
		{contract.SignIn{Kinds: []string{contract.AuthBasic}, Basic: contract.BasicAuth{KeyAs: "user", Password: "X"}}, "Authorization", basic, []string{"user"}},
		{contract.SignIn{Kinds: []string{contract.AuthBasic}, Basic: contract.BasicAuth{User: "key", Password: "signed"}}, "Authorization", basic, []string{"user"}},
		// Whether a part is a credential is a matter of its place: the same text can be in both.
		{contract.SignIn{Kinds: []string{contract.AuthBasic}, Basic: contract.BasicAuth{User: "key", Password: "signed"}}, "Authorization", twice, []string{"X"}},
		{contract.SignIn{Kinds: []string{contract.AuthBasic}, Basic: contract.BasicAuth{KeyAs: "user", Password: "X"}}, "Authorization", twice, []string{"X"}},
	} {
		if got := Presented(tc.signIn, tc.header, tc.line); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %s presents %q, want %q", tc.header, tc.line, got, tc.want)
		}
	}
}

func TestCheckAuthOfTheOtherKinds(t *testing.T) {
	basic := func(s string) string { return "Basic " + base64.StdEncoding.EncodeToString([]byte(s)) }
	const missing, scheme = "is missing", "has a scheme that none of the plan's kinds of auth has"
	two := map[string]string{"X-Api-Key": "", "X-App-Key": ""}
	sign := func(keys map[string]string, kinds ...string) contract.SignIn {
		return contract.SignIn{Kinds: kinds, Keys: keys}
	}
	alone := func(kinds ...string) contract.SignIn {
		return contract.SignIn{Kinds: kinds, Keys: map[string]string{"Authorization": ""}, KeyAlone: true}
	}
	for name, tc := range map[string]struct {
		signIn contract.SignIn
		h      http.Header
		want   string // header rule, joined
	}{
		"basic":                     {sign(nil, contract.AuthBasic), http.Header{"Authorization": {basic("a:b")}}, ""},
		"a token as basic's user":   {sign(nil, contract.AuthBasic), http.Header{"Authorization": {basic("a:")}}, ""},
		"signed":                    {contract.SignIn{Kinds: []string{contract.AuthBasic}, Basic: contract.BasicAuth{User: "key"}}, http.Header{"Authorization": {basic("a:b")}}, ""},
		"signed with nothing":       {contract.SignIn{Kinds: []string{contract.AuthBasic}, Basic: contract.BasicAuth{User: "key"}}, http.Header{"Authorization": {basic("a:")}}, "authorization has no signature"},
		"no basic":                  {sign(nil, contract.AuthBasic), http.Header{}, "authorization " + missing},
		"bearer in basic's place":   {sign(nil, contract.AuthBasic), http.Header{"Authorization": {"Bearer a"}}, "authorization " + scheme},
		"basic that is none":        {sign(nil, contract.AuthBasic), http.Header{"Authorization": {"Basic ???"}}, "authorization is not Basic with base64"},
		"basic with nothing":        {sign(nil, contract.AuthBasic), http.Header{"Authorization": {basic(":")}}, "authorization has neither a user nor a password"},
		"basic twice":               {sign(nil, contract.AuthBasic), http.Header{"Authorization": {basic("a:b"), basic("a:b")}}, "authorization is there more than once"},
		"basic or bearer: basic":    {sign(nil, contract.AuthBasic, contract.AuthBearer), http.Header{"Authorization": {basic("a:b")}}, ""},
		"basic or bearer: bearer":   {sign(nil, contract.AuthBasic, contract.AuthBearer), http.Header{"Authorization": {"Bearer a"}}, ""},
		"basic or bearer: neither":  {sign(nil, contract.AuthBasic, contract.AuthBearer), http.Header{"Authorization": {"Digest a"}}, "authorization " + scheme},
		"both keys":                 {sign(two, contract.AuthAPIKey), http.Header{"X-Api-Key": {"a"}, "X-App-Key": {"b"}}, ""},
		"one of two keys":           {sign(two, contract.AuthAPIKey), http.Header{"X-Api-Key": {"a"}}, "x-app-key " + missing},
		"no key":                    {sign(two, contract.AuthAPIKey), http.Header{}, "x-api-key " + missing + "; x-app-key " + missing},
		"a key twice":               {sign(two, contract.AuthAPIKey), http.Header{"X-Api-Key": {"a", "b"}, "X-App-Key": {"b"}}, "x-api-key is there more than once"},
		"an empty key":              {sign(two, contract.AuthAPIKey), http.Header{"X-Api-Key": {""}, "X-App-Key": {"b"}}, "x-api-key has no single value"},
		"keys or bearer: bearer":    {sign(two, contract.AuthAPIKey, contract.AuthBearer), http.Header{"Authorization": {"Bearer a"}}, ""},
		"keys or bearer: one key":   {sign(two, contract.AuthAPIKey, contract.AuthBearer), http.Header{"X-Api-Key": {"a"}, "Authorization": {"Bearer a"}}, "x-app-key " + missing},
		"keys or bearer: nothing":   {sign(two, contract.AuthAPIKey, contract.AuthBearer), http.Header{}, "authorization " + missing},
		"what stands before":        {sign(map[string]string{"Authorization": "SSWS "}, contract.AuthAPIKey), http.Header{"Authorization": {"SSWS a"}}, ""},
		"the same in other letters": {sign(map[string]string{"Authorization": "SSWS "}, contract.AuthAPIKey), http.Header{"Authorization": {"ssws a"}}, ""},
		"a word that is cut off":    {sign(map[string]string{"Authorization": "SSWS "}, contract.AuthAPIKey), http.Header{"Authorization": {"ssw"}}, "authorization does not begin as harness.yaml says"},
		"other letters in a header that has no scheme": {sign(map[string]string{"X-Key": "SSWS "}, contract.AuthAPIKey), http.Header{"X-Key": {"ssws a"}}, "x-key does not begin as harness.yaml says"},
		"something else before":                        {sign(map[string]string{"Authorization": "SSWS "}, contract.AuthAPIKey), http.Header{"Authorization": {"Bearer a"}}, "authorization does not begin as harness.yaml says"},
		"a word before a key that stands alone":        {alone(contract.AuthAPIKey), http.Header{"Authorization": {"Bearer a"}}, "authorization has a word before the key, and harness.yaml says that nothing stands there"},
		"a key that stands alone":                      {alone(contract.AuthAPIKey), http.Header{"Authorization": {"abc"}}, ""},
		"a key alone, or bearer: bearer":               {alone(contract.AuthAPIKey, contract.AuthBearer), http.Header{"Authorization": {"Bearer a"}}, ""},
		"a key alone, or bearer: another word":         {alone(contract.AuthAPIKey, contract.AuthBearer), http.Header{"Authorization": {"SSWS a"}}, "authorization has a scheme that none of the plan's kinds of auth has"},
		"SSWS, or bearer: bearer":                      {sign(map[string]string{"Authorization": "SSWS "}, contract.AuthAPIKey, contract.AuthBearer), http.Header{"Authorization": {"Bearer a"}}, ""},
		"a key in Authorization, and a word":           {sign(map[string]string{"Authorization": ""}, contract.AuthAPIKey), http.Header{"Authorization": {"SSWS abc"}}, ""},
		"a key in Authorization":                       {sign(map[string]string{"Authorization": ""}, contract.AuthAPIKey), http.Header{"Authorization": {"abc"}}, ""},
	} {
		var got []string
		for _, f := range CheckAuth(tc.h, tc.signIn, "", false) {
			got = append(got, strings.TrimPrefix(f.At, "header/")+" "+f.Rule)
		}
		if s := strings.Join(got, "; "); s != tc.want {
			t.Errorf("%s: got %q, want %q", name, s, tc.want)
		}
	}
}

// A key in the query is asked for as one in a header is, and only where an operation can have it.
func TestKeysInTheQuery(t *testing.T) {
	s := contract.SignIn{Kinds: []string{contract.AuthAPIKey}, Keys: map[string]string{contract.InQuery("api_key"): ""}}
	for query, want := range map[string]string{
		"a=1&api_key=x": "", "api%5Fkey=x": "", "": "query/api_key is missing", "API_KEY=x": "query/api_key is missing", "api_key=": "query/api_key has no single value",
		"api_key=x&api_key=y": "query/api_key is there more than once", "api_key=x%zz": "",
	} {
		h := http.Header{"Accept": {"x"}}
		got := ""
		for _, f := range CheckAuth(WithParams(h, query, s), s, "op", false) {
			got += f.At + " " + f.Rule
		}
		if got != want || len(h) != 1 {
			t.Errorf("%q: got %q, want %q", query, got, want)
		}
	}
	if got := WithParams(nil, "api_key=x%zz;b=1", s)["?api_key"]; !slices.Equal(got, []string{"x%zz"}) {
		t.Errorf("a part that is escaped wrong: %q", got)
	}
	if !TakesParam(s, "op", "api_key") || TakesParam(s, "op", "other") || TakesParam(contract.SignIn{Keys: s.Keys}, "op", "api_key") {
		t.Error("the operations that can have it")
	}
}
