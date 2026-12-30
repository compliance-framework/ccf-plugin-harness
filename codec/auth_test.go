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
		{"basic", []string{"Basic abc"}, false, "the scheme is not the vendor's"},
		{"no value", []string{"Bearer "}, false, "has no single value"},
		{"no scheme", []string{"abc"}, false, "has no scheme"},
		{"no scheme, two words", []string{"ghp_abc def"}, false, "has no scheme"},
		{"a tab", []string{"Bearer\tabc"}, false, "has a tab in it"},
		{"two words", []string{"Bearer a b"}, false, "has no single value"},
		{"twice", []string{"Bearer a", "Bearer b"}, false, "is there more than once"},
		{"exchange", []string{"Bearer " + jwt}, true, ""},
		{"exchange with the scheme token", []string{"token " + jwt}, true, "the scheme is not the vendor's"},
		{"exchange with a token", []string{"Bearer abc"}, true, "not a JWT"},
	} {
		h := http.Header{"Authorization": tc.values}
		got := CheckAuth(h, tc.exchange)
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
		if got := Presented("Authorization", tc.line); !slices.Equal(got, tc.presented) {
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

// A kind of auth is data: with another header everything that is asked of a credential is asked there.
func TestAuthHeaders(t *testing.T) {
	for _, kind := range []string{contract.AuthPAT, contract.AuthBearer, contract.AuthGitHubApp} {
		if len(authHeaders[kind]) == 0 || !contract.AuthSupported(kind) {
			t.Errorf("%s has no header", kind)
		}
	}
	authHeaders["made-up"] = []string{"X-Api-Key"}
	defer delete(authHeaders, "made-up")
	for want, kinds := range map[string][]string{"Authorization": {contract.AuthGitHubApp, contract.AuthPAT}, "X-Api-Key": {"made-up"}, "Authorization X-Api-Key": {"made-up", contract.AuthPAT}} {
		if got := strings.Join(AuthHeaders(kinds), " "); got != want {
			t.Errorf("%v: got %s, want %s", kinds, got, want)
		}
	}
	if got := AuthHeaders(nil); !slices.Equal(got, []string{"Authorization"}) {
		t.Errorf("no kind: got %v", got)
	}
	h := http.Header{"X-Api-Key": {" one two "}, "Authorization": {"Bearer three"}}
	if got := Credentials(h, []string{"X-Api-Key"}); !slices.Equal(got, []string{"one two", "one", "two"}) {
		t.Errorf("the credentials are %q", got)
	}
	if got := Presented("X-Api-Key", "one"); !slices.Equal(got, []string{"one"}) {
		t.Errorf("presents %q", got)
	}
}
