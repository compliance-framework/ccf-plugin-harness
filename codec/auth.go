package codec

import (
	"encoding/base64"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/jwt"
)

// schemeName is what can be the name of a scheme and not a credential.
var schemeName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,19}$`)

// Authorization splits the Authorization header into its scheme, in lower case, and its value. A value
// that comes without a scheme has an empty one: a client that forgets it still sends a credential.
func Authorization(h http.Header) (scheme, value string) {
	words := strings.Fields(h.Get("Authorization"))
	if len(words) == 0 {
		return "", ""
	}
	name := strings.ToLower(words[0])
	if len(words) == 1 && !slices.Contains([]string{"bearer", "token", "basic"}, name) || !schemeName.MatchString(name) {
		return "", strings.Join(words, " ")
	}
	return name, strings.Join(words[1:], " ")
}

const authorization = "Authorization"

// authHeaders has the headers in which each kind of auth carries its credential. A kind that is added
// brings its header here, and everything that asks whose a credential is looks at it.
var authHeaders = map[string][]string{
	contract.AuthPAT:       {authorization},
	contract.AuthBearer:    {authorization},
	contract.AuthGitHubApp: {authorization},
}

// AuthHeaders lists the headers of some kinds of auth. A scope without a kind has the usual one.
func AuthHeaders(kinds []string) []string {
	var out []string
	for _, kind := range kinds {
		out = append(out, authHeaders[kind]...)
	}
	if len(out) == 0 {
		out = []string{authorization}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Credentials lists what can be a credential in these headers: every line, its words, and for
// Authorization also the value of its scheme, and the user and the password of Basic.
func Credentials(h http.Header, headers []string) []string {
	var out []string
	for _, name := range headers {
		for _, line := range h.Values(name) {
			line = strings.TrimSpace(line)
			if name != authorization {
				out = append(append(out, line), strings.Fields(line)...)
				continue
			}
			scheme, value := Authorization(http.Header{authorization: {line}})
			if value == "" {
				continue
			}
			out = append(append(out, line, value), strings.Fields(value)...)
			if user, password, ok := basic(scheme, value); ok {
				out = append(out, user+":"+password, user, password)
			}
		}
	}
	return slices.DeleteFunc(out, func(s string) bool { return s == "" })
}

func basic(scheme, value string) (user, password string, ok bool) {
	if scheme != "basic" {
		return "", "", false
	}
	text, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		text, err = base64.RawStdEncoding.DecodeString(value)
	}
	user, password, _ = strings.Cut(string(text), ":")
	return user, password, err == nil
}

// Presented lists the credentials that a line of an auth header presents, for a check of who made them: its
// words, and in Authorization the value of its scheme, or the password of Basic. A user with the password
// x-oauth-basic, or with none, is a token itself.
func Presented(header, line string) []string {
	if header != authorization {
		return strings.Fields(line)
	}
	scheme, value := Authorization(http.Header{"Authorization": {line}})
	user, password, ok := basic(scheme, value)
	switch {
	case !ok:
		return strings.Fields(value)
	case password == "" || password == "x-oauth-basic":
		return []string{user}
	}
	return []string{password}
}

// CheckAuth judges how a request presents its credential, and not whether the credential is right. The
// specifications do not always say it, so this follows from the kinds of auth in the scope: they all
// send a token with the scheme Bearer or token. A token exchange takes a signed JWT, as Bearer only.
func CheckAuth(h http.Header, exchange bool) []Finding {
	fail := func(rule string) []Finding {
		return []Finding{{Kind: contract.ReqAuthShape, At: "header/authorization", Rule: rule}}
	}
	scheme, value := Authorization(h)
	switch {
	case len(h.Values("Authorization")) > 1:
		return fail("is there more than once")
	case scheme == "" && value == "":
		return fail("is missing")
	case scheme == "":
		return fail("has no scheme")
	case strings.Contains(h.Get("Authorization"), "\t"):
		return fail("has a tab in it")
	case scheme != "bearer" && (scheme != "token" || exchange):
		return fail("the scheme is not the vendor's")
	case value == "" || strings.ContainsAny(value, " \t"):
		return fail("has no single value")
	}
	if exchange {
		if _, err := jwt.Parse(value); err != nil {
			return fail(err.Error())
		}
	}
	return nil
}
