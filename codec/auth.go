package codec

import (
	"encoding/base64"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/jwt"
	"github.com/compliance-framework/ccf-plugin-harness/internal/sigv4"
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

// WordBeforeKey is the rule of a key in Authorization with something before it, where harness.yaml has nothing there.
const WordBeforeKey = "has a word before the key, and harness.yaml says that nothing stands there"

// HasWord tells whether something stands in Authorization before what would be a key, where harness.yaml has nothing there.
// It can be a token too, when the plan has a kind for one: only who knows the key can tell then.
func HasWord(h http.Header, s contract.SignIn) bool {
	return s.KeyAlone && len(strings.Fields(h.Get(authorization))) > 1
}

// AuthHeaders lists the headers in which the clients of a vendor carry a credential, and the parameters as WithParams
// names them. Authorization is always one:
// nothing else belongs there.
func AuthHeaders(s contract.SignIn) []string {
	out := append(slices.Clone(s.KeyPlaces()), authorization)
	if s.Has(contract.AuthSigV4) {
		out = append(out, sigv4.TokenHeader)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Key takes the key out of a header. before is what the vendor wants in front of it. Where the key is in
// Authorization and nobody says what comes before it, that can be any word, as in SSWS abc or Token token=abc.
func Key(h http.Header, name, before string) (key string, ok bool) {
	line := strings.TrimSpace(h.Get(name))
	if n := len(before); n > 0 {
		// A scheme is the same in any letters: RFC 9110, 11.1.
		if ok = len(line) >= n && (line[:n] == before || name == authorization && strings.EqualFold(line[:n], before)); ok {
			line = line[n:]
		}
		return line, ok
	}
	if name == authorization {
		if _, value := Authorization(h); value != "" {
			line = strings.Trim(strings.TrimPrefix(value, "token="), `"`)
		}
	}
	return line, true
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
// words, and in Authorization the value of its scheme. Of Basic it is the user and the password where the vendor has
// them. Elsewhere it is the password, or the user when there is none or it is x-oauth-basic: then that is a token.
func Presented(s contract.SignIn, header, line string) []string {
	h := http.Header{header: {line}}
	if before, isKey := s.Keys[header]; isKey {
		if key, ok := Key(h, header, before); ok && (before != "" || header == authorization) {
			return strings.Fields(key)
		}
	}
	if header != authorization {
		return strings.Fields(line)
	}
	scheme, value := Authorization(h)
	user, password, ok := basic(scheme, value)
	switch {
	case scheme == sigv4.Scheme && s.Has(contract.AuthSigV4): // the rest is what the secret made of the request
		return []string{sigv4.KeyID(value)}
	case !ok:
		return strings.Fields(value)
	case s.Has(contract.AuthBasic):
		out := []string{user}
		if !s.Basic.IsSigned() && (s.Basic.KeyAs == "" || password != s.Basic.Password) { // or else it is no credential
			out = append(out, password)
		}
		return slices.DeleteFunc(out, func(part string) bool { return part == "" })
	case password == "" || password == "x-oauth-basic":
		return []string{user}
	}
	return []string{password}
}

// CheckAuth judges how a request to an operation presents its credential, and not whether the credential is right.
// The specifications do not always say it, so this follows from the kinds of auth in the scope too. A token exchange
// takes a signed JWT, as Bearer only. h comes from WithParams.
func CheckAuth(h http.Header, s contract.SignIn, op string, exchange bool) []Finding {
	if exchange {
		return checkToken(h, true)
	}
	var out []Finding
	nearest := -1
	for _, way := range Ways(h, s, op) {
		findings, present := checkKeys(h, s, way.Keys)
		scheme, value := Authorization(h)
		if way.Token {
			findings = append(findings, checkToken(h, false)...)
			if s.JWT != nil {
				findings = append(findings, checkJWT(h, s)...)
			}
		}
		if way.Basic {
			findings = append(findings, checkBasic(h, s.Basic.IsSigned())...)
		}
		if way.Signed {
			findings = append(findings, CheckSignature(h)...)
		}
		if len(findings) == 0 {
			return nil
		}
		if there := scheme+value != ""; way.Token && there && scheme != "basic" || way.Basic && there && scheme == "basic" {
			present++
		}
		if present > nearest {
			out, nearest = findings, present
		}
	}
	return out
}

// Ways lists the ways to sign in to an operation that a request can mean. Whoever sends a key means one with that key.
// Authorization can have a token too, so there it is one only with what harness.yaml has before the key, or without any
// word when it has nothing.
func Ways(h http.Header, s contract.SignIn, op string) []contract.Way {
	ways := s.Ways(op)
	means := slices.DeleteFunc(slices.Clone(ways), func(way contract.Way) bool {
		return !slices.ContainsFunc(way.Keys, func(name string) bool {
			_, begins := Key(h, name, s.Keys[name])
			return len(h.Values(name)) > 0 && (name != authorization || begins && (s.Keys[name] != "" || len(strings.Fields(h.Get(name))) < 2))
		})
	})
	if len(means) > 0 {
		return means
	}
	return ways
}

// WithParams gives the headers of a request with the keys of its query among them, under the names that SignIn has for
// them. Everything that is asked of a key in a header is asked of these too then.
func WithParams(h http.Header, rawQuery string, s contract.SignIn) http.Header {
	var query url.Values
	out := h
	for _, name := range s.KeyPlaces() {
		param, inQuery := contract.KeyParam(name)
		if !inQuery {
			continue
		}
		if query == nil {
			query = Query(rawQuery)
			if out = maps.Clone(h); out == nil {
				out = http.Header{}
			}
		}
		if values := query[param]; values != nil {
			out[name] = values
		}
	}
	return out
}

// Query reads a query, also the parts of it that are not escaped as they should be: a credential in one is one too.
func Query(raw string) url.Values {
	plain := func(s string) string {
		if out, err := url.QueryUnescape(s); err == nil {
			return out
		}
		return s
	}
	out := url.Values{}
	for part := range strings.FieldsFuncSeq(raw, func(c rune) bool { return c == '&' || c == ';' }) {
		name, value, _ := strings.Cut(part, "=")
		out.Add(plain(name), plain(value))
	}
	return out
}

// At is the place of a header, or of a key in the query, as a finding has it.
func At(name string) string {
	if param, inQuery := contract.KeyParam(name); inQuery {
		return "query/" + param
	}
	return "header/" + strings.ToLower(name)
}

// TakesParam tells whether an operation can have a key in a parameter of the query.
func TakesParam(s contract.SignIn, op, param string) bool {
	return s.TakesParam(op, param)
}

func fail(header, rule string) []Finding {
	return []Finding{{Kind: contract.ReqAuthShape, At: At(header), Rule: rule}}
}

const noSuchScheme = "has a scheme that none of the plan's kinds of auth has"

func checkToken(h http.Header, exchange bool) []Finding {
	scheme, value := Authorization(h)
	switch {
	case len(h.Values(authorization)) > 1:
		return fail(authorization, "is there more than once")
	case scheme == "" && value == "":
		return fail(authorization, "is missing")
	case scheme == "":
		return fail(authorization, "has no scheme")
	case strings.Contains(h.Get(authorization), "\t"):
		return fail(authorization, "has a tab in it")
	case scheme != "bearer" && (scheme != "token" || exchange):
		return fail(authorization, noSuchScheme)
	case value == "" || strings.ContainsAny(value, " \t"):
		return fail(authorization, "has no single value")
	}
	if exchange {
		if _, err := jwt.Parse(value); err != nil {
			return fail(authorization, err.Error())
		}
	}
	return nil
}

// CheckSignature judges the form of a signature of AWS. Whether the client's key made it only the emulator can tell.
func CheckSignature(h http.Header) []Finding {
	if _, err := sigv4.Parse(h); err != nil {
		return fail(authorization, err.Error())
	}
	return nil
}

func checkBasic(h http.Header, signed bool) []Finding {
	scheme, value := Authorization(h)
	user, password, ok := basic(scheme, value)
	switch {
	case len(h.Values(authorization)) > 1:
		return fail(authorization, "is there more than once")
	case scheme == "" && value == "":
		return fail(authorization, "is missing")
	case scheme != "basic":
		return fail(authorization, noSuchScheme)
	case !ok:
		return fail(authorization, "is not Basic with base64")
	case user+password == "":
		return fail(authorization, "has neither a user nor a password")
	case signed && password == "":
		return fail(authorization, "has no signature")
	}
	return nil
}

// checkKeys wants every one of the keys, and tells how many are present.
func checkKeys(h http.Header, s contract.SignIn, names []string) (findings []Finding, present int) {
	for _, name := range names {
		key, begins := Key(h, name, s.Keys[name])
		switch lines := h.Values(name); {
		case len(lines) == 0:
			findings = append(findings, fail(name, "is missing")...)
			continue
		case len(lines) > 1:
			findings = append(findings, fail(name, "is there more than once")...)
		case name == authorization && HasWord(h, s):
			findings = append(findings, fail(name, WordBeforeKey)...)
		case !begins:
			findings = append(findings, fail(name, "does not begin as harness.yaml says")...)
		case key == "" || strings.ContainsAny(key, " \t"):
			findings = append(findings, fail(name, "has no single value")...)
		}
		present++
	}
	return findings, present
}
