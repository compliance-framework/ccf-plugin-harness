package report

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/compliance-framework/ccf-plugin-harness/internal/jwt"
	"github.com/compliance-framework/ccf-plugin-harness/internal/secret"
)

const maxBody = 64 << 10

// kitShapes are a token of the kit, and the address of its client with a key.
var kitShapes = regexp.MustCompile(`emu_[A-Za-z0-9_]+|emu-[a-z0-9]{8}(?:@|%40)example\.iam\.gserviceaccount\.com`)

// Mask takes out of a text what has the shape of a credential: the emulator's, a well-known vendor's, or a JWT, whoever
// signed it, and all base64 that has one in it. A name with two dots is no JWT, whatever its letters: a report has to name
// the call that the plan lacks.
func Mask(text string) string {
	text = secret.MaskInside(jwt.Replace(text, secret.Redacted), hasOne)
	if strings.Contains(text, "emu") {
		text = kitShapes.ReplaceAllString(text, secret.Redacted)
	}
	return secret.Mask(text)
}

func hasOne(text string) bool {
	return secret.Anywhere(text) || len(jwt.Found(text)) > 0 || strings.Contains(text, "emu") && kitShapes.MatchString(text)
}

// path does so for an escaped path. A credential in it can be escaped in a way of its own.
func path(escaped string) string {
	if plain, err := url.PathUnescape(escaped); err == nil {
		if clean := Mask(plain); clean != plain {
			return clean
		}
	}
	return Mask(escaped)
}

// credentials are the places that hold one for certain. Nothing is guessed from a name.
type credentials struct {
	headers map[string]bool // canonical
	params  map[string]bool // of the query
	fields  bool            // a token address gets or gives this: it is hidden but for what is in tokenOpen
	unknown bool            // no operation has the call: it can be meant for a token address, and miss it
}

// tokenOpen are the parts of a token request and of its answer that are none. All others stay hidden, and so does a name
// that is not in RFC 6749: a secret that a client forgets to encode falls apart into names and values.
var (
	tokenOpen  = []string{"grant_type", "scope", "audience", "token_type", "expires_in", "expires_at", "error"}
	tokenNames = append([]string{"client_id", "client_secret", "client_assertion", "client_assertion_type", "assertion", "refresh_token", "code", "username", "password",
		"redirect_uri", "access_token", "id_token", "token", "error_description", "error_uri", "permissions", "repository_selection"}, tokenOpen...)
	// tokenSigns are the names that tell a token request that went to a wrong address.
	tokenSigns = []string{"client_secret", "client_assertion", "refresh_token"}
)

func tokenName(name string) string {
	if slices.Contains(tokenNames, name) {
		return name
	}
	return secret.Redacted
}

// astray tells whether a text has a part of a token request in it.
func astray(text string) bool {
	plain, _ := url.QueryUnescape(text) // empty when it cannot be read
	return slices.ContainsFunc(tokenSigns, func(name string) bool { return strings.Contains(text, name) || strings.Contains(plain, name) })
}

func (c credentials) query(raw string) map[string][]string {
	query, _ := url.ParseQuery(raw) // what cannot be read is a finding, and not written
	out := map[string][]string{}
	hidden := c.unknown && astray(raw)
	for name, values := range query {
		if c.fields || hidden {
			out[tokenName(name)] = masked(values, !slices.Contains(tokenOpen, name))
			continue
		}
		out[Mask(name)] = masked(values, c.params[name])
	}
	return out
}

func (c credentials) header(h http.Header) map[string][]string {
	out := map[string][]string{}
	for name, values := range h {
		out[strings.ToLower(Mask(name))] = masked(readable(name, values), c.headers[http.CanonicalHeaderKey(name)])
	}
	return out
}

func masked(values []string, hidden bool) []string {
	if hidden {
		return []string{secret.Redacted}
	}
	out := make([]string, len(values))
	for i, v := range values {
		out[i] = Mask(v)
	}
	return out
}

func (c credentials) value(v any) any {
	switch v := v.(type) {
	case string:
		return Mask(v)
	case []any:
		out := make([]any, len(v))
		for i, e := range v {
			out[i] = c.value(e)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(v))
		for name, e := range v {
			switch {
			case !c.fields:
				out[Mask(name)] = c.value(e)
			case slices.Contains(tokenOpen, name):
				out[name] = c.value(e)
			default:
				out[tokenName(name)] = secret.Redacted
			}
		}
		return out
	}
	return v
}

// body gives the JSON of a body, or its text. A long one becomes the start of its text.
func (c credentials) body(data []byte) (v any, truncated bool) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, false
	}
	if c.unknown && astray(string(data)) {
		return secret.Redacted, false
	}
	var text []byte
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if dec.Decode(&v) == nil && !dec.More() {
		if _, isObject := v.(map[string]any); c.fields && !isObject {
			return secret.Redacted, false
		}
		v = c.value(v)
		var err error
		if text, err = json.Marshal(v); err != nil {
			return nil, false
		}
	} else {
		plain := string(data)
		if c.fields { // it is a form, or nobody knows what stands where in it
			form, err := url.ParseQuery(plain)
			if err != nil {
				return secret.Redacted, false
			}
			shown := url.Values{}
			for name, values := range form {
				name, hidden := tokenName(name), !slices.Contains(tokenOpen, name)
				shown[name] = append(shown[name], masked(values, hidden)...)
			}
			plain = shown.Encode()
		}
		plain = Mask(strings.ToValidUTF8(plain, "\uFFFD"))
		v, text = plain, []byte(plain)
	}
	if len(text) <= maxBody {
		return v, false
	}
	text = text[:maxBody]
	for !utf8.Valid(text) {
		text = text[:len(text)-1]
	}
	return string(text), true
}
