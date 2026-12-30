package specs

import (
	"strings"
	"testing"
)

func TestTheWordBeforeAToken(t *testing.T) {
	for name, tc := range map[string]struct{ scheme, want string }{
		"Bearer":                      {"type: http, scheme: bearer", ""},
		"Basic":                       {"type: http, scheme: Basic", ""},
		"another scheme":              {"type: http, scheme: Token", "Token"},
		"a header in an example":      {"type: http, scheme: bearer, description: 'Send `Authorization: Token abc` with it'", "Token"},
		"the header in quotes":        {"type: apiKey, in: header, name: Authorization, description: '\"Authorization\": \"SSWS abc\"'", "SSWS"},
		"Bearer in an example":        {"type: http, scheme: bearer, description: 'Send Authorization: Bearer abc'", ""},
		"a text without an example":   {"type: http, scheme: bearer, description: 'The Token of the authorization'", ""},
		"another scheme wins":         {"type: http, scheme: Hawk, description: 'Authorization: Token abc'", "Hawk"},
		"a scheme that is not in use": {"type: http, scheme: bearer }, other: { type: http, scheme: Token", ""},
	} {
		text := strings.Replace(errorsLike("{ type: object }", "  securitySchemes: { key: { "+tc.scheme+" } }\n"), "paths:", "security: [{ key: [] }]\npaths:", 1)
		p, err := Propose([]byte(text), scoped("a"))
		if err != nil || p.TokenWord != tc.want {
			t.Errorf("%s: got %+v with %v, want the word %q", name, p, err, tc.want)
		}
	}
}
