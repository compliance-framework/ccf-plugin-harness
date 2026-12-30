package openapi

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

func TestNames(t *testing.T) {
	answer := `200: { description: ok, content: { application/json: { schema: { $ref: "#/components/schemas/thing" }`
	c := newCodec(t, folder(t, answer, strings.Replace(answer, "schemas/thing", "schemas/tried", 1), "\n  schemas:\n", `
  schemas:
    tried: { type: object, properties: { a: { type: array, items: { type: object, properties: { b: { type: string } } } }, up: { $ref: "#/components/schemas/tried" } },
      additionalProperties: { type: object, properties: { c: { type: string } } }, allOf: [{ properties: { d: { type: string } } }], oneOf: [{ properties: { e: { type: string } } }], anyOf: [{ properties: { f: { type: string } } }] }
`))
	of := func(id string, status int) string {
		return strings.Join(slices.Sorted(maps.Keys(c.Names(id, status))), " ")
	}
	if got := of("things/get", 200); got != "a b c d e f up" {
		t.Errorf("an answer: %q", got)
	}
	if got := of("things/create", 0); !strings.Contains(got, "name") || !strings.Contains(got, "labels") {
		t.Errorf("a request: %q", got)
	}
	if got := of("things/get", 418); !strings.Contains(got, "message") || strings.Contains(got, "up") {
		t.Errorf("an error: %q", got)
	}
	if got := of("things/get", 0) + of("other", 200) + of("other", 0); got != "" {
		t.Errorf("no body, and no operation: %q", got)
	}
}

// RFC 6749 names the parameters of a request for a token, whatever the specification says of its body.
func TestNamesOfATokenRequest(t *testing.T) {
	f := folder(t, "{ token: {", "{ access_token: {")
	f.Scope.Requests.TokenExchange = map[string]string{contract.AuthOAuth2: "tokens/create"}
	if got := newCodec(t, f).Names("tokens/create", 0); !got["client_secret"] || !got["grant_type"] {
		t.Errorf("got %v", got)
	}
}
