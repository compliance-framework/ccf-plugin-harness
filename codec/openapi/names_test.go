package openapi

import (
	"maps"
	"slices"
	"strings"
	"testing"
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
