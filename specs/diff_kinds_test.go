package specs

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"
)

// inPlace puts a schema into a body, an answer or a parameter of the operation a.
func inPlace(place, schema string) []byte {
	const head = "openapi: 3.0.3\ninfo: { title: t, version: \"1\" }\ncomponents:\n  securitySchemes: { key: { type: apiKey, in: header, name: K }, oauth: { type: oauth2 } }\n  schemas: { int: { type: integer }, text: { type: string } }\npaths: { /a: { get: { operationId: a, "
	content := "content: { application/json: { schema: " + schema + " } }"
	switch place {
	case "body":
		return []byte(head + "requestBody: { " + content + " }, responses: { 200: { description: ok } } } } }")
	case "answer":
		return []byte(head + "responses: { 200: { description: ok, " + content + " } } } } }")
	case "parameter":
		return []byte(head + "parameters: [{ name: p, in: query, schema: " + schema + " }], responses: { 200: { description: ok } } } } }")
	}
	return []byte(head + place + ": " + schema + ", responses: { 200: { description: ok } } } } }")
}

func diffOf(t *testing.T, before, after []byte) (changed, breaking bool) {
	t.Helper()
	d, err := Diff(Version{Data: before}, Version{Data: after}, scoped("a"))
	if err != nil {
		t.Fatalf("%v\n%s\n%s", err, before, after)
	}
	for _, c := range d.Scoped {
		breaking = breaking || c.Breaking
	}
	return d.Changed, breaking
}

// Each kind of change, there and back. In an answer every one of them breaks a reader but a new field.
func TestKindsOfChangeInBothDirections(t *testing.T) {
	for _, tc := range []struct {
		what, one, other string
		there, back      bool // whether it breaks who sends such a value
	}{
		{"another type", "{ type: string }", "{ type: boolean }", true, true},
		{"a wider type", "{ type: integer }", "{ type: number }", false, true},
		{"no type", "{ type: integer }", "{}", false, true},
		{"null", "{ type: string }", "{ type: string, nullable: true }", false, true},
		{"a value of an enum", "{ type: string, enum: [a] }", "{ type: string, enum: [a, b] }", false, true},
		{"an enum", "{ type: string, enum: [a] }", "{ type: string }", false, true},
		{"a format", "{ type: string, format: date }", "{ type: string }", false, true},
		{"another format", "{ type: string, format: date }", "{ type: string, format: uuid }", true, true},
		{"a pattern", "{ type: string, pattern: a }", "{ type: string }", false, true},
		{"another pattern", "{ type: string, pattern: a }", "{ type: string, pattern: b }", true, true},
		{"a maximum", "{ type: integer, maximum: 5 }", "{ type: integer, maximum: 6 }", false, true},
		{"a minimum", "{ type: integer, minimum: 5 }", "{ type: integer, minimum: 4 }", false, true},
		{"an exclusive maximum", "{ type: integer, maximum: 5, exclusiveMaximum: true }", "{ type: integer, maximum: 5 }", false, true},
		{"a length", "{ type: string, maxLength: 5 }", "{ type: string, maxLength: 6 }", false, true},
		{"a default", "{ type: integer, default: 5 }", "{ type: integer, default: 6 }", true, true},
		{"what a list holds", "{ type: array, items: { type: integer } }", "{ type: array, items: { type: number } }", false, true},
		{"what a list holds, named", "{ type: array, items: { type: integer } }", "{ type: array }", false, true},
		{"a field's type", "{ type: object, properties: { f: { type: integer } } }", "{ type: object, properties: { f: { type: number } } }", false, true},
		{"a required field", "{ type: object, required: [f], properties: { f: { type: integer } } }", "{ type: object, properties: { f: { type: integer } } }", false, true},
		{"a required field without a schema", "{ type: object, required: [f] }", "{ type: object }", false, true},
		{"other fields", "{ type: object, additionalProperties: false }", "{ type: object }", false, true},
		{"what other fields hold", "{ type: object, additionalProperties: { type: integer } }", "{ type: object, additionalProperties: { type: number } }", false, true},
		{"a branch of an anyOf", "{ anyOf: [{ type: string }] }", "{ anyOf: [{ type: string }, { type: integer }] }", false, true},
		{"a branch of a oneOf", "{ oneOf: [{ type: string }] }", "{ oneOf: [{ type: string }, { type: integer }] }", false, true},
		{"a branch that overlaps", "{ oneOf: [{ type: string }] }", "{ oneOf: [{ type: string }, { type: string, maxLength: 3 }] }", true, false},
		{"a branch that is wider", "{ anyOf: [{ type: string }, { type: integer }] }", "{ anyOf: [{ type: string }, { type: number }] }", false, true},
		{"a branch that is wider and overlaps", "{ oneOf: [{ type: string, enum: [a] }, { type: string, enum: [b] }] }", "{ oneOf: [{ type: string, enum: [a] }, { type: string, enum: [b, a] }] }", true, true},
		{"a choice", "{ type: string }", "{ anyOf: [{ type: string }, { type: integer }] }", false, true},
		{"what is not taken", "{ type: string, not: { enum: [a, b] } }", "{ type: string, not: { enum: [a] } }", true, true}, // the one is harmless, and nobody can tell
		{"an unknown keyword", "{ type: string, someday: 1 }", "{ type: string }", true, true},
	} {
		for _, place := range []string{"body", "parameter", "answer"} {
			for _, turn := range []struct {
				before, after string
				breaks        bool
			}{{tc.one, tc.other, tc.there}, {tc.other, tc.one, tc.back}} {
				if changed, breaking := diffOf(t, inPlace(place, turn.before), inPlace(place, turn.after)); !changed || breaking != (turn.breaks || place == "answer") {
					t.Errorf("%s in the %s, %s to %s: changed %v, breaking %v", tc.what, place, turn.before, turn.after, changed, breaking)
				}
			}
		}
	}
	for _, tc := range []struct {
		place, one, other string
		there, back       bool
	}{
		{"body", "{ type: object }", "{ type: object, properties: { f: { type: string } } }", false, true},
		{"answer", "{ type: object }", "{ type: object, properties: { f: { type: string } } }", false, true},
		{"body", "{ type: object, additionalProperties: { type: string } }", "{ type: object, properties: { f: { type: integer } }, additionalProperties: { type: string } }", true, true},
		{"answer", "{ type: object, additionalProperties: { type: string } }", "{ type: object, properties: { f: { type: integer } }, additionalProperties: { type: string } }", true, true},
		{"answer", "{ type: object, additionalProperties: { type: string } }", "{ type: object, properties: { f: { type: string } }, additionalProperties: { type: string } }", false, true},
		{"security", "[]", "[{ key: [] }]", true, false},
		{"security", "[{ key: [] }]", "[{ key: [] }, { oauth: [] }]", false, true},
		{"security", "[{ oauth: [a] }]", "[{ oauth: [a, b] }]", true, false},
		{"security", "[{ key: [] }]", "[{ key: [], oauth: [] }]", true, false},
	} {
		if changed, breaking := diffOf(t, inPlace(tc.place, tc.one), inPlace(tc.place, tc.other)); !changed || breaking != tc.there {
			t.Errorf("%s, %s to %s: changed %v, breaking %v", tc.place, tc.one, tc.other, changed, breaking)
		}
		if changed, breaking := diffOf(t, inPlace(tc.place, tc.other), inPlace(tc.place, tc.one)); !changed || breaking != tc.back {
			t.Errorf("%s, %s to %s: changed %v, breaking %v", tc.place, tc.other, tc.one, changed, breaking)
		}
	}
	if changed, _ := diffOf(t, inPlace("security", "[{ oauth: [a, b] }]"), inPlace("security", "[{ oauth: [b, a] }]")); changed {
		t.Error("the order of scopes is a change")
	}
}

// tangle makes schemas that refer to each other, and themselves, in ways that nobody would write.
func tangle(r *rand.Rand, n int) []string {
	var schema func(depth int) string
	schema = func(depth int) string {
		kind := r.IntN(10)
		if depth > 3 {
			kind = r.IntN(4)
		}
		some := func() string {
			list := make([]string, 1+r.IntN(3))
			for i := range list {
				list[i] = schema(depth + 1)
			}
			return strings.Join(list, ", ")
		}
		switch kind {
		case 0, 1:
			return fmt.Sprintf(`{ $ref: "#/components/schemas/S%d" }`, r.IntN(n))
		case 2:
			return fmt.Sprintf("{ type: %s }", []string{"string", "integer", "number"}[r.IntN(3)])
		case 3:
			return fmt.Sprintf("{ type: integer, maximum: %d, nullable: %v }", r.IntN(3), r.IntN(2) == 0)
		case 4:
			return "{ oneOf: [" + some() + "] }"
		case 5:
			return "{ anyOf: [" + some() + "] }"
		case 6:
			return "{ allOf: [" + some() + "] }"
		case 7:
			return "{ type: array, items: " + schema(depth+1) + " }"
		}
		return fmt.Sprintf("{ type: object, required: [f%d], properties: { f0: %s, f1: %s }, additionalProperties: %s }", r.IntN(3), schema(depth+1), schema(depth+1), []string{"true", "false", schema(depth + 1)}[r.IntN(3)])
	}
	out := make([]string, n)
	for i := range out {
		out[i] = schema(0)
	}
	return out
}

func tangled(schemas []string) []byte {
	var b strings.Builder
	b.WriteString("openapi: 3.0.3\ninfo: { title: t, version: \"1\" }\npaths: { /a: { get: { operationId: a, requestBody: { content: { application/json: { schema: { $ref: \"#/components/schemas/S0\" } } } }, responses: { 200: { description: ok, content: { application/json: { schema: { $ref: \"#/components/schemas/S0\" } } } } } } } }\ncomponents:\n  schemas:\n")
	for i, s := range schemas {
		fmt.Fprintf(&b, "    S%d: %s\n", i, s)
	}
	return []byte(b.String())
}

// Whatever the schemas are: a comparison ends, a document does not differ from itself, and a change that is
// seen one way is seen the other way too.
func FuzzDiff(f *testing.F) {
	for seed := range uint64(300) {
		f.Add(seed, uint8(seed%9))
	}
	f.Fuzz(func(t *testing.T, seed uint64, size uint8) {
		r := rand.New(rand.NewPCG(seed, 1))
		before := tangle(r, 1+int(size%12))
		after := append([]string{}, before...)
		after[r.IntN(len(after))] = tangle(r, len(after))[0]
		one, other := tangled(before), tangled(after)
		done := make(chan struct{})
		go func() {
			defer close(done)
			if d, err := Diff(Version{Data: one}, Version{Data: one}, scoped("a")); err != nil || d.Changed {
				t.Errorf("differs from itself: %+v, %v\n%s", d, err, one)
			}
			there, err := Diff(Version{Data: one}, Version{Data: other}, scoped("a"))
			back, err2 := Diff(Version{Data: other}, Version{Data: one}, scoped("a"))
			if err != nil || err2 != nil || there.Changed != back.Changed {
				t.Errorf("there and back do not agree: %+v, %+v, %v, %v\n%s\n%s", there, back, err, err2, one, other)
			}
		}()
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			t.Fatalf("does not end\n%s\n%s", one, other)
		}
	})
}

// Rings of choices have more ways through them than can be tried.
func TestDiffOfRingsOfChoices(t *testing.T) {
	for name, form := range map[string]string{
		"oneOf": `{ type: object, properties: { f: { oneOf: [{ $ref: "#/components/schemas/S%d" }, { $ref: "#/components/schemas/S%d" }] } } }`,
		"anyOf": `{ type: object, properties: { f: { anyOf: [{ type: string }, { $ref: "#/components/schemas/S%d" }, { $ref: "#/components/schemas/S%d" }] } } }`,
	} {
		const n = 40
		ring := make([]string, n)
		for i := range ring {
			ring[i] = fmt.Sprintf(form, (i+1)%n, (i+2)%n)
		}
		before := tangled(ring)
		ring[n-1] = "{ type: integer }"
		after, done := tangled(ring), make(chan struct{})
		go func() {
			defer close(done)
			if d, err := Diff(Version{Data: before}, Version{Data: after}, scoped("a")); err != nil || len(d.Scoped) == 0 || len(d.Scoped) > 4*n {
				t.Errorf("%s: %v, %+v", name, err, d)
			}
		}()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: it does not end", name)
		}
	}
}
