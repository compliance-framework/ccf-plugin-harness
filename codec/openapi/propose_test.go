package openapi

import (
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu"
)

// Whatever the vendor's example has, the proposal fits the schema by the codec's own check.
func TestExamplesOfTheReference(t *testing.T) {
	f, err := contract.Open(refemu.Contract)
	if err != nil {
		t.Fatal(err)
	}
	c := newCodec(t, f)
	for op, schema := range map[string]string{
		"orgs/get": "#/components/schemas/organization-full", "orgs/list-members": "#/components/schemas/simple-user", "teams/list": "#/components/schemas/team",
	} {
		object, repairs, ok := c.Example(op)
		if !ok || len(object) < 5 {
			t.Errorf("%s: no example, %v", op, object)
			continue
		}
		if got := c.CheckObject(schema, object, nil); len(got) != 0 {
			t.Errorf("%s: %v after %q", op, got, repairs)
		}
	}
	if _, _, ok := c.Example("orgs/none"); ok {
		t.Error("an operation that is not there has an example")
	}
}

func TestExampleIsRepaired(t *testing.T) {
	const thing = `"#/components/schemas/thing" } } } }
        404`
	good := `"#/components/schemas/thing" }, example: { name: a, kind: b, owner: { login: x } } } } }
        404`
	bad := `"#/components/schemas/thing" }, example: { kind: c, id: x, other: 1, owner: { email: none, login: x }, labels: { l: { login: 3 } } } } } }
        404`
	c := newCodec(t, folder(t, thing, good))
	if object, repairs, ok := c.Example("things/get"); !ok || len(repairs) != 0 || object["name"] != "a" || object["kind"] != "b" {
		t.Errorf("a good example: %v with %q", object, repairs)
	}
	c = newCodec(t, folder(t, thing, bad))
	object, repairs, ok := c.Example("things/get")
	if got := c.CheckObject("#/components/schemas/thing", object, nil); !ok || len(got) != 0 {
		t.Errorf("a bad example gives %v: %v", object, got)
	}
	want := []string{
		"/id: was no value of its schema", "/kind: was no value of its schema", "/labels/l/login: was no value of its schema", "/other: is not in the schema, so it is left out",
		"/owner/email: was no value of its schema", "/name: is required and was missing",
	}
	if !slices.Equal(repairs, want) {
		t.Errorf("got %q\nwant %q", repairs, want)
	}
	c = newCodec(t, folder(t, thing, strings.Replace(good, "name: a", "name: a, id: 9007199254740993", 1)))
	if _, repairs, ok := c.Example("things/get"); !ok || !slices.Equal(repairs, []string{"/id: is a number whose last digits are lost here: take it from the specification"}) {
		t.Errorf("a large number: %q", repairs)
	}
	// A pattern is not guessed at, and that is said.
	c = newCodec(t, folder(t, "required: [name], properties: { name: { type: string }", `required: [name], properties: { name: { type: string, pattern: "^[0-9]{3}$" }`))
	if object, repairs, ok := c.Example("things/get"); !ok || !slices.ContainsFunc(repairs, func(r string) bool { return strings.HasPrefix(r, "/name: has to be written by hand") }) {
		t.Errorf("a pattern: %v with %q", object, repairs)
	}
	c = newCodec(t, folder(t))
	if object, repairs, ok := c.Example("things/list"); !ok || object["name"] == nil || !slices.Contains(repairs, "the whole object: the specification has no example") {
		t.Errorf("without an example: %v with %q", object, repairs)
	}
	if _, _, ok := c.Example("things/delete"); ok {
		t.Error("an operation without an answer has an example")
	}
}

// Some specifications have the example of an object as a text with JSON in it.
func TestExampleInAText(t *testing.T) {
	const thing = `"#/components/schemas/thing" } } } }
        404`
	c := newCodec(t, folder(t, thing, `"#/components/schemas/thing" }, example: "{\"name\": \"a\", \"kind\": \"b\", \"owner\": {\"login\": \"x\"}}" } } }
        404`))
	if object, repairs, ok := c.Example("things/get"); !ok || len(repairs) != 0 || object["name"] != "a" {
		t.Errorf("got %v with %q", object, repairs)
	}
	c = newCodec(t, folder(t, thing, `"#/components/schemas/thing" }, example: "no JSON" } } }
        404`))
	if _, repairs, ok := c.Example("things/get"); !ok || !slices.Contains(repairs, "the whole object: was no value of its schema") && len(repairs) == 0 {
		t.Errorf("a text that is none: %q, %v", repairs, ok)
	}
}
