package openapi

import (
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
)

// tried is a codec whose things/get answers with a schema.
func tried(t *testing.T, schema string) *Codec {
	t.Helper()
	return newCodec(t, folder(t, `200: { description: ok, content: { application/json: { schema: { $ref: "#/components/schemas/thing" }`, `200: { description: ok, content: { application/json: { schema: { $ref: "#/components/schemas/tried" }`, "\n  schemas:\n", "\n  schemas:\n    tried: "+schema+"\n"))
}

const envelope = `{ type: object, required: [success], properties: { success: { type: boolean }, errors: { type: array, items: { type: object, properties: { code: { type: integer } } } },
      result: { type: array, items: { type: object, properties: { id: { type: string }, user: { type: object, properties: { mfa: { type: boolean }, email: { type: string } } }, tags: { type: object, additionalProperties: { type: object, properties: { x: { type: string } } } } } } } } }`

func TestFields(t *testing.T) {
	for _, tc := range []struct{ body, lacks string }{
		{`{"success": true, "errors": [], "result": [{"id": "a", "user": {"email": "x"}, "tags": {}}, {"user": null}]}`, "/errors/* /result/user/mfa"},
		{`{"success": true, "result": [{"id": "a", "user": {"email": "x"}}, {"user": {"mfa": false}}]}`, "/errors /result/tags"},
		{`{"success": true, "result": [{"user": null}]}`, "/errors /result/id /result/tags /result/user/*"},
		{`{"success": true}`, "/errors /result"},
		{`{"success": true, "errors": [], "result": []}`, "/errors/* /result/*"},
		{`not JSON`, ""},
	} {
		has, lacks := tried(t, envelope).Fields("things/get", &codec.Response{Status: 200, Body: []byte(tc.body)})
		if got := strings.Join(lacks, " "); got != tc.lacks {
			t.Errorf("%s:\n got %s\nwant %s", tc.body, got, tc.lacks)
		}
		if (len(has) == 0) != (tc.lacks == "") || slices.ContainsFunc(has, func(at string) bool { return slices.Contains(lacks, at) }) {
			t.Errorf("%s: it has %v", tc.body, has)
		}
	}
	c := tried(t, "{ oneOf: [{ type: object, required: [a], properties: { a: { type: string }, b: { type: string } } }, { type: object, required: [c], properties: { c: { type: string }, d: { type: string } } }] }")
	if _, lacks := c.Fields("things/get", &codec.Response{Status: 200, Body: []byte(`{"c": "x"}`)}); !slices.Equal(lacks, []string{"/d"}) {
		t.Errorf("a choice: it lacks %v", lacks)
	}
	for id, status := range map[string]int{"things/get": 404, "other": 200} {
		if has, lacks := c.Fields(id, &codec.Response{Status: status, Body: []byte(`{}`)}); has != nil || lacks != nil {
			t.Errorf("%s with %d: %v, %v", id, status, has, lacks)
		}
	}
	loop := tried(t, `{ type: object, properties: { name: { type: string }, parent: { $ref: "#/components/schemas/tried" } } }`)
	if _, lacks := loop.Fields("things/get", &codec.Response{Status: 200, Body: []byte(strings.Repeat(`{"parent":`, 200) + `{}` + strings.Repeat("}", 200))}); len(lacks) > deepest+1 {
		t.Errorf("a schema that holds itself: %d places", len(lacks))
	}
}

func TestPlaces(t *testing.T) {
	loop := `{ type: object, properties: { name: { type: string }, parent: { $ref: "#/components/schemas/tried" } } }`
	for _, tc := range []struct{ schema, names, want string }{
		{envelope, "user.mfa", "/result/user/mfa"}, {envelope, "mfa", "/result/user/mfa"}, {envelope, "result.id", "/result/id"}, {envelope, "code", "/errors/code"}, {envelope, "other", ""}, {envelope, "ser.mfa", ""},
		{loop, "name", "/name"}, {loop, "parent.parent.name", "/parent/parent/name"}, {loop, "gone", ""},
		{"{ type: array, items: { type: object, properties: { id: { type: string }, in: { type: object, properties: { id: { type: string } } } } } }", "id", "/id"},
	} {
		if got := strings.Join(tried(t, tc.schema).Places("things/get", strings.Split(tc.names, ".")), " "); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.names, got, tc.want)
		}
	}
	if got := tried(t, loop).Places("other", []string{"name"}); got != nil {
		t.Errorf("an operation that is not there: %v", got)
	}
}

func TestDeclaresField(t *testing.T) {
	c := tried(t, envelope)
	for at, want := range map[string]bool{"/success": true, "/result/user/mfa": true, "/result/user/mail": false, "/other": false, "/result/other": false, "/result/tags/any": true, "/errors/code": true} {
		if got := c.DeclaresField("things/get", 200, at); got != want {
			t.Errorf("%s: %v", at, got)
		}
	}
	for schema, want := range map[string]bool{"{ type: object }": true, "{ type: object, additionalProperties: true, properties: { a: { type: string } } }": true, "{ type: object, properties: { a: { type: string } } }": false} {
		if got := tried(t, schema).DeclaresField("things/get", 200, "/b"); got != want {
			t.Errorf("%s: %v", schema, got)
		}
	}
}

// JSON has many names, and a specification can have its good answer under default.
func TestAnswersOfEveryJSONType(t *testing.T) {
	const thing = `200: { description: ok, content: { application/json: { schema: { $ref: "#/components/schemas/thing" }`
	const schema = `{ type: object, properties: { id: { type: string }, mfa: { type: boolean } } }`
	for _, of := range []string{
		`200: { description: ok, content: { application/json: { schema: `, `200: { description: ok, content: { application/scim+json: { schema: `, `200: { description: ok, content: { text/html: {}, "application/vnd.api+json; v=1": { schema: `,
		`2XX: { description: ok, content: { application/json: { schema: `, `default: { description: ok, content: { application/hal+json: { schema: `,
	} {
		c := newCodec(t, folder(t, thing, of+schema))
		if _, lacks := c.Fields("things/get", &codec.Response{Status: 200, Body: []byte(`{"id": "a"}`)}); !slices.Equal(lacks, []string{"/mfa"}) {
			t.Errorf("%s: it lacks %v", of, lacks)
		}
		if got := c.Places("things/get", []string{"mfa"}); !slices.Equal(got, []string{"/mfa"}) || c.DeclaresField("things/get", 200, "/other") {
			t.Errorf("%s: mfa is at %v", of, got)
		}
		if _, _, ok := c.Example("things/get"); !ok && !strings.HasPrefix(of, "2XX") && !strings.HasPrefix(of, "default") {
			t.Errorf("%s: there is no example", of)
		}
	}
	// Beside a good answer, default is the form of the errors.
	c := newCodec(t, folder(t, thing, `default: { description: no, content: { application/json: { schema: { type: object, properties: { mfa: { type: string } } } } } }
        `+thing))
	if got := c.Places("things/get", []string{"mfa"}); got != nil {
		t.Errorf("an error has a field of the answer: %v", got)
	}
	for _, nothing := range []string{"{ type: object }", "{}", "{ type: array, items: { type: string } }"} {
		if has, lacks := tried(t, nothing).Fields("things/get", &codec.Response{Status: 200, Body: []byte(`{"id": "a"}`)}); has != nil || lacks != nil {
			t.Errorf("%s declares no field: %v, %v", nothing, has, lacks)
		}
	}
}
