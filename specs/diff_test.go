package specs

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

const older = `
openapi: 3.0.3
info: { title: t, version: "1" }
paths:
  /things:
    parameters: [{ $ref: "#/components/parameters/page" }]
    get:
      operationId: things/list
      summary: List things
      description: Old words
      parameters: [{ name: state, in: query, description: x, schema: { type: string, enum: [open, closed] } }]
      responses:
        200:
          description: ok
          headers: { Link: { schema: { type: string } } }
          content: { application/json: { schema: { type: array, items: { $ref: "#/components/schemas/thing" } }, example: [1] } }
        404: { description: none }
    post:
      operationId: things/create
      requestBody: { required: true, content: { application/json: { schema: { type: object, required: [name], properties: { name: { type: string }, note: { type: string } } } } } }
      responses: { 201: { description: ok } }
  /gone: { get: { operationId: gone, summary: "Goes\n away", responses: { 200: { description: ok } } } }
components:
  securitySchemes: { key: { type: apiKey, in: header, name: X-Key } }
  parameters: { page: { name: page, in: query, schema: { type: integer } } }
  schemas:
    thing:
      title: Thing
      type: object
      required: [id]
      properties:
        id: { type: integer }
        kind: { type: string, enum: [a, b] }
        owner: { nullable: true, allOf: [{ $ref: "#/components/schemas/person" }] }
        parent: { $ref: "#/components/schemas/thing" }
        either: { oneOf: [{ $ref: "#/components/schemas/person" }, { type: object, properties: { team: { type: string } } }] }
        extra: { type: object, additionalProperties: { type: object, properties: { v: { type: string } } } }
    person: { type: object, properties: { login: { type: string }, description: { type: string } } }
`

func TestDiffFindsEveryChange(t *testing.T) {
	for name, tc := range map[string]struct {
		from, to string
		want     string // change at breaking, one for each change of the scoped operations
	}{
		"operation removed":                 {"operationId: things/list", "operationId: things/all", "things/list operation-removed  true"},
		"operation moved":                   {"  /things:", "  /items:", "things/list operation-removed is now GET /items true; things/create operation-removed is now POST /items true"},
		"optional parameter added":          {"parameters: [{ name: state", "parameters: [{ name: q, in: query, schema: { type: string } }, { name: state", "things/list param-added query/q false"},
		"required parameter added":          {"parameters: [{ name: state", "parameters: [{ name: q, in: query, required: true, schema: { type: string } }, { name: state", "things/list param-added query/q true"},
		"parameter removed":                 {`parameters: [{ $ref: "#/components/parameters/page" }]`, "parameters: []", "things/list param-removed query/page true; things/create param-removed query/page true"},
		"parameter takes more":              {"enum: [open, closed]", "enum: [closed, open, all]", "things/list param-changed query/state false"},
		"parameter takes less":              {"enum: [open, closed]", "enum: [open]", "things/list param-changed query/state true"},
		"parameter has another type":        {"name: page, in: query, schema: { type: integer }", "name: page, in: query, schema: { type: string }", "things/list param-changed query/page true; things/create param-changed query/page true"},
		"parameter is required now":         {"name: state, in: query", "name: state, in: query, required: true", "things/list param-changed query/state true"},
		"parameter has another style":       {"name: state, in: query", "name: state, in: query, explode: false", "things/list param-changed query/state true"},
		"body has a new optional field":     {"note: { type: string }", "note: { type: string }, more: { type: string }", "things/create body-changed body/more false"},
		"body has a new required field":     {"required: [name], properties: {", "required: [name, more], properties: { more: { type: string },", "things/create body-changed body/more true"},
		"body field is required now":        {"required: [name]", "required: [name, note]", "things/create body-changed body/note true"},
		"body field gone":                   {", note: { type: string }", "", "things/create body-changed body/note true"},
		"body may be left out":              {"requestBody: { required: true", "requestBody: { required: false", "things/create body-changed body false"},
		"body gone":                         {"requestBody:", "x-body:", "things/create body-changed body true"},
		"status added":                      {"404: { description: none }", "404: { description: none }\n        403: { description: no }", "things/list status-added 403 false"},
		"error status removed":              {"404: { description: none }", "", "things/list status-removed 404 true"},
		"success status replaced":           {"201: { description: ok }", "202: { description: ok }", "things/create status-removed 201 true; things/create status-added 202 false"},
		"response field added":              {"id: { type: integer }", "id: { type: integer }\n        more: { type: string }", "things/list response-field-added 200/[]/more false"},
		"response field removed":            {"kind: { type: string, enum: [a, b] }", "", "things/list response-field-removed 200/[]/kind true"},
		"response field has another type":   {"id: { type: integer }", "id: { type: string }", "things/list response-field-changed 200/[]/id true"},
		"response field has a new value":    {"enum: [a, b]", "enum: [a, b, c]", "things/list response-field-changed 200/[]/kind true"},
		"response field is certain now":     {"required: [id]", "required: [id, kind]", "things/list response-field-changed 200/[]/kind true"},
		"response field may be missing":     {"required: [id]", "required: []", "things/list response-field-changed 200/[]/id true"},
		"response field cannot be null now": {"owner: { nullable: true,", "owner: {", "things/list response-field-changed 200/[]/owner true"},
		"field behind references":           {"login: { type: string }", "login: { type: integer }", "things/list response-field-changed 200/[]/owner/login true"},
		"field in a oneOf":                  {"team: { type: string }", "team: { type: string }, size: { type: integer }", "things/list response-field-added 200/[]/either/size false"},
		"a oneOf with a new branch":         {"either: { oneOf: [", "either: { oneOf: [{ type: string }, ", "things/list response-field-changed 200/[]/either true"},
		"field of a map's values":           {"v: { type: string }", "v: { type: integer }", "things/list response-field-changed 200/[]/extra/{}/v true"},
		"response header removed":           {"headers: { Link: { schema: { type: string } } }", "headers: {}", "things/list response-field-removed 200/header/Link true"},
		"another media type":                {"application/json: { schema: { type: array", "text/csv: { schema: { type: array", "things/list response-field-removed 200 true; things/list response-field-added 200 (text/csv) false"},
		"a property called description":     {", description: { type: string } } }", " } }", "things/list response-field-removed 200/[]/owner/description true; things/list response-field-removed 200/[]/either/description true"},
		"parameter with a higher limit":     {"name: page, in: query, schema: { type: integer }", "name: page, in: query, schema: { type: integer, maximum: 5 }", "things/list param-changed query/page true; things/create param-changed query/page true"},
		"parameter without a schema":        {"schema: { type: string, enum: [open, closed] }", "schema: {}", "things/list param-changed query/state false"},
		"parameter that may be null":        {"schema: { type: string, enum: [open, closed] }", "schema: { type: string, nullable: true, enum: [open, closed] }", "things/list param-changed query/state false"},
		"parameter that holds a slash":      {"name: state, in: query", "x-multi-segment: true, name: state, in: query", "things/list param-changed query/state true"},
		"body takes anything":               {"schema: { type: object, required: [name], properties: { name: { type: string }, note: { type: string } } }", "schema: {}", "things/create body-changed body false"},
		"body field takes more":             {"note: { type: string }", "note: { type: [string, integer] }", "things/create body-changed body/note false"},
		"response field added and certain":  {"required: [id]\n      properties:", "required: [id, more]\n      properties:\n        more: { type: string }", "things/list response-field-added 200/[]/more true"},
		"response header changed":           {"Link: { schema: { type: string } }", "Link: { schema: { type: integer } }", "things/list response-field-changed 200/header/Link true"},
		"response header added":             {"headers: { Link:", "headers: { X-A: { schema: { type: string } }, Link:", "things/list response-field-added 200/header/X-A false"},
		"object that is closed now":         {"extra: { type: object, additionalProperties: { type: object, properties: { v: { type: string } } } }", "extra: { type: object, additionalProperties: false }", "things/list response-field-changed 200/[]/extra true"},
		"no more oneOf":                     {"either: { oneOf:", "either: { anyOf:", "things/list response-field-changed 200/[]/either true"},
		"another credential":                {"summary: List things", "summary: List things\n      security: [{ key: [] }]", "things/list security-changed security true"},
		"a server of its own":               {"summary: List things", "summary: List things\n      servers: [{ url: https://x.example.com/v9 }]", "things/list operation-removed is now GET /v9/things true; things/list body-changed servers true"},
		"required: false written out":       {"name: state, in: query", "required: false, name: state, in: query", ""},
		"defaults written out":              {"name: state, in: query", "style: form, explode: true, allowReserved: false, name: state, in: query", ""},
		"additionalProperties: true":        {"extra: { type: object, additionalProperties: { type: object, properties: { v: { type: string } } } }", "extra: { type: object, additionalProperties: { type: object, properties: { v: { type: string } }, additionalProperties: true } }", ""},
		"a charset in a media type":         {"application/json: { schema: { type: array", "application/json; charset=utf-8: { schema: { type: array", ""},
		"only words":                        {"description: Old words", "description: New words", ""},
		"only examples":                     {"example: [1]", "example: [2]", ""},
		"only titles":                       {"title: Thing", "title: Object", ""},
		"values in another order":           {"enum: [a, b]", "enum: [b, a]", ""},
		"a header in other letters":         {"headers: { Link:", "headers: { LINK:", ""},
		"a oneOf in another order": {`[{ $ref: "#/components/schemas/person" }, { type: object, properties: { team: { type: string } } }]`,
			`[{ type: object, properties: { team: { type: string } } }, { $ref: "#/components/schemas/person" }]`, ""},
	} {
		t.Run(name, func(t *testing.T) {
			if !strings.Contains(older, tc.from) {
				t.Fatalf("%q is not in the document", tc.from)
			}
			newer := strings.Replace(older, tc.from, tc.to, 1)
			got, err := Diff(Version{Data: []byte(older)}, Version{Data: []byte(newer)}, scoped("things/list", "things/create"))
			if err != nil {
				t.Fatal(err)
			}
			var changes []string
			for _, c := range got.Scoped {
				changes = append(changes, fmt.Sprintf("%s %s %s %v", c.Op, c.Change, c.At, c.Breaking))
			}
			if s := strings.Join(changes, "; "); s != tc.want {
				t.Errorf("got  %s\nwant %s", s, tc.want)
			}
			if got.Changed != (tc.want != "") {
				t.Errorf("changed is %v", got.Changed)
			}
		})
	}
}

func TestDiffCoversEveryKindOfChange(t *testing.T) {
	// The table above has a case for each; this keeps the list of the contract and the table together.
	kinds := []string{contract.OperationRemoved, contract.ParamAdded, contract.ParamRemoved, contract.ParamChanged, contract.BodyChanged, contract.SecurityChanged,
		contract.StatusAdded, contract.StatusRemoved, contract.ResponseFieldAdded, contract.ResponseFieldRemoved, contract.ResponseFieldChanged, contract.Undecided}
	f, ok := reflect.TypeFor[contract.SpecChange]().FieldByName("Change")
	if !ok || strings.Join(kinds, "|") != f.Tag.Get("enum") {
		t.Errorf("the format has %s", f.Tag.Get("enum"))
	}
}

func TestDiffOfOperations(t *testing.T) {
	newer := strings.Replace(strings.Replace(older, "  /gone:", "  /new:", 1), "operationId: gone, summary: \"Goes\\n away\"", "operationId: new, summary: Comes", 1)
	got, err := Diff(Version{Data: []byte(older)}, Version{Name: "2026", Data: []byte(newer)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := &contract.SpecDiff{
		From:     contract.SpecVersion{Version: "1", SHA256: contract.Sum([]byte(older))},
		To:       contract.SpecVersion{Version: "2026", SHA256: contract.Sum([]byte(newer))},
		Compared: contract.ComparedAll, Changed: true, Scoped: []contract.SpecChange{}, Unscoped: []contract.SpecChange{},
		Added:   []contract.SpecOperation{{ID: "new", Method: "GET", Path: "/new", Summary: "Comes"}},
		Removed: []contract.SpecOperation{{ID: "gone", Method: "GET", Path: "/gone", Summary: "Goes away"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	// A scoped operation that only the newer version has is under added; one that neither has is a mistake.
	if got, err = Diff(Version{Data: []byte(older)}, Version{Data: []byte(newer)}, scoped("new")); err != nil || len(got.Scoped) != 0 {
		t.Errorf("got %+v, %v", got, err)
	}
	_, err = Diff(Version{Data: []byte(older)}, Version{Data: []byte(newer)}, scoped("other"))
	if _, ok := errors.AsType[*UnknownOperationError](err); !ok {
		t.Errorf("got %v", err)
	}
	// The name of a component is not part of its meaning.
	renamed := strings.ReplaceAll(older, "person", "human")
	if got, err = Diff(Version{Data: []byte(older)}, Version{Data: []byte(renamed)}, scoped("things/list")); err != nil || got.Changed {
		t.Errorf("got %+v, %v", got, err)
	}
}

// twoVersions compares the answer of one operation, with these schemas before and after.
func twoVersions(t *testing.T, version, before, after string) (string, error) {
	t.Helper()
	text := func(schemas string) []byte {
		return []byte("openapi: " + version + "\ninfo: { title: t, version: \"1\" }\npaths: { /a: { get: { operationId: a, responses: { 200: { description: ok, content: { application/json: { schema: { $ref: \"#/components/schemas/T\" } } } } } } } }\ncomponents:\n  schemas:\n" + schemas)
	}
	d, err := Diff(Version{Data: text(before)}, Version{Data: text(after)}, scoped("a"))
	if err != nil {
		return "", err
	}
	var out []string
	for _, c := range d.Scoped {
		out = append(out, fmt.Sprintf("%s %s %v", c.Change, c.At, c.Breaking))
	}
	return strings.Join(out, "; "), nil
}

func TestDiffOfSchemas(t *testing.T) {
	const i = "\n    I: { type: integer }\n    P: { type: object, properties: { inner: { type: integer }, z: { type: string } } }"
	for name, tc := range map[string]struct{ version, before, after, want string }{
		"a schema that holds itself behind an allOf": {"3.0.3",
			`    T: { type: object, properties: { parent: { nullable: true, allOf: [{ $ref: "#/components/schemas/T" }] } } }`,
			`    T: { type: object, properties: { n: { type: string }, parent: { nullable: true, allOf: [{ $ref: "#/components/schemas/T" }] } } }`,
			"response-field-added 200/n false; response-field-added 200/parent/n false"},
		"only one side has the wrapper": {"3.0.3",
			`    T: { type: object, properties: { parent: { $ref: "#/components/schemas/T" } } }`,
			`    T: { type: object, properties: { parent: { nullable: true, allOf: [{ $ref: "#/components/schemas/T" }] } } }`,
			"response-field-changed 200/parent true"},
		"an allOf of itself": {"3.0.3",
			`    T: { allOf: [{ $ref: "#/components/schemas/T" }, { $ref: "#/components/schemas/T" }, { type: object }] }`,
			`    T: { allOf: [{ $ref: "#/components/schemas/T" }, { $ref: "#/components/schemas/T" }, { type: string }] }`,
			"response-field-changed 200 true"},
		"behind patternProperties": {"3.1.0",
			`    T: { type: object, patternProperties: { "^x": { $ref: "#/components/schemas/I" } } }` + i,
			`    T: { type: object, patternProperties: { "^x": { $ref: "#/components/schemas/I" } } }` + strings.Replace(i, "I: { type: integer }", "I: { type: string }", 1),
			"response-field-changed 200 true"},
		"behind a keyword that nobody knows": {"3.1.0",
			`    T: { type: object, someday: { in: [{ $ref: "#/components/schemas/I" }] } }` + i,
			`    T: { type: object, someday: { in: [{ $ref: "#/components/schemas/I" }] } }` + strings.Replace(i, "I: { type: integer }", "I: { type: string }", 1),
			"response-field-changed 200 true"},
		"a keyword that nobody knows": {"3.1.0", `    T: { type: object, someday: 1 }`, `    T: { type: object, someday: 2 }`, "response-field-changed 200 true"},
		"keywords beside a reference, in 3.1": {"3.1.0",
			`    T: { type: object, properties: { a: { $ref: "#/components/schemas/P" } } }` + i,
			`    T: { type: object, properties: { a: { $ref: "#/components/schemas/P", properties: { b: { type: string } }, required: [b] } } }` + i,
			"response-field-added 200/a/b true"},
		"keywords beside a reference, in 3.0": {"3.0.3",
			`    T: { type: object, properties: { a: { $ref: "#/components/schemas/P" } } }` + i,
			`    T: { type: object, properties: { a: { $ref: "#/components/schemas/P", required: [b] } } }` + i, ""},
		"a part of a component that changed elsewhere": {"3.0.3",
			`    T: { type: object, properties: { d: { $ref: "#/components/schemas/P/properties/inner" } } }` + i,
			`    T: { type: object, properties: { d: { $ref: "#/components/schemas/P/properties/inner" } } }` + strings.Replace(i, "z: {", "y: { type: string }, z: {", 1), ""},
		"another part of a component": {"3.0.3",
			`    T: { type: object, properties: { d: { $ref: "#/components/schemas/P/properties/inner" } } }` + i,
			`    T: { type: object, properties: { d: { $ref: "#/components/schemas/P/properties/z" } } }` + i, "response-field-changed 200/d true"},
		"another name that a mapping knows": {"3.0.3",
			`    T: { oneOf: [{ $ref: "#/components/schemas/A" }], discriminator: { propertyName: k, mapping: { a: "#/components/schemas/A" } } }` + "\n    A: { type: object }",
			`    T: { oneOf: [{ $ref: "#/components/schemas/B" }], discriminator: { propertyName: k, mapping: { a: B } } }` + "\n    B: { type: object }", ""},
		"another name, which a discriminator goes by": {"3.0.3",
			`    T: { oneOf: [{ $ref: "#/components/schemas/A" }], discriminator: { propertyName: k } }` + "\n    A: { type: object }",
			`    T: { oneOf: [{ $ref: "#/components/schemas/B" }], discriminator: { propertyName: k } }` + "\n    B: { type: object }", "response-field-changed 200 true"},
		"a mapping to something else": {"3.0.3",
			`    T: { discriminator: { propertyName: k, mapping: { a: A } } }` + "\n    A: { type: object }\n    B: { type: string }",
			`    T: { discriminator: { propertyName: k, mapping: { a: B } } }` + "\n    A: { type: object }\n    B: { type: string }", "response-field-changed 200 true"},
		"null written the way of OpenAPI 3.1": {"3.1.0", `    T: { type: integer, nullable: true }`, `    T: { type: [integer, "null"] }`, ""},
		"nothing but null":                    {"3.0.3", `    T: { nullable: true, allOf: [{ type: object }] }`, `    T: { type: ["null"], allOf: [{ type: object }] }`, "response-field-changed 200 true"},
		"numbers written otherwise":           {"3.0.3", `    T: { type: integer, maximum: 10 }`, `    T: { type: integer, maximum: 10.0 }`, ""},
	} {
		done := make(chan struct{})
		var got string
		var err error
		go func() { got, err = twoVersions(t, tc.version, tc.before, tc.after); close(done) }()
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			t.Fatalf("%s: does not end", name)
		}
		if err != nil || got != tc.want {
			t.Errorf("%s:\n got %s, %v\nwant %s", name, got, err, tc.want)
		}
	}
}

// A chain of schemas that all name each other has more paths than anybody can walk.
func TestDiffOfATangle(t *testing.T) {
	tangle := func(leaf string) string {
		var b strings.Builder
		b.WriteString("    T: { $ref: \"#/components/schemas/S0\" }\n")
		for i := range 14 {
			fmt.Fprintf(&b, "    S%d: { type: object, properties: { leaf: { type: %s }", i, leaf)
			for j := range 14 {
				fmt.Fprintf(&b, ", f%d: { $ref: \"#/components/schemas/S%d\" }", j, j)
			}
			b.WriteString(" } }\n")
		}
		return b.String()
	}
	start := time.Now()
	got, err := twoVersions(t, "3.0.3", tangle("string"), tangle("integer"))
	if err != nil || !strings.HasPrefix(got, "response-field-changed 200/f0/f1") && !strings.Contains(got, "200/leaf") || time.Since(start) > 30*time.Second {
		t.Errorf("%v, %.80s after %v", err, got, time.Since(start))
	}
}

func TestDiffRefusesWhatItCannotRead(t *testing.T) {
	const good = `    T: { type: object }`
	for name, tc := range map[string][3]string{ // before, after, and the error
		"a reference to nothing":           {good, `    T: { type: object, properties: { a: { $ref: "#/components/schemas/none" } } }`, "a: #/components/schemas/none does not exist"},
		"a reference outside the document": {`    T: { $ref: "https://evil.example.com/x.json#/a" }`, `    T: { $ref: "https://evil.example.com/y.json#/a" }`, "leaves the document"},
	} {
		_, err := twoVersions(t, "3.0.3", tc[0], tc[1])
		if _, ok := errors.AsType[*UnreadableError](err); !ok || !strings.Contains(err.Error(), tc[2]) {
			t.Errorf("%s: %v, want %q", name, err, tc[2])
		}
	}
	for _, text := range []string{"{", "type Query { a: Int }", ""} {
		_, err := Diff(Version{Data: []byte(older)}, Version{Data: []byte(text)}, nil)
		if _, ok := errors.AsType[*UnreadableError](err); !ok || !strings.HasPrefix(err.Error(), "the newer version: ") {
			t.Errorf("%q: %v", text, err)
		}
	}
}

// The net under the comparison: when two answers differ and the walk through them named no place, the answer
// itself is reported, and never nothing.
func TestADifferenceWithoutAPlace(t *testing.T) {
	d := newDiffer(schemas(t, "3.0.3", "    T: { type: object }\n"), schemas(t, "3.0.3", "    T: { type: string }\n"), "a")
	d.done[visit{"200", pair{"#/components/schemas/T", "#/components/schemas/T"}}] = true
	content := place{"a", map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/T"}}}}
	if err := d.content("200", content, content, response); err != nil || len(d.changes) != 1 || d.changes[0].At != "200" || !d.changes[0].Breaking {
		t.Errorf("got %+v, %v", d.changes, err)
	}
}
