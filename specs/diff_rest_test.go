package specs

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"
)

// wide has what the comparison of the operations does not read, and what it could be taken to read.
const wide = `
openapi: 3.2.0
info: { title: t, version: "1", x-logo: a }
x-root: 1
servers: [{ url: "https://{region}.example.com/v1", x-server: 1, variables: { region: { default: eu, enum: [eu, us], x-variable: 1 } } }]
security: [{ flow: [read] }]
webhooks: { made: { post: { description: Words, requestBody: { content: { application/json: { schema: { $ref: "#/components/schemas/hook" } } } } } } }
paths:
  x-paths: 1
  /a:
    x-item: 1
    get:
      operationId: a/get
      x-required-scope: read
      servers: [{ url: "https://eu.example.com/v1" }]
      parameters: [{ name: p, in: query, x-parameter: 1, schema: { type: string } }]
      requestBody: { content: { application/json: { schema: { type: object }, encoding: { p: { contentType: text/plain } } } } }
      callbacks: { done: { "{$request.body#/url}": { post: { requestBody: { content: { application/json: { schema: { $ref: "#/components/schemas/call" } } } } } } } }
      responses:
        200:
          description: ok
          links: { next: { operationId: a/get, parameters: { p: 1 } } }
          content: { application/json: { schema: { $ref: "#/components/schemas/thing" } } }
    query: { operationId: a/query, responses: { 200: { description: ok, content: { application/json: { schema: { type: string } } } } } }
    additionalOperations: { COPY: { operationId: a/copy, responses: { 200: { description: ok, content: { application/json: { schema: { type: string } } } } } } }
  /b: { get: { operationId: b/get, responses: { 200: { description: ok } } } }
components:
  securitySchemes: { flow: { type: oauth2, x-scheme: 1, flows: { clientCredentials: { tokenUrl: "https://example.com/token", scopes: { read: Read, write: Write } } } } }
  schemas:
    hook: { type: object, properties: { h: { type: string } } }
    call: { type: object, properties: { description: { type: string } } }
    thing: { type: object, properties: { x-is-a-name: { type: string }, inner: { type: string, x-schema: 1 } } }
    nobody: { type: string, x-nobody: 1 }
`

const leftNote = "not compared, and not the same in both versions: "

// Whatever differs is either listed as a change or named in a note.
func TestDiffWithoutAScopeSaysWhatItLeavesOut(t *testing.T) {
	const url = "https://{region}.example.com/v1"
	for _, tc := range []struct {
		old, new string
		want     string // op change at breaking
		back     string // the other way round
		note     string // how the only one begins, in both directions
	}{
		{"x-logo: a", "x-logo: b", "", "", "x-logo, at info/x-logo"},
		{"x-root: 1", "x-root: 2", "", "", "x-root, at x-root"},
		{"x-server: 1", "x-server: 2", "", "", "x-server, at servers/0/x-server"},
		{"x-variable: 1", "x-variable: 2", "", "", "x-variable, at servers/0/variables/region/x-variable"},
		{"x-paths: 1", "x-paths: 2", "", "", "x-paths, at paths/x-paths"},
		{"x-item: 1", "x-item: 2", "", "", "x-item, at /a/x-item"},
		{"x-required-scope: read", "x-required-scope: write", "", "", "x-required-scope, at a/get/x-required-scope"},
		{"      x-required-scope: read\n", "", "", "", "x-required-scope, at a/get/x-required-scope"},
		{"x-parameter: 1", "x-parameter: 2", "", "", "x-parameter, at a/get/parameters/0/x-parameter"},
		{"x-scheme: 1", "x-scheme: 2", "", "", "x-scheme, at #/components/securitySchemes/flow/x-scheme"},
		{"x-schema: 1", "x-schema: 2", "", "", "x-schema, at #/components/schemas/thing/properties/inner/x-schema"},
		{"write: Write", "admin: All", "", "", "scopes, at #/components/securitySchemes/flow/flows/clientCredentials/scopes"},
		{"contentType: text/plain", "contentType: text/html", "", "", "encoding, at a/get/requestBody/content/application~1json/encoding"},
		{"parameters: { p: 1 }", "parameters: { p: 2 }", "", "", "links, at a/get/responses/200/links"},
		{"h: { type: string }", "h: { type: integer }", "", "", "webhooks, at #/components/schemas/hook"},
		{"webhooks: { made:", "webhooks: { other:", "", "", "webhooks, at webhooks"},
		{"call: { type: object, properties: { description: { type: string } } }", "call: { type: object, properties: { description: { type: integer } } }", "", "", "callbacks, at #/components/schemas/call"},
		{"callbacks: { done:", "callbacks: { over:", "", "", "callbacks, at a/get/callbacks"},
		{`{ $ref: "#/components/schemas/call" }`, `{ $ref: "#/components/schemas/none" }`, "", "", "callbacks, at #/components/schemas/call, and 1 more"},
		{"openapi: 3.2.0", "openapi: 3.3.0", "", "", "openapi, at openapi"},
		// What a reader needs, and what no operation uses.
		{"openapi: 3.2.0", "openapi: 3.2.1", "", "", ""},
		{"description: Words", "description: Others", "", "", ""},
		{"x-nobody: 1", "x-nobody: 2", "", "", ""},
		// These are compared.
		{"x-is-a-name: {", "x-other-name: {", "a/get response-field-removed 200/x-is-a-name true; a/get response-field-added 200/x-other-name false", "a/get response-field-added 200/x-is-a-name false; a/get response-field-removed 200/x-other-name true", ""},
		{url, "https://{region}.example.org/v1", "b/get body-changed servers true; a/copy body-changed servers true; a/query body-changed servers true", "", ""},
		{"enum: [eu, us]", "enum: [eu]", "b/get body-changed servers true; a/copy body-changed servers true; a/query body-changed servers true", "", ""},
		{`servers: [{ url: "https://eu.example.com/v1" }]`, `servers: [{ url: "https://eu.example.com/v1" }, { url: "https://us.example.com/v1" }]`, "a/get body-changed servers false", "a/get body-changed servers true", ""},
		{`servers: [{ url: "https://eu.example.com/v1" }]`, `servers: [{ url: "https://eu.example.com/v1/" }]`, "", "", ""},
		{"operationId: a/query, responses: { 200: { description: ok, content: { application/json: { schema: { type: string", "operationId: a/query, responses: { 200: { description: ok, content: { application/json: { schema: { type: integer",
			"a/query response-field-changed 200 true", "", ""},
		{"operationId: a/copy, responses: { 200: { description: ok, content: { application/json: { schema: { type: string", "operationId: a/copy, responses: { 200: { description: ok, content: { application/json: { schema: { type: integer",
			"a/copy response-field-changed 200 true", "", ""},
	} {
		if !strings.Contains(wide, tc.old) {
			t.Fatalf("the text has no %s", tc.old)
		}
		if tc.back == "" {
			tc.back = tc.want
		}
		other := strings.Replace(wide, tc.old, tc.new, 1)
		for i, turn := range [][3]string{{wide, other, tc.want}, {other, wide, tc.back}} {
			d := diffOfAll(t, turn[0], turn[1])
			got, want := strings.Split(withOps(d.Unscoped), "; "), strings.Split(turn[2], "; ")
			if !sameSet(got, want) || d.Changed != (turn[2] != "") {
				t.Errorf("%s, %d: got %s\nwant %s", tc.new, i, got, want)
			}
			if tc.note == "" && len(d.Notes) != 0 || tc.note != "" && (len(d.Notes) != 1 || !strings.HasPrefix(d.Notes[0], leftNote+tc.note)) {
				t.Errorf("%s, %d: got the notes %q, want %q", tc.new, i, d.Notes, tc.note)
			}
		}
	}
	// The first server is the one that a client takes, and the path of any other one stands nowhere else.
	two := strings.Replace(older, "paths:\n", "servers: [{ url: https://a.example.com }, { url: https://b.example.com/v1 }]\npaths:\n", 1)
	for servers, want := range map[string]string{
		"{ url: https://b.example.com/v1/ }, { url: https://a.example.com }":     "operation-removed",
		"{ url: https://b.example.com }, { url: https://a.example.com }":         "servers true",
		"{ url: https://a.example.com }, { url: https://b.example.com/v1/ }":     "",
		"{ url: https://a.example.com }, { url: https://b.example.com/v2 }":      "servers true",
		"{ url: https://a.example.com/ }, { url: \"https://b.example.com/v1\" }": "",
	} {
		d := diffOfAll(t, two, strings.Replace(two, "{ url: https://a.example.com }, { url: https://b.example.com/v1 }", servers, 1))
		if got := withOps(d.Unscoped); !strings.Contains(got, want) || d.Changed != (want != "") {
			t.Errorf("%s: got %s", servers, got)
		}
	}
	swapped := strings.Replace(strings.Replace(two, "b.example.com/v1", "b.example.com", 1), "https://a.example.com }, { url: https://b.example.com", "https://b.example.com }, { url: https://a.example.com", 1)
	if got := withOps(diffOfAll(t, strings.Replace(two, "b.example.com/v1", "b.example.com", 1), swapped).Unscoped); !strings.Contains(got, "body-changed servers true") {
		t.Errorf("another first server: got %q", got)
	}
	// What a reference to nowhere means is not known, also when both versions have it.
	broken := strings.Replace(wide, `{ $ref: "#/components/schemas/call" }`, `{ $ref: "#/components/schemas/none" }`, 1)
	if d := diffOfAll(t, broken, broken+"\n"); d.Changed || len(d.Notes) != 1 || !strings.HasPrefix(d.Notes[0], leftNote+"callbacks") {
		t.Errorf("a broken reference: got %+v", d)
	}
	// The operations that came with OpenAPI 3.2 come and go like all others. Before it their keys mean nothing.
	less := strings.Replace(strings.Replace(wide, "    query: {", "    x-query: {", 1), "COPY: {", "MOVE: {", 1)
	d := diffOfAll(t, wide, strings.Replace(less, "a/copy", "a/move", 1))
	if len(d.Added) != 1 || d.Added[0].Method != "MOVE" || len(d.Removed) != 2 || d.Removed[1].Method != "QUERY" || d.Removed[1].Path != "/v1/a" {
		t.Errorf("got %+v and %+v", d.Added, d.Removed)
	}
	for _, version := range []string{"3.0.3", "3.1.0"} {
		old := strings.Replace(wide, "openapi: 3.2.0", "openapi: "+version, 1)
		d = diffOfAll(t, old, strings.Replace(old, "operationId: a/query", "operationId: a/other", 1))
		if d.Changed || len(d.Notes) != 1 || !strings.HasPrefix(d.Notes[0], leftNote+"query, at /a/query") {
			t.Errorf("%s: got %+v", version, d)
		}
	}
	// With a scope the notes are about its operations.
	for id, want := range map[string]int{"a/get": 1, "b/get": 0} {
		other := strings.NewReplacer("x-required-scope: read", "x-required-scope: write", "made:", "other:").Replace(wide)
		if d, err := Diff(Version{Data: []byte(wide)}, Version{Data: []byte(other)}, scoped(id)); err != nil || len(d.Notes) != want {
			t.Errorf("%s: got %v, %+v", id, err, d)
		}
	}
	// A vendor's names can be many, and long.
	more := "      x-required-scope: read\n"
	for i := range 100 {
		more += fmt.Sprintf("      x-%d-%s: 1\n", i, strings.Repeat("a", 1000))
	}
	d = diffOfAll(t, wide, strings.Replace(wide, "      x-required-scope: read\n", more, 1))
	if size := len(strings.Join(d.Notes, "")); d.Changed || len(d.Notes) != maxNotes+1 || size > 20_000 || !strings.HasSuffix(d.Notes[maxNotes], "80 other parts") {
		t.Errorf("got %d notes with %d bytes, and at the end %q", len(d.Notes), size, d.Notes[len(d.Notes)-1])
	}
}

// What is left out is read within the limit of all operations.
func TestWhatIsLeftOutHasAnEnd(t *testing.T) {
	for _, tc := range []struct {
		text string
		left int
	}{{wide, 5}, {strings.Replace(wide, "x-root: 1", "x-root: "+strings.Repeat("a", 100_000), 1), 900}, {wide, 900}} {
		v, err := readVersion([]byte(tc.text))
		if err != nil {
			t.Fatal(err)
		}
		_, err = v.uncompared(v, []string{"a/get"}, true, &budget{total: maxTotal - tc.left})
		if want := tc.left < 900 || len(tc.text) > 100_000; errors.Is(err, errTooMuch) != want {
			t.Errorf("%d steps for %d bytes: %v", tc.left, len(tc.text), err)
		}
	}
}

// The types that no operation leads to are compared in the end, within the same limit.
func TestTypesThatNothingLeadsToHaveAnEnd(t *testing.T) {
	v, err := readVersion([]byte("type Query { a: ID }\ntype Alone { a: ID, b: ID, c: ID }\n"))
	if err != nil {
		t.Fatal(err)
	}
	for left, want := range map[int]error{2: errTooMuch, 100: nil} {
		if _, err := v.compareAll(v, []string{"Query.a"}, &budget{total: maxTotal - left}); !errors.Is(err, want) {
			t.Errorf("with %d steps left: got %v, want %v", left, err, want)
		}
	}
}

func sameSet(x, y []string) bool {
	has := map[string]int{}
	for _, one := range x {
		has[one]++
	}
	for _, one := range y {
		has[one]--
	}
	for _, n := range has {
		if n != 0 {
			return false
		}
	}
	return true
}

func TestDiffOfASchemaWithoutAScopeSaysWhatItLeavesOut(t *testing.T) {
	const text = `schema @link(url: "a") { query: Query, subscription: Subscription }
directive @link(url: String) on SCHEMA
directive @live(ms: Int) on FIELD
directive @tag(name: String) on OBJECT
type Query { a: Thing }
type Subscription { made(of: ID): Thing, gone: Made }
type Thing @tag(name: "a") { id: ID }
type Made { id: ID }
type Nobody { id: ID, more: Alone }
type Alone { id: ID }
`
	for _, tc := range []struct{ old, new, want, note string }{
		{"made(of: ID): Thing", "made(of: ID!): Thing", "Subscription.made param-changed Subscription.made(of:) true", ""},
		{"type Made { id: ID }", "type Made { id: ID! }", "Subscription.gone response-field-changed Made.id true", ""},
		{"@live(ms: Int)", "@live(ms: Int!)", "", "@live"},
		{"@live(ms: Int) on FIELD", "@live(ms: Int) on QUERY", "", "@live"},
		{"@live(ms: Int)", "@other(ms: Int)", "", "@live, and 1 more"},
		{`@link(url: "a")`, `@link(url: "b")`, "", "the directives of the schema itself"},
		{"type Nobody { id: ID,", "type Nobody { id: Int,", "", "types that no operation leads to: Nobody"},
		{"type Alone { id: ID }", "type Alone { id: ID! }", "", "types that no operation leads to: Alone"},
		{"type Nobody {", "type Nobody2 {", "", "types that no operation leads to: Nobody, and 1 more"},
		{"@tag(name: String)", "@tag(name: String, more: Int)", "Query.a response-field-changed @tag true", ""},
	} {
		if !strings.Contains(text, tc.old) {
			t.Fatalf("the text has no %s", tc.old)
		}
		d := diffOfAll(t, text, strings.Replace(text, tc.old, tc.new, 1))
		if got := withOps(d.Unscoped); got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.new, got, tc.want)
		}
		if tc.note == "" && len(d.Notes) != 0 || tc.note != "" && (len(d.Notes) != 1 || d.Notes[0] != leftNote+tc.note) {
			t.Errorf("%s: got the notes %q, want %q", tc.new, d.Notes, tc.note)
		}
	}
	d := diffOfAll(t, text, strings.Replace(text, "gone: Made", "come: Made", 1))
	if len(d.Added) != 1 || d.Added[0].ID != "Subscription.come" || len(d.Removed) != 1 {
		t.Errorf("got %+v", d)
	}
}

// Each key is taken away in turn, and each value changed. Only what a reader needs, and what nothing uses, may go
// without a word.
func TestDiffIsSilentOnlyOnWords(t *testing.T) {
	doc, err := tree([]byte(wide))
	if err != nil {
		t.Fatal(err)
	}
	silent := regexp.MustCompile(`/(description|title|summary|tags)$|^/info/version$|/schemas/nobody|^/openapi$`)
	from, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	tried := 0
	try := func(at string) {
		tried++
		to, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		d, err := Diff(Version{Data: from}, Version{Data: to}, nil)
		if err == nil && !d.Changed && len(d.Notes) == 0 && !silent.MatchString(at) {
			t.Errorf("%s: nobody says a word", at)
		}
	}
	var walk func(at string, node any)
	change := func(at string, value any, set func(any)) {
		switch v := value.(type) {
		case string:
			set(v + "x")
		case json.Number:
			set(json.Number("7"))
		default:
			walk(at, value)
			return
		}
		try(at)
		set(value)
	}
	walk = func(at string, node any) {
		switch node := node.(type) {
		case map[string]any:
			for _, key := range keys(node, nil) {
				value := node[key]
				delete(node, key)
				try(at + "/" + key)
				node[key] = value
				change(at+"/"+key, value, func(v any) { node[key] = v })
			}
		case []any:
			for i, value := range node {
				change(fmt.Sprintf("%s/%d", at, i), value, func(v any) { node[i] = v })
			}
		}
	}
	walk("", doc)
	if tried < 150 {
		t.Errorf("only %d changes were tried", tried)
	}
}
