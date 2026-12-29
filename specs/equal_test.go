package specs

import (
	"slices"
	"testing"
)

const compared = `
    int: { type: integer, maximum: 10 }
    more: { type: integer, maximum: 20 }
    less: { type: integer, maximum: 5 }
    number: { type: number, maximum: 10.0 }
    open: {}
    choice: { type: string, enum: [a, b] }
    wider: { type: string, enum: [b, c, a] }
    pattern: { type: string, enum: [a, b], pattern: a }
    list: { type: array, items: { $ref: "#/components/schemas/int" } }
    lists: { type: array, items: { $ref: "#/components/schemas/more" } }
    long: { type: string, minLength: 3, maxLength: 5 }
    longer: { type: string, minLength: 1, maxLength: 9, nullable: true }
    one: { oneOf: [{ $ref: "#/components/schemas/int" }, { type: string }] }
    other: { oneOf: [{ type: string, title: x }, { $ref: "#/components/schemas/int" }] }
    any: { anyOf: [{ $ref: "#/components/schemas/int" }, { type: string }] }
    object: { type: object, required: [a], properties: { a: { type: string } } }
    closed: { type: object, required: [a], properties: { a: { type: string } }, additionalProperties: false }
    strings: { type: string }
    near: { oneOf: [{ type: string, maxLength: 3 }, { type: integer }] }
    nearer: { oneOf: [{ type: string, maxLength: 5 }, { type: string, minLength: 9 }, { type: integer }] }
    ring: { type: object, properties: { next: { $ref: "#/components/schemas/ring" }, v: { type: string } } }
    ring2: { type: object, properties: { v: { type: string, description: x }, next: { type: object, properties: { next: { $ref: "#/components/schemas/ring2" }, v: { type: string } } } } }
    ring3: { type: object, properties: { next: { $ref: "#/components/schemas/ring3" }, v: { type: string, maxLength: 1 } } }
    circle: { anyOf: [{ $ref: "#/components/schemas/circle" }, { oneOf: [{ $ref: "#/components/schemas/circle" }] }] }
    kinds: { oneOf: [{ $ref: "#/components/schemas/cat" }, { $ref: "#/components/schemas/dog" }] }
    kinds2: { oneOf: [{ $ref: "#/components/schemas/cat" }, { $ref: "#/components/schemas/dog" }, { $ref: "#/components/schemas/fox" }] }
    kinds3: { oneOf: [{ $ref: "#/components/schemas/cat" }, { $ref: "#/components/schemas/dog" }, { $ref: "#/components/schemas/cats" }] }
    kinds4: { oneOf: [{ $ref: "#/components/schemas/cat" }, { $ref: "#/components/schemas/dog" }, { $ref: "#/components/schemas/shy" }] }
    kinds5: { oneOf: [{ $ref: "#/components/schemas/cat" }, { $ref: "#/components/schemas/dog" }, { $ref: "#/components/schemas/pet" }] }
    cat: { type: object, required: [kind], properties: { kind: { type: string, enum: [cat] } } }
    dog: { type: object, required: [kind], properties: { kind: { type: string, enum: [dog, wolf] } } }
    fox: { type: object, required: [kind, tail], properties: { kind: { type: string, enum: [fox] } } }
    cats: { type: object, required: [kind], properties: { kind: { type: string, enum: [lion, cat] } } }
    shy: { type: object, properties: { kind: { type: string, enum: [shy] } } }
    pet: { type: object, required: [kind], properties: { kind: { type: string } } }
    large: { type: integer, maximum: 9007199254740993 }
    large2: { type: integer, maximum: 9007199254740992 }
    maybe: { nullable: true, allOf: [{ $ref: "#/components/schemas/string" }] }
    string: { type: string }
    wide: { type: object, required: [a], properties: { a: { type: string }, b: { type: string } } }
    closed2: { type: object, properties: { a: { type: string }, b: { type: string } }, additionalProperties: false }
    map: { type: object, additionalProperties: { type: integer, maximum: 5 } }
    object2: { type: object, properties: { a: { type: integer } }, additionalProperties: { type: integer } }
    rule: { type: string, not: { enum: [a] } }
    rule2: { type: string, not: { enum: [a, b] } }
    odd: { someday: { list: [1, { $ref: "#/components/schemas/int" }] } }
    odder: { someday: { list: [1, { $ref: "#/components/schemas/more" }] } }
`

func TestEqualAndTakes(t *testing.T) {
	d := schemas(t, "3.0.3", compared)
	for _, tc := range []struct {
		before, after string
		equal, takes  bool // takes: everything that before took
	}{
		{"int", "int", true, true}, {"int", "more", false, true}, {"int", "less", false, false}, {"int", "number", false, true}, {"number", "int", false, false},
		{"int", "open", false, true}, {"open", "int", false, false}, {"choice", "wider", false, true}, {"wider", "choice", false, false},
		{"choice", "pattern", false, false}, {"pattern", "choice", false, true}, {"list", "lists", false, true}, {"lists", "list", false, false},
		{"long", "longer", false, true}, {"longer", "long", false, false}, {"one", "other", true, true}, {"one", "any", false, true}, {"any", "one", false, true}, {"strings", "one", false, true}, {"any", "strings", false, false}, {"near", "nearer", false, false}, {"ring", "ring2", true, true}, {"ring", "ring3", false, false}, {"ring3", "ring", false, true}, {"maybe", "string", false, false}, {"string", "maybe", false, true},
		{"closed", "wide", false, true}, {"wide", "closed", false, false}, {"circle", "choice", false, false}, {"kinds", "kinds2", false, true}, {"kinds", "kinds3", false, false}, {"kinds", "kinds4", false, false}, {"kinds", "kinds5", false, false}, {"large2", "large", false, true}, {"large", "large2", false, false}, {"choice", "circle", false, false}, {"closed", "closed2", false, true}, {"closed2", "closed", false, false}, {"map", "object2", false, true}, {"object2", "map", false, false}, {"rule", "rule2", false, false}, {"rule2", "rule", false, false},
		{"open", "object", false, false}, {"object", "closed", false, false}, {"closed", "object", false, true}, {"odd", "odd", true, true}, {"odd", "odder", false, false},
	} {
		c := newComparison(d, d)
		equal, err := c.equal(ref(tc.before), ref(tc.after))
		takes, err2 := c.takes(ref(tc.before), ref(tc.after))
		if err != nil || err2 != nil || equal != tc.equal || takes != tc.takes {
			t.Errorf("%s and %s: equal %v, takes %v, %v %v", tc.before, tc.after, equal, takes, err, err2)
		}
	}
}

func TestSecurity(t *testing.T) {
	d, err := document([]byte(`
openapi: 3.0.3
info: { title: t, version: "1" }
security: [{ one: [] }]
paths:
  /a:
    get: { operationId: default, responses: {} }
    put: { operationId: same, security: [{ two: [] }], responses: {} }
    post: { operationId: both, security: [{ two: [], key: [] }], responses: {} }
    delete: { operationId: none, security: [], responses: {} }
    patch: { operationId: gone, security: [{ three: [] }], responses: {} }
  /b:
    get: { operationId: scopes, security: [{ oauth: [a, b] }], responses: {} }
    head: { operationId: offered, security: [{ oauth2: [a, b] }], responses: {} }
    options: { operationId: elsewhere, security: [{ oauth3: [a, b] }], responses: {} }
    put: { operationId: turned, security: [{ oauth: [b, a] }], responses: {} }
    post: { operationId: fewer, security: [{ oauth: [a] }], responses: {} }
    delete: { operationId: maybe, security: [{}, { key: [] }], responses: {} }
    patch: { operationId: either, security: [{ key: [] }, { one: [] }], responses: {} }
components:
  securitySchemes:
    one: { type: http, scheme: bearer, description: x }
    two: { type: http, scheme: bearer }
    key: { type: apiKey, in: header, name: K }
    oauth2: { type: oauth2, flows: { implicit: { authorizationUrl: "https://example.com", x-note: 1, scopes: { a: other words, b: y, c: new } } } }
    oauth3: { type: oauth2, flows: { implicit: { authorizationUrl: "https://example.com/other", scopes: { a: x, b: y } } } }
    oauth: { type: oauth2, flows: { implicit: { authorizationUrl: "https://example.com", scopes: { a: x, b: y } } } }
`))
	if err != nil {
		t.Fatal(err)
	}
	get := func(id string) [][]string {
		t.Helper()
		list, err := d.security(d.operations[id])
		if err != nil {
			t.Fatal(err)
		}
		return list
	}
	for _, tc := range []struct {
		before, after string
		same, open    bool // open: whoever got in before still does
	}{
		{"default", "same", true, true}, {"scopes", "turned", true, true}, {"scopes", "offered", true, true}, {"scopes", "elsewhere", false, false}, {"none", "none", true, true},
		{"none", "default", false, false}, {"default", "none", false, true}, {"default", "both", false, false}, {"both", "default", false, true},
		{"scopes", "fewer", false, true}, {"fewer", "scopes", false, false}, {"default", "either", false, true}, {"either", "default", false, false},
		{"maybe", "none", false, true}, {"none", "maybe", false, true}, {"default", "maybe", false, true}, {"maybe", "default", false, false},
	} {
		was, is := get(tc.before), get(tc.after)
		if same := slices.EqualFunc(was, is, slices.Equal[[]string]); same != tc.same || letsIn(was, is) != tc.open {
			t.Errorf("%s to %s: same %v, lets everybody in %v", tc.before, tc.after, same, letsIn(was, is))
		}
	}
	if _, err := d.security(d.operations["gone"]); err == nil {
		t.Error("a scheme that does not exist is accepted")
	}
}

func TestSameParameter(t *testing.T) {
	d, err := document([]byte(`
openapi: 3.0.3
info: { title: t, version: "1" }
paths:
  /a:
    parameters: [{ name: one, in: query, schema: { type: string } }, { name: replaced, in: query, schema: { type: string } }]
    get:
      operationId: a
      responses: {}
      parameters:
        - { $ref: "#/components/parameters/one" }
        - { name: default, in: query, required: false, style: form, explode: true, description: x, schema: { type: string } }
        - { name: required, in: query, required: true, schema: { type: string } }
        - { name: joined, in: query, explode: false, schema: { type: string } }
        - { name: short, in: query, schema: { type: string, maxLength: 3 } }
        - { name: json, in: query, content: { application/json; charset=utf-8: { schema: { type: string } } } }
        - { name: json2, in: query, content: { application/json: { schema: { type: string } } } }
        - { name: replaced, in: query, schema: { type: integer } }
        - { name: v1, in: query, content: { application/json; version=1: { schema: { type: string } } } }
        - { name: v2, in: query, content: { application/json; version=2: { schema: { type: string } } } }
        - { name: x-HEADER, in: header, schema: { type: string } }
components: { parameters: { one: { name: referred, in: query, schema: { type: string } } } }
`))
	if err != nil {
		t.Fatal(err)
	}
	all, err := d.parameters(d.operations["a"])
	if err != nil || len(all) != 12 || all["header/X-Header"] == nil {
		t.Fatalf("%d parameters, %v", len(all), err)
	}
	c := newComparison(d, d)
	for _, tc := range []struct {
		before, after  string
		same, harmless bool
	}{
		{"one", "referred", true, true}, {"one", "default", true, true}, {"one", "required", false, false}, {"required", "one", false, true},
		{"one", "joined", false, false}, {"one", "short", false, false}, {"short", "one", false, true}, {"one", "json", false, false}, {"json", "json2", true, true},
		{"one", "replaced", false, false}, {"v1", "v2", false, false}, {"v1", "json", false, false},
	} {
		same, harmless, err := c.sameParameter(all["query/"+tc.before], all["query/"+tc.after])
		if err != nil || same != tc.same || harmless != tc.harmless {
			t.Errorf("%s and %s: same %v, harmless %v, %v", tc.before, tc.after, same, harmless, err)
		}
	}
}
