package specs

import (
	"strings"
	"testing"
)

// schemas reads the schemas of a document that has nothing else.
func schemas(t *testing.T, version, text string) *openAPI {
	t.Helper()
	d, err := document([]byte("openapi: " + version + "\ninfo: { title: t, version: \"1\" }\npaths: { /a: { get: { responses: {} } } }\ncomponents:\n  schemas:\n" + text))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func ref(name string) conj {
	return conj{{pointer: "test " + name, node: map[string]any{"$ref": "#/components/schemas/" + name}}}
}

const people = `
    text: { type: string }
    base: { type: object, required: [id], properties: { id: { type: integer }, inner: { type: object, properties: { login: { type: string } } } } }
    person: { allOf: [{ $ref: "#/components/schemas/base" }, { properties: { name: { $ref: "#/components/schemas/text" }, id: { minimum: 1 } } }] }
    self: { allOf: [{ $ref: "#/components/schemas/self" }, { $ref: "#/components/schemas/self" }], properties: { a: { type: string } } }
    circle: { anyOf: [{ $ref: "#/components/schemas/circle" }, { type: object, properties: { b: { type: string } } }] }
    tree: { type: object, properties: { parent: { nullable: true, allOf: [{ $ref: "#/components/schemas/tree" }] }, children: { type: array, items: { $ref: "#/components/schemas/tree" } } } }
    part: { type: object, properties: { inner: { $ref: "#/components/schemas/base/properties/inner" }, id: { $ref: "#/components/schemas/base/properties/id" } } }
    beside: { $ref: "#/components/schemas/base", properties: { more: { type: string } }, required: [more] }
    free: { type: object }
    map: { type: object, properties: { a: { type: string } }, patternProperties: { "^x": { type: string } } }
    gone: { $ref: "#/components/schemas/none" }
    away: { type: object, properties: { x: { $ref: "https://evil.example.com/x.json#/a" } } }
    loop: { $ref: "#/components/schemas/loop" }
    odd: { properties: { a: 3 } }
    maybe: { type: object, properties: { o: { anyOf: [{ $ref: "#/components/schemas/base" }, { type: "null" }] }, n: { type: "null" } } }
    lists: { type: object, properties: { typed: { type: array, items: {} }, bare: { type: array }, any: {}, texts: { type: array, items: { type: string } }, text: { type: string } } }
`

func TestHas(t *testing.T) {
	d, d30 := schemas(t, "3.1.0", people), schemas(t, "3.0.3", people)
	for _, tc := range []struct {
		doc          *openAPI
		schema, path string
		want         bool
	}{
		{d, "person", "id", true}, {d, "person", "name", true}, {d, "person", "inner.login", true}, {d, "person", "other", false}, {d, "person", "name.x", false},
		{d, "self", "a", true}, {d, "self", "b", false},
		{d, "circle", "b", true}, {d, "circle", "c", false},
		{d, "tree", "parent.parent.children[].parent", true}, {d, "tree", "parent.x", false}, {d, "tree", "parent[]", false},
		{d, "part", "inner.login", true}, {d, "part", "inner.id", false}, {d, "part", "id.x", false},
		{d, "beside", "more", true}, {d, "beside", "id", true}, {d30, "beside", "more", false}, {d30, "beside", "id", true},
		{d, "free", "anything.at.all", true}, {d, "map", "a", true}, {d, "map", "xyz", true},
		{d, "loop", "x", true}, // it says nothing
		{d, "maybe", "o.id", true}, {d, "maybe", "o.nope", false}, {d, "maybe", "n.x", false},
		{d, "lists", "typed[].x", true}, {d, "lists", "bare[].x.y", true}, {d, "lists", "any[].x", true}, {d, "lists", "texts[].x", false}, {d, "lists", "text[]", false},
	} {
		if got, err := tc.doc.has(ref(tc.schema), strings.Split(tc.path, ".")); err != nil || got != tc.want {
			t.Errorf("%s of %s: got %v, %v", tc.path, tc.schema, got, err)
		}
	}
}

func TestASchemaThatCannotBeRead(t *testing.T) {
	d := schemas(t, "3.0.3", people)
	for _, tc := range [][3]string{ // a schema, a path into it, and the error
		{"gone", "x", "#/components/schemas/none does not exist"},
		{"away", "x.y", "leaves the document"},
		{"odd", "a.y", "#/components/schemas/odd/properties/a: is not a schema"},
	} {
		if _, err := d.has(ref(tc[0]), strings.Split(tc[1], ".")); err == nil || !strings.Contains(err.Error(), tc[2]) {
			t.Errorf("%s: %v, want %q", tc[0], err, tc[2])
		}
	}
}

func TestExpand(t *testing.T) {
	d := schemas(t, "3.0.3", people)
	expand := func(name string) *outline {
		t.Helper()
		s, err := d.expand(ref(name))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if s := expand("person"); len(s.fields["id"]) != 2 || !s.required["id"] || s.id != "#/components/schemas/base\n#/components/schemas/person/allOf/1" {
		t.Errorf("person: %+v", s)
	}
	parent, err := d.expand(expand("tree").fields["parent"])
	if err != nil || !strings.HasPrefix(parent.id, "#/components/schemas/tree\n") || len(parent.fields) != 2 {
		t.Errorf("a parent that may be null: %+v, %v", parent, err)
	}
	if s := expand("loop"); s.id != "" {
		t.Errorf("a schema that is only itself says %q", s.id)
	}
	if items, err := d.itemsOf(expand("tree").fields["children"]); err != nil || len(items) != 1 {
		t.Errorf("the items of children: %v, %v", items, err)
	}
}
