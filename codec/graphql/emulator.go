package graphql

import (
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/vektah/gqlparser/v2/ast"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/oas"
	"github.com/compliance-framework/ccf-plugin-harness/internal/query"
)

// What an emulator asks of its specification.

// Schema gives the subset, and the names of the whole schema.
func (c *Codec) Schema() (*ast.Schema, *contract.Index) { return c.schema, c.index }

// Prepare reads the operation of a request, with its variables. They count only when there is no problem.
func (c *Codec) Prepare(req *codec.Request) (*query.Call, map[string]any, []query.Problem) {
	calls, batch, err := query.Read(req.Body)
	switch {
	case err != nil:
		return nil, nil, []query.Problem{{At: "body", Rule: "is not a GraphQL document"}}
	case batch:
		return nil, nil, []query.Problem{{At: "body", Rule: "a batch of documents is not supported"}}
	}
	variables, problems := c.prepare(calls[0])
	return calls[0], variables, problems
}

// Operations takes the operations of one document apart.
func Operations(op string) []string { return strings.Split(op, "+") }

// HasField tells whether the subset has a field of an object, such as Organization.teams, or of the root.
func (c *Codec) HasField(coordinate string) bool {
	kind, name, _ := strings.Cut(coordinate, ".")
	if root := c.rootType(kind); root != nil {
		_, scoped := c.operations[coordinate]
		return scoped
	}
	def := c.objectType(kind)
	return def != nil && def.Fields.ForName(name) != nil
}

// OfTypes gives the fields of objects that a field of an interface stands for, such as Org.id for Node.id.
func (c *Codec) OfTypes(coordinate string) []string {
	kind, name, _ := strings.Cut(coordinate, ".")
	def := c.schema.Types[kind]
	if def == nil || def.Fields.ForName(name) == nil {
		return nil
	}
	var out []string
	for _, of := range c.schema.GetPossibleTypes(def) {
		out = append(out, of.Name+"."+name)
	}
	slices.Sort(out)
	return out
}

func (c *Codec) rootType(kind string) *ast.Definition {
	return map[string]*ast.Definition{"Query": c.schema.Query, "Mutation": c.schema.Mutation}[kind]
}

// objectType is a type that an object of the vendor can have. The roots are none.
func (c *Codec) objectType(name string) *ast.Definition {
	def := c.schema.Types[name]
	if def == nil || def.Kind != ast.Object || def == c.schema.Query || def == c.schema.Mutation || strings.HasPrefix(name, "__") {
		return nil
	}
	return def
}

// Declares tells whether a scoped operation may answer with a status. A schema has none, so the scope lists them.
func (c *Codec) Declares(id string, status int) bool {
	return slices.Contains(c.operations[id].Errors, status)
}

// ErrorForm gives the body of an error its form. For one of the transport that is the template of harness.yaml.
func (c *Codec) ErrorForm(_ string, _ int, body any, _ map[string]any) (mediaType string, out any) {
	return "application/json", body
}

// DeclaresField is of a token's answer, and no GraphQL operation gives one.
func (c *Codec) DeclaresField(string, int, string) bool { return false }

// HasSchema tells whether the subset has a type of objects, by which harness.yaml can name what the store holds.
func (c *Codec) HasSchema(name string) bool { return c.objectType(name) != nil }

// HasNull tells whether a field of a type can be null. A stored object says so, because a field that it does not have
// is a gap.
func (c *Codec) HasNull(name, field string) bool {
	def := c.objectType(name)
	if def == nil {
		return false
	}
	f := def.Fields.ForName(field)
	return f != nil && !f.Type.NonNull
}

// CheckObject lists what breaks a type in a stored object. own are fields that the type does not have and that are
// allowed. A field that is missing is no mistake: a type has more of them than an emulator needs, and one that a client
// asks for is a gap.
func (c *Codec) CheckObject(name string, object map[string]any, own []string) []codec.Finding {
	f := &findings{}
	c.stored(f, name, object, own, "")
	return f.list
}

func (c *Codec) stored(f *findings, name string, object map[string]any, own []string, at string) {
	def := c.schema.Types[name]
	if kind, there := object[typename]; there && def.Kind != ast.Object {
		text, _ := kind.(string)
		if !slices.Contains(c.index.Possible[name], text) {
			f.add(contract.ResBodyInvalid, at+"/"+typename, "is no type that "+name+" can be")
			return
		}
		if def = c.schema.Types[text]; def == nil {
			return // nobody can ask for more than __typename
		}
	}
	for _, field := range slices.Sorted(maps.Keys(object)) {
		in := at + "/" + oas.Escape(field)
		switch known := def.Fields.ForName(field); {
		case slices.Contains(own, field) || field == typename && object[field] == def.Name:
		case field == typename:
			f.add(contract.ResBodyInvalid, in, "is not the type of the object")
		case known == nil:
			f.add(contract.ResFieldUndeclared, in, "is no field of "+def.Name)
		default:
			c.storedValue(f, known.Type, object[field], in)
		}
	}
}

func (c *Codec) storedValue(f *findings, t *ast.Type, v any, at string) {
	def := c.schema.Types[t.Name()]
	switch list, isList := v.([]any); {
	case v == nil && t.NonNull:
		f.add(contract.ResBodyInvalid, at, "must not be null")
	case v == nil || def == nil:
	case t.Elem != nil && !isList:
		f.add(contract.ResBodyInvalid, at, "must be a list")
	case t.Elem != nil:
		for i, item := range list {
			c.storedValue(f, t.Elem, item, at+"/"+strconv.Itoa(i))
		}
	case def.IsLeafType():
		if rule := leaf(def, v); rule != "" {
			f.add(contract.ResBodyInvalid, at, rule)
		}
	default:
		object, isObject := v.(map[string]any)
		if !isObject {
			f.add(contract.ResBodyInvalid, at, "must be an object")
			return
		}
		c.stored(f, def.Name, object, nil, at)
	}
}

// IsText tells whether a type has a text at a path of fields, where [] stands for the items of a list. A scalar of the
// vendor's own is one.
func (c *Codec) IsText(name string, path []string) bool {
	t := ast.NamedType(name, nil)
	for _, step := range path {
		def := c.schema.Types[t.Name()]
		switch {
		case t.Elem != nil:
			if step != "[]" {
				return false
			}
			t = t.Elem
			continue
		case def == nil || def.Fields.ForName(step) == nil:
			return false
		}
		t = def.Fields.ForName(step).Type
	}
	def := c.schema.Types[t.Name()]
	return t.Elem == nil && def != nil && def.Kind == ast.Scalar && !slices.Contains([]string{"Int", "Float", "Boolean"}, def.Name)
}
