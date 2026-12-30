// Package sdl reads a GraphQL schema, and writes one. It has what the parser leaves to its caller: a limit,
// and an order in what is written.
package sdl

import (
	"bytes"
	"errors"
	"maps"
	"slices"
	"strings"

	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/formatter"
	"github.com/vektah/gqlparser/v2/gqlerror"
	"github.com/vektah/gqlparser/v2/parser"
	"github.com/vektah/gqlparser/v2/validator"
)

// maxTokens is how long a schema may be. GitHub's has 80,000. The parser itself limits how deep one nests.
const maxTokens = 5_000_000

// Load reads a schema and validates it. It leaves @deprecated out, and tells whether there was one: vendors
// put it on a field and not on that of the interface, which the specification of GraphQL forbids, and it says
// nothing of what a query may ask.
func Load(data []byte) (schema *ast.Schema, stripped bool, err error) {
	doc, err := parser.ParseSchemasWithLimit(maxTokens, validator.Prelude, &ast.Source{Name: "schema", Input: string(data)})
	if err != nil {
		return nil, false, plain(err)
	}
	stripped = strip(doc)
	if schema, err = validator.ValidateSchemaDocument(doc); err != nil {
		return nil, false, plain(err)
	}
	if schema.Query == nil {
		return nil, false, errors.New("the schema has no queries")
	}
	return schema, stripped, nil
}

// plain takes the end of the line out of an error of the parser.
func plain(err error) error {
	if e, ok := errors.AsType[*gqlerror.Error](err); ok {
		return errors.New(strings.TrimSpace(e.Error()))
	}
	return err
}

// strip takes @deprecated away, wherever the document says it. The prelude, which defines it, keeps its own.
func strip(doc *ast.SchemaDocument) bool {
	found := false
	clean := func(list *ast.DirectiveList) {
		*list = slices.DeleteFunc(*list, func(d *ast.Directive) bool {
			gone := d.Name == "deprecated"
			found = found || gone
			return gone
		})
	}
	arguments := func(list ast.ArgumentDefinitionList) {
		for _, a := range list {
			clean(&a.Directives)
		}
	}
	for _, def := range slices.Concat(doc.Definitions, doc.Extensions) {
		if def.BuiltIn {
			continue
		}
		for _, f := range def.Fields {
			clean(&f.Directives)
			arguments(f.Arguments)
		}
		for _, v := range def.EnumValues {
			clean(&v.Directives)
		}
	}
	for _, d := range doc.Directives {
		if d.Position.Src != validator.Prelude {
			arguments(d.Arguments)
		}
	}
	return found
}

// Types lists the types of a schema that are not GraphQL's own, by name.
func Types(schema *ast.Schema) []*ast.Definition {
	var out []*ast.Definition
	for _, name := range slices.Sorted(maps.Keys(schema.Types)) {
		if def := schema.Types[name]; !def.BuiltIn && !strings.HasPrefix(name, "__") {
			out = append(out, def)
		}
	}
	return out
}

// Write writes a schema with these types, in their order. query and mutation are the names of the root types;
// one can be empty. The directives that the types use are defined as in from.
func Write(from *ast.Schema, query, mutation string, types []*ast.Definition) []byte {
	doc := &ast.SchemaDocument{Definitions: types}
	root := &ast.SchemaDefinition{}
	for operation, name := range map[ast.Operation]string{ast.Query: query, ast.Mutation: mutation} {
		if name != "" {
			root.OperationTypes = append(root.OperationTypes, &ast.OperationTypeDefinition{Operation: operation, Type: name})
		}
	}
	slices.SortFunc(root.OperationTypes, func(a, b *ast.OperationTypeDefinition) int {
		return strings.Compare(string(b.Operation), string(a.Operation)) // query before mutation
	})
	doc.Schema = ast.SchemaDefinitionList{root}
	for _, name := range Directives(from, types) {
		if def := from.Directives[name]; def != nil && def.Position != nil && !def.Position.Src.BuiltIn {
			doc.Directives = append(doc.Directives, def)
		}
	}
	var out bytes.Buffer
	formatter.NewFormatter(&out, formatter.WithIndent("  ")).FormatSchemaDocument(doc)
	return out.Bytes()
}

// Directives names those that types use, in order, and those that these use themselves.
func Directives(schema *ast.Schema, types []*ast.Definition) []string {
	names := map[string]bool{}
	var add func(ast.DirectiveList)
	arguments := func(list ast.ArgumentDefinitionList) {
		for _, a := range list {
			add(a.Directives)
		}
	}
	add = func(list ast.DirectiveList) {
		for _, d := range list {
			if def := schema.Directives[d.Name]; !names[d.Name] && def != nil {
				names[d.Name] = true
				add(def.Directives)
				arguments(def.Arguments)
			}
		}
	}
	for _, def := range types {
		add(def.Directives)
		for _, f := range def.Fields {
			add(f.Directives)
			arguments(f.Arguments)
		}
		for _, v := range def.EnumValues {
			add(v.Directives)
		}
	}
	return slices.Sorted(maps.Keys(names))
}

// Paging tells whether a field leads through the pages of a connection, and so needs no word of its own in a
// scope. A connection is a type with a pageInfo of the type PageInfo and with nodes or edges, whatever its name
// is, and an edge is what its edges are.
func Paging(schema *ast.Schema, def *ast.Definition, field string) bool {
	if def.Name == pageInfo {
		return true
	}
	if IsConnection(def) {
		return slices.Contains([]string{"pageInfo", "edges", "nodes", "totalCount"}, field)
	}
	return (field == "node" || field == "cursor") && isEdge(schema, def)
}

const pageInfo = "PageInfo"

// IsConnection tells whether a type is a list in pages.
func IsConnection(def *ast.Definition) bool {
	info := def.Fields.ForName("pageInfo")
	return def.Kind == ast.Object && info != nil && info.Type.NamedType == pageInfo && (def.Fields.ForName("nodes") != nil || def.Fields.ForName("edges") != nil)
}

func isEdge(schema *ast.Schema, def *ast.Definition) bool {
	if def.Kind != ast.Object || def.Fields.ForName("node") == nil || def.Fields.ForName("cursor") == nil {
		return false
	}
	for _, other := range schema.Types {
		if IsConnection(other) {
			if edges := other.Fields.ForName("edges"); edges != nil && edges.Type.Name() == def.Name {
				return true
			}
		}
	}
	return false
}
