package contract

import (
	"cmp"
	"slices"
	"strings"
)

// Index lists what a full specification has. The vendored subset holds the scoped operations only, so
// without the index "not in the scope" and "not in the specification" would look the same.
type Index struct {
	Format string `json:"format" enum:"openapi|graphql"`

	Operations []IndexOperation `json:"operations,omitzero" doc:"openapi: every operation, sorted by id"`

	Roots    map[string]string   `json:"roots,omitempty" doc:"graphql: the root types by operation, such as query: Query"`
	Fields   map[string]string   `json:"fields,omitempty" keys:"field" doc:"graphql: the type of every Type.field"`
	Kinds    map[string]string   `json:"kinds,omitempty" doc:"graphql: the kind of every type"`
	Possible map[string][]string `json:"possible,omitempty" doc:"graphql: the object types of every interface and union"`
}

// IndexOperation is one operation of an OpenAPI specification.
type IndexOperation struct {
	ID           string   `json:"id" rule:"text" doc:"The operationId, or the method and the path when it has none"`
	Method       string   `json:"method" enum:"GET|PUT|POST|DELETE|OPTIONS|HEAD|PATCH|TRACE"`
	Path         string   `json:"path" rule:"text" doc:"The path's template"`
	MultiSegment []string `json:"multiSegment,omitempty" list:"unique" doc:"The path parameters that can hold a /"`
}

// ParseIndex reads a <id>.index.json.
func ParseIndex(name string, data []byte) (*Index, error) { return parse[Index](name, data) }

func (x *Index) check() []Problem {
	var p problems
	graphql := x.Roots != nil || x.Fields != nil || x.Kinds != nil || x.Possible != nil
	if (x.Format == FormatOpenAPI) != (x.Operations != nil) || (x.Format == FormatGraphQL) != graphql {
		p.add("", "an openapi index has operations, and a graphql index has roots, fields, kinds and possible")
	}
	for i, op := range x.Operations {
		at := indexed("operations", i)
		if i > 0 && x.Operations[i-1].ID >= op.ID {
			p.add(at+".id", "the ids must be sorted, and each there once")
		}
		if !strings.HasPrefix(op.Path, "/") {
			p.add(at+".path", "must start with /")
		}
		for _, name := range op.MultiSegment {
			if !strings.Contains(op.Path, "{"+name+"}") {
				p.add(at+".multiSegment", "%s is not in the path", name)
			}
		}
	}
	return p
}

// Operation finds an operation by its id.
func (x *Index) Operation(id string) (IndexOperation, bool) {
	i, ok := slices.BinarySearchFunc(x.Operations, id, func(op IndexOperation, id string) int { return cmp.Compare(op.ID, id) })
	if !ok {
		return IndexOperation{}, false
	}
	return x.Operations[i], true
}

// Has tells whether the specification has what an operation of the scope names. what is the part that
// it does not have.
func (x *Index) Has(op ScopeOperation) (what string, ok bool) {
	if x.Format == FormatOpenAPI {
		_, ok := x.Operation(op.ID)
		return op.ID, ok
	}
	kind, field, _ := strings.Cut(op.ID, ".")
	if root := x.Roots[strings.ToLower(kind)]; root == "" || x.Fields[root+"."+field] == "" {
		return op.ID, false
	}
	for _, f := range op.Fields {
		if x.Fields[f] == "" {
			return f, false
		}
	}
	return "", true
}
