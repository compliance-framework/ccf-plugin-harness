package graphql

import (
	"github.com/vektah/gqlparser/v2/ast"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
)

// Names implements codec.Namer. They are those of the subset, whichever operation asks. The name of a variable and an
// alias are the client's own, and count as declared only when the schema has such a name too.
func (c *Codec) Names(_ string, status int) map[string]bool {
	out := map[string]bool{}
	add := func(names ...string) {
		for _, name := range names {
			out[name] = true
		}
	}
	if status == 0 {
		add("query", "variables", "operationName", "extensions")
	} else {
		add("data", "errors", "message", "locations", "line", "column", "path", "extensions", typename)
	}
	for _, def := range c.schema.Types {
		for _, field := range def.Fields {
			switch {
			case (def.Kind == ast.InputObject) == (status == 0):
				add(field.Name)
			case status == 0:
				for _, arg := range field.Arguments {
					add(arg.Name)
				}
			}
		}
	}
	return out
}

var _ codec.Namer = (*Codec)(nil)
