package graphql

import (
	"slices"

	"github.com/vektah/gqlparser/v2/ast"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/internal/query"
)

var _ codec.Selector = (*Codec)(nil)

// Selects implements codec.Selector. An argument has the name that Params gives it. One that takes an object is none: its
// value is no text.
func (c *Codec) Selects(id, name string) (has []string, ok bool) {
	for _, p := range c.params(id) {
		if of := c.schema.Types[p.def.Type.Name()]; of != nil && of.Kind == ast.InputObject {
			continue
		}
		has, ok = append(has, p.name), ok || p.name == name
	}
	return has, ok
}

// Fits implements codec.Selector. A document can ask for one operation several times, under other names: one of these
// has to have all the values, at its root field and below it.
func (c *Codec) Fits(id string, req *codec.Request, _ codec.Match, want map[string]string) bool {
	calls, _, err := query.Read(req.Body)
	if err != nil {
		return false
	}
	known, wanted := 0, map[string]map[string]string{} // by coordinate, and then by argument
	for _, p := range c.params(id) {
		if value, ok := want[p.name]; ok {
			if wanted[p.coordinate] == nil {
				wanted[p.coordinate] = map[string]string{}
			}
			wanted[p.coordinate][p.def.Name] = value
			known++
		}
	}
	if known != len(want) {
		return false
	}
	for _, call := range calls {
		for _, root := range c.roots(call) {
			if root.id == id && slices.ContainsFunc(root.fields, func(f *ast.Field) bool { return c.fits(call, root, f, wanted) }) {
				return true
			}
		}
	}
	return false
}

func (c *Codec) fits(call *query.Call, root *root, f *ast.Field, wanted map[string]map[string]string) bool {
	found, visited := map[string]bool{}, map[string]bool{}
	look := func(coordinate string, f *ast.Field) {
		for name, value := range wanted[coordinate] {
			a := f.Arguments.ForName(name)
			if a == nil {
				return
			}
			sent, _ := call.Value(a.Value)
			if !slices.Contains(codec.Texts(sent), value) {
				return
			}
		}
		found[coordinate] = true
	}
	var below func(kind string, set ast.SelectionSet)
	below = func(kind string, set ast.SelectionSet) {
		for _, s := range set {
			switch s := s.(type) {
			case *ast.Field:
				coordinate := kind + "." + s.Name
				look(coordinate, s)
				below(base(c.index.Fields[coordinate]), s.SelectionSet)
			case *ast.InlineFragment:
				on := kind
				if s.TypeCondition != "" {
					on = s.TypeCondition
				}
				below(on, s.SelectionSet)
			case *ast.FragmentSpread:
				if of := call.Fragment(s.Name); of != nil && !visited[s.Name] {
					visited[s.Name] = true
					below(of.TypeCondition, of.SelectionSet)
				}
			}
		}
	}
	look(root.id, f)
	below(root.kind, f.SelectionSet)
	for coordinate := range wanted {
		if !found[coordinate] {
			return false
		}
	}
	return true
}
