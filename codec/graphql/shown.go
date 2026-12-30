package graphql

import (
	"cmp"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/vektah/gqlparser/v2/ast"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/query"
)

// Shown implements codec.Shower. An answer with errors shows nothing: partial data beside them is what the vendor
// could give, and not what the operation answers with. A field that is null shows nothing either.
func (c *Codec) Shown(req *codec.Request, m codec.Match, resp *codec.Response) codec.Shown {
	var out codec.Shown
	v, err := codec.Decode(resp.Body)
	answer, _ := v.(map[string]any)
	data, _ := answer["data"].(map[string]any)
	errs, failed := answer["errors"]
	if err != nil || m.Status != codec.Scoped || resp.Status != http.StatusOK {
		return out
	}
	if failed {
		list, _ := errs.([]any)
		out.Errors = max(1, len(list))
		return out
	}
	j := c.judge(&findings{}, req)
	if j == nil {
		return out
	}
	kind := map[ast.Operation]string{ast.Query: "Query", ast.Mutation: "Mutation"}[j.call.Operation.Operation]
	root := c.index.Roots[strings.ToLower(kind)]
	for _, field := range j.call.Collect([]ast.SelectionSet{j.call.Operation.SelectionSet}, j.is(root), j.variables) {
		id := kind + "." + field.Name
		op, scoped := c.operations[id]
		def := j.definition(root, field)
		if !scoped || def == nil || !holds(data[field.Key]) {
			continue
		}
		j.shown = map[string]bool{root + "." + field.Name: true} // the scope can list it too
		j.has, j.seen, j.turns, j.from = map[string]bool{}, map[codec.ShownPage]bool{}, &turns{}, id
		j.at = within{}.field(around(j.call, field.All[0]))
		if j.text == "" {
			j.text = textOf(j.call)
		}
		j.value(def.Type, field, data[field.Key], "/data/"+field.Key)
		if !slices.Contains(out.Ops, id) {
			out.Ops = append(out.Ops, id)
		}
		for _, f := range op.Fields {
			if one := (codec.ShownField{Op: id, Field: f}); j.shown[f] && !slices.Contains(out.Fields, one) {
				out.Fields = append(out.Fields, one)
			}
		}
		for _, at := range slices.Sorted(maps.Keys(j.has)) {
			if one := (codec.ShownField{Op: id, Field: at}); !slices.Contains(out.Has, one) {
				out.Has = append(out.Has, one)
			}
		}
		if op.Pagination != contract.PaginationNone {
			for _, page := range slices.SortedFunc(maps.Keys(j.seen), func(a, b codec.ShownPage) int {
				return cmp.Or(comparePages(a.Page, b.Page), cmp.Compare(a.Place, b.Place))
			}) {
				page.Op = id
				out.Pages = append(out.Pages, page)
			}
		}
		if op.Pagination != contract.PaginationNone && j.turns.lists && !j.turns.told {
			out.Silent = append(out.Silent, id)
		}
		w := walk{Codec: c, call: j.call, scoped: map[string]bool{}, fields: map[string]bool{}, visited: map[string]bool{}, asked: map[codec.Page]bool{}}
		for _, one := range field.All {
			w.pages(id, base(c.index.Fields[root+"."+field.Name]), one)
			w.selection(base(c.index.Fields[root+"."+field.Name]), one.SelectionSet, false)
		}
		if len(w.asked) > 0 && !slices.Contains(out.Paged, id) {
			out.Paged = append(out.Paged, id)
		}
	}
	slices.Sort(out.Ops)
	return out
}

// holds tells whether a value has anything in it. A list of nothing but nulls has not, such as the answer to ids that
// nobody has. An empty list is an answer.
func holds(v any) bool {
	list, isList := v.([]any)
	return v != nil && (!isList || len(list) == 0 || slices.ContainsFunc(list, holds))
}

// step is what a field adds to a place. The nodes of a connection are at one place, whichever way a query asks for them.
func (c *Codec) step(kind, field string) string {
	switch {
	case c.pages[kind] && field == "edges":
		return "/nodes"
	case field == "node" && c.paging[kind+".node"]:
		return ""
	}
	return "/" + field
}

// deepest is how far below an operation a field is looked for.
const deepest = 12

// Reads finds the places at which an answer of an operation can have a field whose path ends with these names, such as
// /teams/nodes/name for teams and name: those nearest to the top. A place is one that Shown has.
func (c *Codec) Reads(id string, names []string) []string {
	kind, name, _ := strings.Cut(id, ".")
	type spot struct{ at, short, kind string } // short leaves out the nodes of the connections
	level := []spot{{kind: base(c.index.Fields[c.index.Roots[strings.ToLower(kind)]+"."+name])}}
	end, visits := "/"+strings.Join(names, "/"), map[string]int{}
	for range deepest {
		var next []spot
		found := map[string]bool{}
		for _, p := range level {
			if visits[p.kind]++; visits[p.kind] > len(names)+1 {
				continue // or else a type that holds itself has no end
			}
			kinds := append([]string{p.kind}, c.index.Possible[p.kind]...)
			for _, on := range kinds {
				def := c.schema.Types[on]
				if def == nil {
					continue
				}
				for _, f := range def.Fields {
					gives, step := c.schema.Types[f.Type.Name()], c.step(on, f.Name)
					leaf := gives == nil || gives.IsLeafType()
					if !leaf && !c.paging[on+"."+f.Name] && !slices.ContainsFunc(kinds, func(k string) bool { return slices.Contains(c.operations[id].Fields, k+"."+f.Name) }) {
						continue // the subset has it for another operation
					}
					one := spot{p.at + step, p.short + step, f.Type.Name()}
					if c.pages[on] && step == "/nodes" {
						one.short = p.short
					}
					if strings.HasSuffix(one.at, end) || strings.HasSuffix(one.short, end) {
						found[one.at] = true
					}
					if !leaf {
						next = append(next, one)
					}
				}
			}
		}
		if len(found) > 0 {
			return slices.Sorted(maps.Keys(found))
		}
		level = next
	}
	return nil
}

// show keeps the coordinate of a field that an answer has, and its place.
func (j *judge) show(kind string, field *query.Fields) {
	if j.shown == nil {
		return
	}
	j.shown[kind+"."+field.Name], j.has[j.place] = true, true
	for _, one := range field.All {
		if one.ObjectDefinition != nil { // the scope can name the interface
			j.shown[one.ObjectDefinition.Name+"."+field.Name] = true
		}
	}
}

// WhyUnknown implements codec.Explainer.
func (c *Codec) WhyUnknown(req *codec.Request) string {
	if req.Method != http.MethodPost {
		return "the harness reads GraphQL in the body of a POST only"
	}
	calls, _, err := query.Read(req.Body)
	if unread, ok := errors.AsType[*query.UnreadError](err); ok {
		return unread.Error()
	}
	for _, call := range calls {
		for _, root := range c.roots(call) {
			if root.unknown {
				return "the schema has no " + root.id
			}
		}
	}
	return ""
}
