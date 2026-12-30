// Package graphql judges the exchanges of a GraphQL API by its schema.
//
// An operation is a root field, such as Query.organization. The scope lists with it, as Type.field, every
// field below it that gives an object, an interface or a union. Leaves need no word of their own, and neither
// does what leads through the pages of a connection.
//
// What a client can do and this does not take: subscriptions, batches, persisted queries, @defer and @stream,
// queries in the address of a GET, and introspection. None of them passes. How a vendor counts the cost of a
// query is not modelled, because a schema does not say it. What a scalar of the vendor's own holds is not
// judged, for the same reason.
package graphql

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/vektah/gqlparser/v2/ast"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/query"
	"github.com/compliance-framework/ccf-plugin-harness/internal/sdl"
)

// Codec judges the exchanges of one GraphQL specification.
type Codec struct {
	id         string
	index      *contract.Index
	schema     *ast.Schema                        // the subset
	operations map[string]contract.ScopeOperation // the scoped ones
	paging     map[string]bool                    // the coordinates that lead through pages
	pages      map[string]bool                    // the types that are connections
	config     *contract.Config
	signIn     contract.SignIn
	faults     map[string]bool // those of the scope
	path       string          // where it is served
}

// New makes the codec of one specification of a contract folder.
func New(folder *contract.Folder, id string) (*Codec, error) {
	spec := folder.Specs[id]
	if spec == nil || spec.Format != contract.FormatGraphQL {
		return nil, fmt.Errorf("the contract has no GraphQL specification %s", id)
	}
	schema, _, err := sdl.Load(spec.SubsetData)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", spec.Subset.Path, err)
	}
	c := &Codec{id: id, index: spec.Index, schema: schema, operations: map[string]contract.ScopeOperation{}, config: folder.Config, signIn: folder.SignIn, faults: map[string]bool{}}
	c.connections()
	for _, route := range folder.Config.Routes {
		if route.Spec == id && c.path == "" {
			c.path = cmp.Or(route.Path, route.Prefix)
		}
	}
	for _, op := range folder.Scope.Operations {
		if op.Spec != id {
			continue
		}
		kind, name, _ := strings.Cut(op.ID, ".")
		root := map[string]*ast.Definition{"Query": schema.Query, "Mutation": schema.Mutation}[kind]
		if root == nil || root.Fields.ForName(name) == nil {
			return nil, fmt.Errorf("%s: does not have %s, which is in the scope; run harness spec pin", spec.Subset.Path, op.ID)
		}
		c.operations[op.ID] = op
	}
	for _, fault := range folder.Scope.Faults {
		c.faults[fault] = true
	}
	return c, nil
}

// connections finds, in the index, the types that are lists in pages, and the fields that lead through them. It
// has to come to what sdl.Paging says of the whole schema, by which the subset was made.
func (c *Codec) connections() {
	c.paging, c.pages = map[string]bool{}, map[string]bool{}
	const pageInfo = "PageInfo"
	for name, kind := range c.index.Kinds {
		if kind == string(ast.Object) && strings.TrimSuffix(c.index.Fields[name+".pageInfo"], "!") == pageInfo && (c.index.Fields[name+".nodes"] != "" || c.index.Fields[name+".edges"] != "") {
			c.pages[name] = true
		}
	}
	add := func(kind string, fields ...string) {
		for _, f := range fields {
			c.paging[kind+"."+f] = true
		}
	}
	for name := range c.pages {
		add(name, "pageInfo", "edges", "nodes", "totalCount")
		edge := base(c.index.Fields[name+".edges"])
		if c.index.Kinds[edge] == string(ast.Object) && c.index.Fields[edge+".node"] != "" && c.index.Fields[edge+".cursor"] != "" {
			add(edge, "node", "cursor")
		}
	}
	for coordinate := range c.index.Fields {
		if strings.HasPrefix(coordinate, pageInfo+".") {
			c.paging[coordinate] = true
		}
	}
}

// base takes the lists and the marks off a type, such as [Thing!]!.
func base(kind string) string { return strings.Trim(kind, "[]!") }

// Identify implements codec.Codec. Of a batch it is every operation of every document, so that nothing in it is
// overlooked.
func (c *Codec) Identify(req *codec.Request) codec.Match {
	if req.Method != "POST" {
		return codec.Match{}
	}
	calls, _, err := query.Read(req.Body)
	if err != nil {
		return codec.Match{}
	}
	m := codec.Match{Status: codec.Scoped, Path: c.path}
	ids, fields := map[string]bool{}, map[string]bool{}
	for _, call := range calls {
		roots := c.roots(call)
		if len(roots) == 0 {
			return codec.Match{}
		}
		for _, root := range roots {
			w := walk{Codec: c, call: call, scoped: map[string]bool{}, fields: fields, visited: map[string]bool{}, asked: map[codec.Page]bool{}}
			op, inScope := c.operations[root.id]
			for _, f := range op.Fields {
				w.scoped[f] = true
			}
			switch {
			case root.unknown:
				return codec.Match{}
			case root.kind == "": // __typename
			case !inScope:
				m.Status = codec.Unscoped
			}
			ids[root.id] = true
			for _, field := range root.fields {
				w.in = around(call, field)
				w.selection(root.kind, field.SelectionSet, inScope)
				w.in = ""
				w.pages(root.id, root.kind, field)
			}
			for one := range w.asked {
				if m.NextPage = true; !slices.Contains(m.Pages, one) {
					m.Pages = append(m.Pages, one)
				}
			}
		}
	}
	if len(fields) > 0 {
		m.Status = codec.Unscoped
	}
	m.Op, m.Fields = strings.Join(slices.Sorted(maps.Keys(ids)), "+"), slices.Sorted(maps.Keys(fields))
	slices.SortFunc(m.Pages, comparePages)
	return m
}

// root is a root field that an operation asks for, once or under several names.
type root struct {
	id      string
	kind    string // the type it gives; empty for __typename
	unknown bool   // it is not in the specification
	fields  []*ast.Field
}

const typename = "__typename"

// roots lists the root fields of a call. __typename counts only when there is nothing else.
func (c *Codec) roots(call *query.Call) []*root {
	kind := map[ast.Operation]string{ast.Query: "Query", ast.Mutation: "Mutation", ast.Subscription: "Subscription"}[call.Operation.Operation]
	var out []*root
	visited := map[string]bool{}
	var collect func(ast.SelectionSet)
	collect = func(set ast.SelectionSet) {
		for _, s := range set {
			switch s := s.(type) {
			case *ast.Field:
				id := kind + "." + s.Name
				i := slices.IndexFunc(out, func(r *root) bool { return r.id == id })
				if i < 0 {
					meta := kind == "Query" && (s.Name == "__schema" || s.Name == "__type")
					r := &root{id: id, kind: base(c.index.Fields[c.index.Roots[strings.ToLower(kind)]+"."+s.Name])}
					r.unknown = r.kind == "" && !meta && s.Name != typename || c.index.Roots[strings.ToLower(kind)] == ""
					if meta {
						r.kind = s.Name
					}
					out, i = append(out, r), len(out)
				}
				out[i].fields = append(out[i].fields, s)
			case *ast.InlineFragment:
				collect(s.SelectionSet)
			case *ast.FragmentSpread:
				if f := call.Fragment(s.Name); f != nil && !visited[s.Name] {
					visited[s.Name] = true
					collect(f.SelectionSet)
				}
			}
		}
	}
	collect(call.Operation.SelectionSet)
	if len(out) > 1 {
		out = slices.DeleteFunc(out, func(r *root) bool { return strings.HasSuffix(r.id, "."+typename) })
	}
	return out
}

// walk goes through what one root field selects.
type walk struct {
	*Codec
	call    *query.Call
	scoped  map[string]bool     // the coordinates of the operation
	fields  map[string]bool     // those that are selected and not scoped
	visited map[string]bool     // the fragments; each selects the same wherever it stands
	asked   map[codec.Page]bool // the pages after the first that it asks connections for, as codec.Match has them
	in      string              // the fields around the one that it is at, with their arguments
}

// selection goes through the selections on a type. inScope tells whether everything that led here is in the
// scope. Then a leaf of a type that the subset does not have is missing in the scope too: an interface can stand
// for more types than the scope names.
func (w *walk) selection(kind string, set ast.SelectionSet, inScope bool) {
	for _, s := range set {
		switch s := s.(type) {
		case *ast.Field:
			w.field(kind, s, inScope)
		case *ast.InlineFragment:
			on := kind
			if s.TypeCondition != "" {
				on = s.TypeCondition
			}
			w.selection(on, s.SelectionSet, inScope)
		case *ast.FragmentSpread:
			key := fmt.Sprint(s.Name, inScope)
			if f := w.call.Fragment(s.Name); f != nil && !w.visited[key] {
				w.visited[key] = true
				w.selection(f.TypeCondition, f.SelectionSet, inScope)
			}
		}
	}
}

func (w *walk) field(kind string, f *ast.Field, inScope bool) {
	coordinate := kind + "." + f.Name
	gives := base(w.index.Fields[coordinate])
	missing := inScope && w.index.Kinds[kind] != "" && w.schema.Types[kind] == nil
	if gives == "" { // __typename, or what the check of the request reports
		if missing && f.Name == typename {
			w.fields[coordinate] = true
		}
		return
	}
	w.pages(coordinate, gives, f)
	leaf := w.index.Kinds[gives] == string(ast.Scalar) || w.index.Kinds[gives] == string(ast.Enum) || w.index.Kinds[gives] == ""
	switch {
	case leaf:
		if missing {
			w.fields[coordinate] = true
		}
		return
	case !w.paging[coordinate] && !w.scoped[coordinate]:
		w.fields[coordinate] = true
		inScope = false
	}
	outer := w.in
	w.in += around(w.call, f)
	w.selection(gives, f.SelectionSet, inScope)
	w.in = outer
}

// pages looks whether a field asks a connection for a page after the first. A field of an interface is that of each type
// that it stands for: what an answer has is one of these.
func (w *walk) pages(coordinate, kind string, f *ast.Field) {
	if !w.Codec.pages[kind] {
		return
	}
	page := pageOf(w.call, f)
	if page.At == "" {
		return
	}
	page.List, page.In = coordinate, w.in
	w.asked[page] = true
	on, field, _ := strings.Cut(coordinate, ".")
	for _, one := range w.index.Possible[on] {
		page.List = one + "." + field
		w.asked[page] = true
	}
}

func comparePages(a, b codec.Page) int {
	return cmp.Or(cmp.Compare(a.List, b.List), cmp.Compare(a.Of, b.Of), cmp.Compare(a.At, b.At), cmp.Compare(a.In, b.In))
}

// around is what a field adds to Page.In.
func around(call *query.Call, f *ast.Field) string {
	arguments := map[string]any{}
	for _, a := range f.Arguments {
		if value, _ := call.Value(a.Value); value != nil {
			arguments[a.Name] = value
		}
	}
	return "/" + f.Name + asText(arguments)
}

// pageOf tells which page of which list a field asks for. The list is its own arguments, without what the fields around it say:
// a client can go on with an inner list by another way than it came.
func pageOf(call *query.Call, f *ast.Field) codec.Page {
	at, of := map[string]any{}, map[string]any{}
	for _, a := range f.Arguments {
		value, _ := call.Value(a.Value)
		switch {
		case value == nil || a.Name == "first" || a.Name == "last":
		case a.Name != "after" && a.Name != "before":
			of[a.Name] = value
		case value != "":
			at[a.Name] = value
		}
	}
	return codec.Page{Of: asText(of), At: asText(at), Filter: asText(of), Names: strings.Join(slices.Sorted(maps.Keys(of)), ", ")}
}

func asText(v map[string]any) string {
	if len(v) == 0 {
		return ""
	}
	out, _ := json.Marshal(v) // sorted by name
	return string(out)
}
