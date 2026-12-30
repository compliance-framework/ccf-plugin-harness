package graphql

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/validator"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/internal/query"
	"github.com/compliance-framework/ccf-plugin-harness/internal/said"
)

// What a client that knows the schema can make of an operation. A parameter is an argument: one of the root field by its
// name, such as login, and one of a field that the scope lists by its coordinate too, such as Organization.teams.first.

// param is an argument that an operation can be asked with.
type param struct {
	name       string // of the parameter
	coordinate string // of the field; that of the root is the operation
	def        *ast.ArgumentDefinition
}

func (c *Codec) params(id string) []param {
	op, scoped := c.operations[id]
	if !scoped {
		return nil
	}
	var out []param
	fields := slices.DeleteFunc(slices.Clone(op.Fields), func(coordinate string) bool { return c.fieldAt(coordinate) == c.fieldAt(id) }) // the scope can list the root's too
	for _, coordinate := range append([]string{id}, fields...) {
		field, before := c.fieldAt(coordinate), coordinate+"."
		if coordinate == id {
			before = ""
		}
		for _, arg := range field.Arguments {
			out = append(out, param{before + arg.Name, coordinate, arg})
		}
	}
	return out
}

func (c *Codec) fieldAt(coordinate string) *ast.FieldDefinition {
	kind, name, _ := strings.Cut(coordinate, ".")
	def := c.rootType(kind)
	if def == nil {
		def = c.schema.Types[kind]
	}
	if def == nil {
		return nil
	}
	return def.Fields.ForName(name)
}

// variable is the name of the variable that Build has for a parameter.
func (p param) variable() string { return strings.ReplaceAll(p.name, ".", "_") }

func (p param) required() bool { return p.def.Type.NonNull && p.def.DefaultValue == nil }

// Params lists the arguments of a scoped operation, with values to try. Only what the schema itself shows is tried.
func (c *Codec) Params(id string) []codec.Param {
	var out []codec.Param
	for _, p := range c.params(id) {
		one := codec.Param{Name: p.name, In: "body/variables", Required: p.required()}
		one.Valid, one.Invalid = c.values(p.def.Type)
		out = append(out, one)
	}
	return out
}

func (c *Codec) values(t *ast.Type) (valid, invalid []any) {
	if t.Elem != nil {
		valid, invalid = c.values(t.Elem)
		for _, list := range [][]any{valid, invalid} {
			for i := range list {
				list[i] = []any{list[i]}
			}
		}
		return valid, invalid
	}
	def := c.schema.Types[t.NamedType]
	switch {
	case def == nil:
	case def.Kind == ast.Enum:
		for _, v := range def.EnumValues {
			valid = append(valid, v.Name)
		}
		return valid, []any{"NO_SUCH_VALUE"}
	case def.Kind == ast.InputObject:
		return nil, []any{"no object"}
	case def.Name == "Boolean":
		return []any{true, false}, []any{"no boolean"}
	case def.Name == "Int" || def.Name == "Float":
		return nil, []any{"no number"}
	case def.Name == "String" || def.Name == "ID":
		return nil, []any{true}
	}
	return nil, nil // nobody says what a scalar of the vendor's own holds
}

// Needs tells whether an operation cannot be called without an argument.
func (c *Codec) Needs(id string) bool {
	return slices.ContainsFunc(c.params(id), func(p param) bool { return p.coordinate == id && p.required() })
}

// Untried lists the arguments that Params gives no value for.
func (c *Codec) Untried(id string) []string {
	var out []string
	for _, p := range c.Params(id) {
		if !p.Required && len(p.Valid) == 0 {
			out = append(out, "query/"+p.Name)
		}
	}
	return out
}

// Errors lists the statuses that the specification declares for an operation: a schema has none.
func (c *Codec) Errors(string) []int { return nil }

// Build writes a document that asks an operation with these parameters, and for as little as can be: the way to each
// field that has one of them, and __typename. The request has no Base and no credential.
func (c *Codec) Build(id string, params map[string]any) (*codec.Request, error) {
	if _, scoped := c.operations[id]; !scoped {
		return nil, fmt.Errorf("%s is not in the scope", id)
	}
	b := builder{Codec: c, id: id, given: params, variables: map[string]any{}}
	known, targets := map[string]bool{}, map[string]bool{}
	for _, p := range c.params(id) {
		if _, given := params[p.name]; given {
			known[p.name] = true
			targets[p.coordinate] = true
		}
	}
	for _, name := range slices.Sorted(maps.Keys(params)) {
		if !known[name] {
			return nil, fmt.Errorf("%s has no argument %s", id, name)
		}
	}
	kind, name, _ := strings.Cut(id, ".")
	field := c.fieldAt(id)
	asks, selection := name+b.arguments(id), typename
	for _, target := range slices.Sorted(maps.Keys(targets)) {
		if target == id {
			continue
		}
		way, there := c.way(id, field.Type.Name(), target, map[string]bool{})
		if !there {
			return nil, fmt.Errorf("the scope of %s has no way to %s", id, target)
		}
		selection += " " + b.write(way)
	}
	if c.schema.Types[field.Type.Name()].IsLeafType() {
		selection = ""
	} else {
		selection = " { " + selection + " }"
	}
	text := strings.ToLower(kind) + " "
	body := " { " + asks + selection + " }"
	if len(b.declared) > 0 {
		text += "(" + strings.Join(b.declared, ", ") + ")"
	}
	return c.request(text+body, b.variables)
}

func (c *Codec) request(document string, variables map[string]any) (*codec.Request, error) {
	body, err := json.Marshal(map[string]any{"query": document, "variables": variables})
	if err != nil {
		return nil, err
	}
	return &codec.Request{Method: http.MethodPost, Path: c.path, Header: http.Header{"Content-Type": {"application/json"}}, Body: body}, nil
}

type builder struct {
	*Codec
	id        string
	given     map[string]any
	declared  []string // the variables with their types
	variables map[string]any
}

// arguments writes those of a field that have a value.
func (b *builder) arguments(coordinate string) string {
	var out []string
	for _, p := range b.params(b.id) {
		value, given := b.given[p.name]
		if p.coordinate != coordinate || !given {
			continue
		}
		name := p.variable()
		if _, there := b.variables[name]; !there {
			b.declared = append(b.declared, "$"+name+": "+p.def.Type.String())
			b.variables[name] = value
		}
		out = append(out, p.def.Name+": $"+name)
	}
	if out == nil {
		return ""
	}
	return "(" + strings.Join(out, ", ") + ")"
}

// step is one field on the way to another, on the type that has it.
type step struct{ on, field string }

// way finds the fields that lead from an object of a type to a coordinate, through those that the scope lists and those
// that lead through pages.
func (c *Codec) way(id, from, to string, seen map[string]bool) ([]step, bool) {
	kinds := append([]string{from}, c.index.Possible[from]...)
	for _, kind := range kinds {
		if name, found := strings.CutPrefix(to, kind+"."); found {
			return []step{{kind, name}}, true
		}
	}
	for _, kind := range kinds {
		def := c.schema.Types[kind]
		if def == nil || seen[kind] {
			continue
		}
		seen[kind] = true
		for _, f := range def.Fields {
			if !c.leads(id, kind+"."+f.Name) {
				continue
			}
			if rest, found := c.way(id, f.Type.Name(), to, seen); found {
				return append([]step{{kind, f.Name}}, rest...), true
			}
		}
	}
	return nil, false
}

// leads tells whether a field gives objects that the scope has with an operation. That the subset has it is not enough: a
// type can be there for another one.
func (c *Codec) leads(id, coordinate string) bool {
	return c.paging[coordinate] || slices.Contains(c.operations[id].Fields, coordinate)
}

func (b *builder) write(way []step) string {
	inside := typename
	if len(way) > 1 {
		inside += " " + b.write(way[1:])
	}
	one := way[0]
	return "... on " + one.on + " { " + one.field + b.arguments(one.on+"."+one.field) + " { " + inside + " } }"
}

// Misfit says which of these parameters the schema does not allow, and what it wants.
func (c *Codec) Misfit(id string, params map[string]any) []string {
	var out []string
	known := map[string]any{}
	for _, p := range c.params(id) {
		if value, given := params[p.name]; given {
			known[p.name] = value
		} else if p.coordinate == id && p.required() {
			out = append(out, p.name+" is missing")
		}
	}
	for _, name := range slices.Sorted(maps.Keys(params)) {
		if _, there := known[name]; !there {
			out = append(out, name+" is no argument of "+id+", nor of a field that the scope lists with it, such as Organization.teams.first")
		}
	}
	if len(out) > 0 {
		return out
	}
	req, err := c.Build(id, known)
	if err != nil {
		return []string{err.Error()}
	}
	_, _, problems := c.Prepare(req)
	for _, p := range problems {
		out = append(out, strings.TrimPrefix(p.At, "body/variables/")+" "+p.Rule)
	}
	return out
}

// Document writes the request for a document of the client's own. Each variable in it gets the value of the parameter
// whose argument it is. value is asked for every such parameter.
func (c *Codec) Document(id, document string, value func(name string) (any, bool)) (*codec.Request, error) {
	req, err := c.request(document, nil)
	if err != nil {
		return nil, err
	}
	calls, _, err := query.Read(req.Body)
	if err != nil {
		return nil, errors.New("the text is no GraphQL document with one operation")
	}
	call := calls[0]
	if wrong := validator.ValidateWithRules(c.schema, call.Document, nil); len(wrong) > 0 {
		return nil, fmt.Errorf("the document breaks GraphQL's rule %s, at %d:%d", wrong[0].Rule, wrong[0].Locations[0].Line, wrong[0].Locations[0].Column)
	}
	names := map[string]string{} // of the parameters, by variable
	for _, field := range withArguments(call, nil) {
		for _, arg := range field.Arguments {
			if arg.Value.Kind != ast.Variable {
				continue
			}
			names[arg.Value.Raw] = c.nameOf(id, field, arg.Name)
		}
	}
	variables := map[string]any{}
	for _, v := range call.Operation.VariableDefinitions {
		name := names[v.Variable]
		if !slices.ContainsFunc(c.params(id), func(p param) bool { return p.name == name }) {
			return nil, fmt.Errorf("the variable $%s is no whole argument of %s or of a field that the scope lists with it: write its value into the document", said.Name(v.Variable), id)
		}
		if one, given := value(name); given {
			variables[v.Variable] = one
		}
	}
	return c.request(document, variables)
}

// nameOf is the parameter that an argument of a field is.
func (c *Codec) nameOf(id string, field *ast.Field, argument string) string {
	if field.ObjectDefinition == nil {
		return argument
	}
	_, name, _ := strings.Cut(id, ".")
	if kind := field.ObjectDefinition; (kind == c.schema.Query || kind == c.schema.Mutation) && field.Name == name {
		return argument
	}
	return field.ObjectDefinition.Name + "." + field.Name + "." + argument
}

// Sent gives the value with which a request asks for a parameter, wherever in the document it does.
func (c *Codec) Sent(id string, req *codec.Request, name string) (value any, was bool) {
	call, variables, problems := c.Prepare(req)
	if len(problems) > 0 {
		return nil, false
	}
	for _, field := range withArguments(call, variables) {
		values, _ := query.Arguments(c.schema, field.Definition, field, variables)
		for _, arg := range field.Arguments {
			if c.nameOf(id, field, arg.Name) != name {
				continue
			}
			if one, given := values[arg.Name]; given {
				return one, true
			}
		}
	}
	return nil, false
}

// PagingAt says how a client goes through the connection whose items an answer has at a place, such as /teams/nodes. Of a
// connection in the items of another it is the inner one, such as /teams/nodes/0/members/nodes.
func (c *Codec) PagingAt(id, place string) codec.Paging {
	def, coordinate := c.fieldAt(id), id
	var found codec.Paging
	if def == nil {
		return found
	}
	for name := range strings.SplitSeq(strings.Trim(place, "/"), "/") {
		if _, err := strconv.Atoi(name); err == nil || name == "" {
			continue
		}
		kind := def.Type.Name()
		found = codec.Paging{} // what is below the items is not in the pages of what is above them
		if c.pages[kind] && name == "nodes" {
			if def.Arguments.ForName("first") != nil && def.Arguments.ForName("after") != nil {
				before := ""
				if coordinate != id {
					before = coordinate + "."
				}
				found = codec.Paging{Cursor: before + "after", Size: before + "first", Next: "pageInfo"}
			}
			if def = c.nodesOf(kind); def == nil {
				return found
			}
			coordinate = kind + ".nodes"
			continue
		}
		coordinate = kind + "." + name
		if def = c.fieldAt(coordinate); def == nil {
			coordinate = c.ofOneType(id, kind, name)
			if def = c.fieldAt(coordinate); def == nil {
				return codec.Paging{}
			}
		}
	}
	return found
}

// ofOneType gives the coordinate of a field that an interface does not have and one of its types does, such as
// PullRequest.reviewThreads below Query.node. It is empty unless the operation has the field of exactly one of them.
func (c *Codec) ofOneType(id, kind, name string) string {
	def := c.schema.Types[kind]
	if def == nil || def.Kind != ast.Interface {
		return ""
	}
	found := ""
	for _, of := range c.schema.GetPossibleTypes(def) {
		if at := of.Name + "." + name; slices.Contains(c.operations[id].Fields, at) {
			if found != "" {
				return ""
			}
			found = at
		}
	}
	return found
}

// nodesOf is the field that gives the items of a connection. One that has only edges has it there.
func (c *Codec) nodesOf(kind string) *ast.FieldDefinition {
	if def := c.fieldAt(kind + ".nodes"); def != nil {
		return def
	}
	if edges := c.fieldAt(kind + ".edges"); edges != nil {
		return c.fieldAt(edges.Type.Name() + ".node")
	}
	return nil
}

// Places lists where an answer of an operation has an object of a type, or the items of a list of them, but for those
// inside the items of another list. Without a type it is any list of objects. The place of the answer's own value is empty.
func (c *Codec) Places(id, kind string, list bool) []string {
	out := []string{}
	var look func(t *ast.Type, at string, on []string)
	look = func(t *ast.Type, at string, on []string) {
		name := t.Name()
		def := c.schema.Types[name]
		if def == nil || !def.IsCompositeType() || slices.Contains(on, name) {
			return
		}
		is := kind == "" || kind == name || slices.Contains(c.index.Possible[name], kind)
		if t.Elem != nil {
			if list && is {
				out = append(out, at)
			}
			return
		}
		if !list && is && kind != "" {
			out = append(out, at)
		}
		on = append(slices.Clip(on), name)
		for _, f := range def.Fields {
			switch coordinate := name + "." + f.Name; {
			case c.pages[name] && f.Name != "nodes" && (f.Name != "edges" || def.Fields.ForName("nodes") != nil):
			case c.pages[name] && f.Name == "edges":
				edge := c.schema.Types[f.Type.Name()]
				if edge != nil && edge.Fields.ForName("node") != nil {
					look(ast.ListType(edge.Fields.ForName("node").Type, nil), at+"/nodes", on)
				}
			case c.leads(id, coordinate):
				look(f.Type, at+"/"+f.Name, on)
			}
		}
	}
	if field := c.fieldAt(id); field != nil {
		look(field.Type, "", nil)
	}
	return out
}

var errNoData = errors.New("the answer has no data")

// View is an answer of GraphQL as somebody sees it who asks what it says of the vendor's objects.
type View struct {
	Data   any               // as the client got it
	Value  any               // of the operation's field, with the names of the schema: see Look
	Next   map[string]string // the cursor of the next page, by the parameter that takes it
	Errors int
	Apart  []string // the places that the query asks for in edges, and that nothing else in the answer says too
}

// Look reads an answer to a request for an operation. In Value every field has its own name and not the alias of the
// query, a connection has its items under nodes when the query asks for edges, and what leads through pages is left out,
// and so is __typename: no stored object has them.
func (c *Codec) Look(id string, req *codec.Request, body []byte) (*View, error) {
	v, err := codec.Decode(body)
	answer, isObject := v.(map[string]any)
	if err != nil || !isObject {
		return nil, errNoData
	}
	out := &View{Data: answer["data"], Next: map[string]string{}}
	if errs, there := answer["errors"]; there {
		list, _ := errs.([]any)
		out.Errors = max(1, len(list))
	}
	call, variables, problems := c.Prepare(req)
	data, _ := out.Data.(map[string]any)
	if len(problems) > 0 || data == nil {
		return out, nil
	}
	l := looker{judge: &judge{Codec: c, call: call, variables: variables}, id: id, next: out.Next}
	root, name, _ := strings.Cut(id, ".")
	kind := c.index.Roots[strings.ToLower(root)]
	for _, field := range call.Collect([]ast.SelectionSet{call.Operation.SelectionSet}, l.is(kind), variables) {
		if def := l.definition(kind, field); def != nil && field.Name == name {
			out.Value = l.value(def.Type, field, data[field.Key])
			out.Apart = l.apart(def.Type.Name(), field, "")
			break
		}
	}
	return out, nil
}

type looker struct {
	*judge
	id   string
	next map[string]string
}

func (l looker) value(t *ast.Type, field *query.Fields, v any) any {
	switch v := v.(type) {
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = l.value(t, field, item)
		}
		return out
	case map[string]any:
		if def := l.schema.Types[t.Name()]; def != nil && !def.IsLeafType() {
			return l.object(def, field, v)
		}
	}
	return v
}

func (l looker) object(def *ast.Definition, asked *query.Fields, value map[string]any) any {
	is := l.is(def.Name)
	if def.Kind != ast.Object {
		is = func(string) bool { return true }
		for _, f := range l.call.Collect(asked.Sets(), is, l.variables) {
			if kind, isText := value[f.Key].(string); isText && f.Name == typename {
				is = l.is(kind)
				break
			}
		}
	}
	out := map[string]any{}
	for _, f := range l.call.Collect(asked.Sets(), is, l.variables) {
		v, there := value[f.Key]
		if f.Name == typename || !there {
			continue
		}
		field := l.definition(def.Name, f)
		if field == nil {
			continue
		}
		if l.pages[def.Name] && f.Name == "pageInfo" {
			l.page(asked, f, v)
			continue
		}
		name := f.Name
		if _, twice := out[name]; twice {
			name = f.Key // the same field with other arguments
		}
		out[name] = l.value(field.Type, f, v)
	}
	if edges, there := out["edges"].([]any); there && l.pages[def.Name] {
		if _, too := out["nodes"]; !too {
			nodes := make([]any, len(edges))
			for i, edge := range edges {
				fields, _ := edge.(map[string]any)
				nodes[i] = fields["node"]
			}
			out["nodes"] = nodes
		}
		delete(out, "edges")
	}
	return out
}

// apart lists what a query asks for in the edges of its connections alone. Value does not have it, and the check of the
// answer has nothing to hold it against.
func (l looker) apart(kind string, asked *query.Fields, at string) []string {
	if def := l.schema.Types[kind]; def == nil || def.IsLeafType() {
		return nil
	}
	var out []string
	parts := map[string]*query.Fields{}
	for _, f := range l.collect(asked) {
		if l.pages[kind] && f.Name != "totalCount" {
			parts[f.Name] = f
		} else if gives := base(l.index.Fields[kind+"."+f.Name]); gives != "" {
			out = append(out, l.apart(gives, f, at+"/"+f.Name)...)
		} else if def := f.All[0].Definition; def != nil { // of a type that kind can be
			out = append(out, l.apart(def.Type.Name(), f, at+"/"+f.Name)...)
		}
	}
	nodes, edges := parts["nodes"], parts["edges"]
	if nodes != nil {
		out = append(out, l.apart(base(l.index.Fields[kind+".nodes"]), nodes, at+"/nodes")...)
	}
	if edges == nil {
		return out
	}
	cursors := parts["pageInfo"] != nil && slices.ContainsFunc(l.collect(parts["pageInfo"]), func(f *query.Fields) bool { return f.Name == "startCursor" || f.Name == "endCursor" })
	for _, f := range l.collect(edges) {
		switch in := at + "/edges/" + f.Name; {
		case f.Name == typename || f.Name == "cursor" && cursors:
		case f.Name == "node" && nodes != nil:
			out = append(out, l.beyond(nodes, f, in)...)
		case f.Name == "node":
			out = append(out, l.apart(base(l.index.Fields[base(l.index.Fields[kind+".edges"])+".node"]), f, at+"/nodes")...)
		default:
			out = append(out, in)
		}
	}
	return out
}

func (l looker) collect(asked *query.Fields) []*query.Fields {
	return l.call.Collect(asked.Sets(), func(string) bool { return true }, l.variables)
}

// beyond lists what one field asks for and the other does not. same leaves out what has arguments, and so it is here too.
func (l looker) beyond(nodes, node *query.Fields, at string) []string {
	var out []string
	for _, f := range l.collect(node) {
		in := at + "/" + f.Name
		i := slices.IndexFunc(l.collect(nodes), func(n *query.Fields) bool {
			return n.Name == f.Name && len(n.All[0].Arguments)+len(f.All[0].Arguments) == 0
		})
		switch {
		case f.Name == typename:
		case i < 0:
			out = append(out, in)
		default:
			out = append(out, l.beyond(l.collect(nodes)[i], f, in)...)
		}
	}
	return out
}

// page keeps the cursor that leads on from a page. asked is the field that gave the connection.
func (l looker) page(asked, info *query.Fields, value any) {
	have, _ := value.(map[string]any)
	more, cursor := false, ""
	for _, f := range l.call.Collect(info.Sets(), l.is("PageInfo"), l.variables) {
		switch f.Name {
		case "hasNextPage":
			more, _ = have[f.Key].(bool)
		case "endCursor":
			cursor, _ = have[f.Key].(string)
		}
	}
	name := l.nameOf(l.id, asked.All[0], "after")
	if _, there := l.next[name]; more && !there {
		l.next[name] = cursor
	}
}
