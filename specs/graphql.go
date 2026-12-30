package specs

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/vektah/gqlparser/v2/ast"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/sdl"
)

const stripDeprecated = "graphql-strip-deprecated"

// graphQL is a GraphQL schema that was read.
type graphQL struct {
	schema   *ast.Schema
	stripped bool // it had @deprecated, which is left out
}

func parseGraphQL(data []byte) (*graphQL, error) {
	schema, stripped, err := sdl.Load(data)
	if err != nil {
		return nil, fmt.Errorf("the specification is not OpenAPI 3, and cannot be read as a GraphQL schema: %w", err)
	}
	return &graphQL{schema, stripped}, nil
}

// root gives the type and the name of the root field of an operation's id, such as Query.organization. The
// schema can call its root types otherwise. The type is nil when the schema has no such field.
func (g *graphQL) root(id string) (*ast.Definition, *ast.FieldDefinition) {
	kind, name, _ := strings.Cut(id, ".")
	def := map[string]*ast.Definition{"Query": g.schema.Query, "Mutation": g.schema.Mutation}[kind]
	if def == nil || def.Fields.ForName(name) == nil || strings.HasPrefix(name, "__") {
		return nil, nil
	}
	return def, def.Fields.ForName(name)
}

// index lists what the whole schema has, but for GraphQL's own types.
func (g *graphQL) index() ([]byte, error) {
	x := contract.Index{Format: contract.FormatGraphQL, Roots: map[string]string{}, Fields: map[string]string{}, Kinds: map[string]string{}, Possible: map[string][]string{}}
	for name, def := range map[string]*ast.Definition{"query": g.schema.Query, "mutation": g.schema.Mutation, "subscription": g.schema.Subscription} {
		if def != nil {
			x.Roots[name] = def.Name
		}
	}
	for _, def := range sdl.Types(g.schema) {
		x.Kinds[def.Name] = string(def.Kind)
		if def.IsAbstractType() {
			x.Possible[def.Name] = g.possible(def)
		}
		if def.Kind == ast.Object || def.Kind == ast.Interface {
			for _, f := range def.Fields {
				if !strings.HasPrefix(f.Name, "__") {
					x.Fields[def.Name+"."+f.Name] = f.Type.String()
				}
			}
		}
	}
	return writeIndex(&x)
}

// writeIndex writes an index with one line for each type, so that a schema with thousands of fields gives a file
// that somebody can look at, and a new version one line for each type that changed.
func writeIndex(x *contract.Index) ([]byte, error) {
	var out bytes.Buffer
	var err error
	entries := func(name string, lines [][]string, last bool) {
		fmt.Fprintf(&out, "  %q: {\n", name)
		for i, line := range lines {
			fmt.Fprintf(&out, "    %s", strings.Join(line, ", "))
			if i < len(lines)-1 {
				out.WriteString(",")
			}
			out.WriteString("\n")
		}
		out.WriteString("  }")
		if !last {
			out.WriteString(",")
		}
		out.WriteString("\n")
	}
	entry := func(name string, v any) string {
		data, failed := json.Marshal(v)
		err = errors.Join(err, failed)
		return fmt.Sprintf("%q: %s", name, data)
	}
	group := func(m map[string]string, of func(string) string) [][]string {
		var lines [][]string
		last := ""
		for _, name := range slices.Sorted(maps.Keys(m)) {
			if g := of(name); len(lines) == 0 || g != last {
				lines, last = append(lines, nil), g
			}
			lines[len(lines)-1] = append(lines[len(lines)-1], entry(name, m[name]))
		}
		return lines
	}
	fmt.Fprintf(&out, "{\n  \"format\": %q,\n", x.Format)
	entries("roots", group(x.Roots, func(string) string { return "" }), false)
	entries("fields", group(x.Fields, func(name string) string { kind, _, _ := strings.Cut(name, "."); return kind }), false)
	entries("kinds", group(x.Kinds, func(name string) string { return name[:1] }), false)
	var possible [][]string
	for _, name := range slices.Sorted(maps.Keys(x.Possible)) {
		possible = append(possible, []string{entry(name, x.Possible[name])})
	}
	entries("possible", possible, true)
	out.WriteString("}\n")
	return out.Bytes(), err
}

// Resolvers lists for each operation of a GraphQL schema the fields that an emulator can have a resolver for: those of the
// scope, and for a field of an interface that of each type which the scope has of it.
func Resolvers(data []byte, scope []contract.ScopeOperation) (map[string][]string, error) {
	g, err := parseGraphQL(data)
	if err != nil {
		return nil, err
	}
	k, err := g.reached(scope...)
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for _, op := range scope {
		var list []string
		for _, f := range op.Fields {
			kind, name, _ := strings.Cut(f, ".")
			if g.schema.Types[kind].Kind != ast.Interface {
				list = append(list, f)
				continue
			}
			for _, of := range g.possible(g.schema.Types[kind]) {
				if k.fields[of][name] {
					list = append(list, of+"."+name)
				}
			}
		}
		for _, f := range list {
			if !slices.Contains(out[op.ID], f) {
				out[op.ID] = append(out[op.ID], f)
			}
		}
	}
	return out, nil
}

// possible names the object types of an interface or a union.
func (g *graphQL) possible(def *ast.Definition) []string {
	out := []string{}
	for _, p := range g.schema.GetPossibleTypes(def) {
		if p != nil && p.Kind == ast.Object {
			out = append(out, p.Name)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// maxPossible is how many types an interface or a union can stand for and have all of them in a subset. GitHub's
// Node stands for hundreds, so of such a one the scope has to name those that are read.
const maxPossible = 50

// keeper takes a part out of a schema: the scoped root fields and coordinates, and whatever a query can reach
// from there without a further coordinate.
type keeper struct {
	*graphQL
	scoped map[string]bool            // the coordinates of the scope, Type.field
	named  map[string]bool            // the types that a coordinate names
	fields map[string]map[string]bool // the fields that are kept, by type
	types  map[string]bool            // the types that are kept
	given  map[string]bool            // those of them that a field gives, and not only a type that implements them
	err    error
}

// subset gives the SDL of what a scope needs. Whatever an operation lists under fields has to be reached from its
// root field: anything else could never be asked for.
func (g *graphQL) subset(scope []contract.ScopeOperation) ([]byte, error) {
	for _, op := range scope {
		k, err := g.reached(op)
		if err != nil {
			return nil, err
		}
		for _, f := range op.Fields {
			if kind, name, _ := strings.Cut(f, "."); !k.fields[kind][name] {
				return nil, fmt.Errorf("%s: %w", op.ID, g.unled(op, f))
			}
		}
	}
	k, err := g.reached(scope...)
	if err != nil {
		return nil, err
	}
	query, mutation := g.schema.Query, ""
	if len(k.fields[query.Name]) == 0 { // a schema has to have a query
		k.types[query.Name] = true
		k.keep(query, k.oneOf(query))
		k.settle()
	}
	if g.schema.Mutation != nil && k.types[g.schema.Mutation.Name] {
		mutation = g.schema.Mutation.Name
	}
	return sdl.Write(g.schema, query.Name, mutation, k.definitions()), k.err
}

// unled says why no query of an operation can ask for a coordinate: which fields the scope would have to list too, so that
// they lead to its type. Of several ways that is one of those with the fewest.
func (g *graphQL) unled(op contract.ScopeOperation, coordinate string) error {
	type step struct {
		kind    string
		given   bool // by a field, and not only as an interface of another type
		missing []string
	}
	kind, _, _ := strings.Cut(coordinate, ".")
	_, root := g.root(op.ID)
	k := &keeper{graphQL: g, scoped: map[string]bool{}}
	for _, f := range op.Fields {
		k.scoped[f] = true
	}
	now, later, seen := []step{{kind: root.Type.Name(), given: true}}, []step(nil), map[string]bool{}
	for ; len(now) > 0; now, later = later, nil { // later has one field more than now
		for len(now) > 0 {
			at := now[0]
			now = now[1:]
			if at.kind == kind {
				return fmt.Errorf("nothing in its fields leads from the root field to %s: list %s too", coordinate, strings.Join(at.missing, ", "))
			}
			if id := fmt.Sprint(at.kind, at.given); seen[id] {
				continue
			} else {
				seen[id] = true
			}
			def := g.schema.Types[at.kind]
			if def.IsAbstractType() && at.given {
				for _, name := range g.possible(def) {
					now = append(now, step{name, true, at.missing})
				}
			}
			for _, name := range def.Interfaces {
				now = append(now, step{name, false, at.missing})
			}
			for _, f := range def.Fields {
				if def.Kind == ast.InputObject || strings.HasPrefix(f.Name, "__") || g.schema.Types[f.Type.Name()].IsLeafType() {
					continue
				}
				if k.wanted(def, f) {
					now = append(now, step{f.Type.Name(), true, at.missing})
				} else {
					later = append(later, step{f.Type.Name(), true, append(slices.Clone(at.missing), def.Name+"."+f.Name)})
				}
			}
		}
	}
	return fmt.Errorf("nothing in its fields leads from the root field to %s, and the schema has no way there", coordinate)
}

// Unlisted says which lists the operations of a scope reach and do not have, such as AccountCollection.nodes: a type that
// holds the page of a list and is no connection, and of which fields has nothing. Somebody can want its total alone, so this
// is no mistake for sure.
func Unlisted(x *contract.Index, scope []contract.ScopeOperation) []string {
	base := func(kind string) string { return strings.Trim(kind, "[]!") }
	var out []string
	for _, op := range scope {
		root, name, _ := strings.Cut(op.ID, ".")
		reached := []string{base(x.Fields[x.Roots[strings.ToLower(root)]+"."+name])}
		listed := map[string]bool{}
		for _, f := range op.Fields {
			kind, _, _ := strings.Cut(f, ".")
			reached, listed[kind] = append(reached, base(x.Fields[f])), true
		}
		slices.Sort(reached)
		for _, kind := range slices.Compact(reached) {
			if listed[kind] || x.Fields[kind+".pageInfo"] != "" || !slices.ContainsFunc([]string{"limit", "offset", "total", "totalCount", "count"}, func(name string) bool { return base(x.Fields[kind+"."+name]) == "Int" }) {
				continue
			}
			for _, f := range slices.Sorted(maps.Keys(x.Fields)) {
				if of, _, _ := strings.Cut(f, "."); of == kind && strings.HasPrefix(x.Fields[f], "[") && slices.Contains([]string{string(ast.Object), string(ast.Interface), string(ast.Union)}, x.Kinds[base(x.Fields[f])]) {
					out = append(out, op.ID+": nothing under fields is of "+kind+", so its list is not in the scope: list "+f+" too when the plugin reads it")
				}
			}
		}
	}
	return out
}

// reached follows some operations through the schema.
func (g *graphQL) reached(scope ...contract.ScopeOperation) (*keeper, error) {
	k := &keeper{graphQL: g, scoped: map[string]bool{}, named: map[string]bool{}, fields: map[string]map[string]bool{}, types: map[string]bool{}, given: map[string]bool{}}
	for _, op := range scope {
		if what, ok := g.offers(op); !ok {
			return nil, &UnknownOperationError{ID: what}
		}
		for _, f := range op.Fields {
			kind, _, _ := strings.Cut(f, ".")
			k.scoped[f], k.named[kind] = true, true
		}
	}
	for _, op := range scope {
		def, field := g.root(op.ID)
		k.types[def.Name] = true
		k.keep(def, field)
	}
	k.settle()
	return k, k.err
}

func (k *keeper) settle() {
	for k.err == nil && k.agree() {
		// until nothing more is kept
	}
}

// offers tells whether the schema has what an operation of the scope names, and what it does not have.
func (g *graphQL) offers(op contract.ScopeOperation) (what string, ok bool) {
	if def, _ := g.root(op.ID); def == nil {
		return op.ID, false
	}
	for _, f := range op.Fields {
		kind, name, _ := strings.Cut(f, ".")
		def := g.schema.Types[kind]
		if def == nil || def.Kind != ast.Object && def.Kind != ast.Interface || def.Fields.ForName(name) == nil {
			return f, false
		}
	}
	return "", true
}

// keep keeps a field, with what its arguments need and what it gives.
func (k *keeper) keep(def *ast.Definition, field *ast.FieldDefinition) {
	kept := k.fields[def.Name]
	if kept == nil {
		kept = map[string]bool{}
		k.fields[def.Name] = kept
	}
	if kept[field.Name] {
		return
	}
	kept[field.Name] = true
	for _, a := range field.Arguments {
		k.reach(a.Type.Name(), false)
	}
	k.reach(field.Type.Name(), true)
}

// reach keeps a type. With all it is one that a field gives, so what an interface or a union stands for is kept
// too.
func (k *keeper) reach(name string, all bool) {
	def := k.schema.Types[name]
	if def.IsAbstractType() && all && !k.given[name] {
		k.given[name] = true
		k.members(def)
	}
	if k.types[name] {
		return
	}
	k.types[name] = true
	switch def.Kind {
	case ast.InputObject:
		for _, f := range def.Fields {
			k.reach(f.Type.Name(), false)
		}
	case ast.Object, ast.Interface:
		for _, f := range def.Fields {
			if k.wanted(def, f) {
				k.keep(def, f)
			}
		}
		for _, i := range def.Interfaces {
			k.reach(i, false)
		}
	}
}

func (k *keeper) members(def *ast.Definition) {
	possible := k.possible(def)
	if len(possible) > maxPossible {
		all := possible
		if possible = slices.DeleteFunc(slices.Clone(all), func(name string) bool { return !k.named[name] }); len(possible) == 0 {
			k.err = fmt.Errorf("%s stands for %d types, and the scope names none of them: list what is read of each under fields, a leaf too, such as %s.%s",
				def.Name, len(all), all[0], k.oneOf(k.schema.Types[all[0]]).Name)
		}
	}
	for _, name := range possible {
		k.reach(name, true)
	}
}

// wanted tells whether a field is in the scope once its type is reached: a leaf, one that the scope names, and
// those that lead through the pages of a connection.
func (k *keeper) wanted(def *ast.Definition, field *ast.FieldDefinition) bool {
	return !strings.HasPrefix(field.Name, "__") && (k.schema.Types[field.Type.Name()].IsLeafType() || k.scoped[def.Name+"."+field.Name] || sdl.Paging(k.schema, def, field.Name))
}

// agree makes the types and their interfaces fit each other, and tells whether it kept something more. What an
// interface has, each of its types has to have, and a type without any field is none.
func (k *keeper) agree() bool {
	before := k.size()
	for _, name := range slices.Sorted(maps.Keys(k.types)) {
		def := k.schema.Types[name]
		if def.Kind != ast.Object && def.Kind != ast.Interface || k.isRoot(def) {
			continue
		}
		for _, i := range def.Interfaces {
			for _, f := range slices.Sorted(maps.Keys(k.fields[i])) {
				k.keep(def, def.Fields.ForName(f))
			}
		}
		if len(k.fields[name]) == 0 && (def.Kind == ast.Object || k.given[name]) { // everything in it needs a coordinate, and the scope has none
			k.keep(def, k.oneOf(def))
		}
	}
	for _, name := range sdl.Directives(k.schema, k.definitions()) {
		for _, a := range k.schema.Directives[name].Arguments {
			k.reach(a.Type.Name(), false)
		}
	}
	return k.size() > before
}

// oneOf gives a field of a type that has to have one: a leaf if there is any, and always the same.
func (k *keeper) oneOf(def *ast.Definition) *ast.FieldDefinition {
	leaf := func(f *ast.FieldDefinition) int {
		if k.schema.Types[f.Type.Name()].IsLeafType() {
			return 0
		}
		return 1
	}
	own := slices.DeleteFunc(slices.Clone(def.Fields), func(f *ast.FieldDefinition) bool { return strings.HasPrefix(f.Name, "__") })
	return slices.MinFunc(own, func(a, b *ast.FieldDefinition) int {
		return cmp.Or(cmp.Compare(leaf(a), leaf(b)), strings.Compare(a.Name, b.Name))
	})
}

// isRoot tells whether a type is where queries or mutations start. It has the scoped fields and no others, also
// when an interface that it implements has more.
func (k *keeper) isRoot(def *ast.Definition) bool {
	return def == k.schema.Query || def == k.schema.Mutation
}

func (k *keeper) size() int {
	n := len(k.types)
	for _, f := range k.fields {
		n += len(f)
	}
	return n
}

// definitions are the types that are kept, each with what is kept of it. An interface of which nothing is kept
// goes: no query of the scope can name it.
func (k *keeper) definitions() []*ast.Definition {
	here := func(name string) bool {
		return k.types[name] && (k.schema.Types[name].Kind != ast.Interface || len(k.fields[name]) > 0)
	}
	var out []*ast.Definition
	for _, def := range sdl.Types(k.schema) {
		if !here(def.Name) {
			continue
		}
		d := *def
		d.TypePositions = nil
		if d.Kind == ast.Object || d.Kind == ast.Interface {
			d.Fields = slices.DeleteFunc(slices.Clone(d.Fields), func(f *ast.FieldDefinition) bool { return !k.fields[d.Name][f.Name] })
		}
		d.Interfaces = slices.DeleteFunc(slices.Clone(d.Interfaces), func(name string) bool { return !here(name) || k.isRoot(def) })
		d.Types = slices.DeleteFunc(slices.Clone(d.Types), func(name string) bool { return !here(name) })
		out = append(out, &d)
	}
	return out
}

func (g *graphQL) format() string { return contract.FormatGraphQL }

// declares is false for every status: a schema knows the answer to a query and nothing of HTTP.
func (g *graphQL) declares(string, int) bool { return false }

// madeFor takes the scope out of the subset, which has to give the subset again.
func (g *graphQL) madeFor(scope []contract.ScopeOperation, spec *contract.Spec) error {
	again, err := g.subset(scope)
	if err != nil {
		return mismatch("%s: does not have what the scope needs: %v; run harness spec pin", spec.Subset.Path, err)
	}
	if !bytes.Equal(again, spec.SubsetData) {
		return mismatch("%s: was not made for the scope as it is now; run harness spec pin", spec.Subset.Path)
	}
	return nil
}

// derive takes the operations of a scope out of a schema. Its errors have no schema in it, so the envelope is
// checked by its template alone.
func (g *graphQL) derive(scope []contract.ScopeOperation, _ string) (*Derived, error) {
	out := &Derived{Format: contract.FormatGraphQL, Transforms: []string{}, UncheckedPatterns: []string{}}
	if g.stripped {
		out.Transforms = []string{stripDeprecated}
	}
	var err error
	if out.Subset, err = g.subset(scope); err != nil {
		return nil, err
	}
	if out.Index, err = g.index(); err != nil {
		return nil, err
	}
	if _, _, err := sdl.Load(out.Subset); err != nil {
		return nil, fmt.Errorf("the subset is not a valid schema: %w", err)
	}
	return out, nil
}
