package specs

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/vektah/gqlparser/v2/ast"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// version is what it is given: a schema does not say its version.
func (g *graphQL) version(name string) string { return name }

// list gives the fields of the root types. A schema says nothing of HTTP, so they have no method and no path.
func (g *graphQL) list() map[string]contract.SpecOperation {
	out := map[string]contract.SpecOperation{}
	for kind, def := range g.roots() {
		if def == nil {
			continue
		}
		for _, f := range def.Fields {
			if !strings.HasPrefix(f.Name, "__") {
				id := kind + "." + f.Name
				out[id] = contract.SpecOperation{ID: id, Summary: f.Description}
			}
		}
	}
	return out
}

func (g *graphQL) roots() map[string]*ast.Definition {
	return map[string]*ast.Definition{"Query": g.schema.Query, "Mutation": g.schema.Mutation, "Subscription": g.schema.Subscription}
}

// graphDiffer compares what one operation of a scope reaches in two schemas, or what all operations do. A place in it is written as a
// coordinate of the schema: Type.field, Type.field(argument:), Input.field, Enum.VALUE.
//
// What only a reader needs does not count: descriptions, the order of anything, and @deprecated. What another
// directive means only its vendor knows, so a change of one is breaking.
type graphDiffer struct {
	a, b    *graphQL
	op      string
	old     *keeper // the older version, for what the scope lets a query ask
	new     *keeper
	all     bool // there is no scope, so every field counts
	changes []contract.SpecChange
	listed  map[contract.SpecChange]bool
	done    map[string]bool
	todo    []func()
	uses    map[string]bool // whether a directive that is used has another definition now
	spent   *budget
	err     error
}

func newGraphDiffer(a, b *graphQL, op string, scoped map[string]bool, spent *budget) *graphDiffer {
	return &graphDiffer{a: a, b: b, op: op, old: &keeper{graphQL: a, scoped: scoped}, new: &keeper{graphQL: b, scoped: scoped}, all: scoped == nil,
		listed: map[contract.SpecChange]bool{}, done: map[string]bool{}, uses: map[string]bool{}, spent: spent}
}

func (g *graphQL) compare(newer versioned, op contract.ScopeOperation, spent *budget) ([]contract.SpecChange, error) {
	b, ok := newer.(*graphQL)
	if !ok {
		return nil, &UnreadableError{op.ID, errors.New("is in two versions of different formats")}
	}
	if err := reachable(op, g, b); err != nil {
		return nil, err
	}
	scoped := map[string]bool{}
	for _, f := range op.Fields {
		scoped[f] = true
	}
	d := newGraphDiffer(g, b, op.ID, scoped, spent)
	x, before := g.root(op.ID)
	y, after := b.root(op.ID)
	if x.Name != y.Name { // a fragment on it names it
		d.add(contract.ResponseFieldChanged, x.Name, true)
	}
	d.field(x.Name, before, after)
	if d.settle(); d.err != nil {
		return nil, &UnreadableError{op.ID, d.err}
	}
	return d.changes, nil
}

// compareAll compares each type once, as a query can go from everywhere to nearly everywhere. A place is listed with the
// operation that leads to it in the fewest steps, a query before a mutation and that before a subscription.
func (g *graphQL) compareAll(newer versioned, ids []string, spent *budget) (*wideDiff, error) {
	b, ok := newer.(*graphQL)
	if !ok {
		return nil, &UnreadableError{"the newer version", errors.New("has another format")}
	}
	d := newGraphDiffer(g, b, "", nil, spent)
	ids = slices.Clone(ids)
	slices.SortStableFunc(ids, func(x, y string) int { return strings.Index("QMS", x[:1]) - strings.Index("QMS", y[:1]) })
	for _, id := range ids {
		d.op = id
		kind, name, _ := strings.Cut(id, ".")
		x, y := g.roots()[kind], b.roots()[kind]
		before, after := x.Fields.ForName(name), y.Fields.ForName(name)
		if x.Name != y.Name {
			d.add(contract.ResponseFieldChanged, x.Name, true)
		}
		d.field(x.Name, before, after)
	}
	d.settle()
	out := &wideDiff{changes: d.changes}
	out.notes = d.leftOut()
	if d.err != nil {
		return nil, &UnreadableError{"the two schemas", d.err}
	}
	return out, nil
}

// uncompared has nothing to say of the operations of a scope. What is left out of a whole schema compareAll finds.
func (g *graphQL) uncompared(versioned, []string, bool, *budget) ([]string, error) { return nil, nil }

// leftOut names what differs and is in no answer and no argument: what a query, or the schema itself, says with a
// directive, and the types that no operation leads to.
func (d *graphDiffer) leftOut() []string {
	var out []string
	note := func(what string, names []string) {
		if len(names) > 0 {
			out = append(out, leftOut(what+short(names[0]), len(names)-1))
		}
	}
	whole := func(def *ast.DirectiveDefinition) string {
		if def == nil {
			return ""
		}
		places := make([]string, len(def.Locations))
		for i, l := range def.Locations {
			places[i] = string(l)
		}
		slices.Sort(places)
		return definition(def) + fmt.Sprint(places, def.IsRepeatable)
	}
	var names []string
	for _, name := range keys(d.a.schema.Directives, d.b.schema.Directives) {
		if whole(d.a.schema.Directives[name]) != whole(d.b.schema.Directives[name]) && !d.uses[name] {
			names = append(names, "@"+name)
		}
	}
	note("", names)
	apart := newGraphDiffer(d.a, d.b, "", nil, d.spent)
	if apart.directives(d.a.schema.SchemaDirectives, d.b.schema.SchemaDirectives) {
		out = append(out, leftOut("the directives of the schema itself", 0))
	}
	was, is := d.a.led(), d.b.led()
	names = nil
	for _, name := range keys(d.a.schema.Types, d.b.schema.Types) {
		x, y := d.a.schema.Types[name], d.b.schema.Types[name]
		if was[name] || is[name] {
			continue
		}
		apart.changes, apart.listed = nil, map[contract.SpecChange]bool{}
		if x != nil && y != nil {
			apart.done = map[string]bool{}
			apart.alone(x, y)
		}
		if x == nil || y == nil || len(apart.changes) > 0 {
			names = append(names, name)
		}
	}
	note("types that no operation leads to: ", names)
	if d.err == nil {
		d.err = apart.err
	}
	return out
}

// alone compares two types and nothing that they lead to.
func (d *graphDiffer) alone(x, y *ast.Definition) {
	if x.Kind == ast.InputObject {
		d.inputType(x.Name)
	} else {
		d.output(x.Name, true)
	}
	d.todo = nil
}

// led gives the types that a schema's operations lead to, those of an interface included.
func (g *graphQL) led() map[string]bool {
	out := map[string]bool{}
	var todo []string
	add := func(name string) {
		if !out[name] {
			out[name] = true
			todo = append(todo, name)
		}
	}
	for _, def := range g.roots() {
		if def != nil {
			add(def.Name)
		}
	}
	for len(todo) > 0 {
		def := g.schema.Types[todo[0]]
		todo = todo[1:]
		if def == nil {
			continue
		}
		for _, f := range def.Fields {
			add(f.Type.Name())
			for _, a := range f.Arguments {
				add(a.Type.Name())
			}
		}
		for _, name := range slices.Concat(def.Interfaces, g.possible(def)) {
			add(name)
		}
	}
	return out
}

// settle runs what was put off, and what comes to it.
func (d *graphDiffer) settle() {
	for len(d.todo) > 0 && d.err == nil {
		next := d.todo[0]
		d.todo = d.todo[1:]
		next()
	}
}

// wanted tells whether a field counts: each one, or what the scope lets a query ask.
func (d *graphDiffer) wanted(k *keeper, def *ast.Definition, f *ast.FieldDefinition) bool {
	return d.all || k.wanted(def, f)
}

// reachable refuses a scope with a coordinate that neither version has, or that nothing leads to in either:
// nothing would be said of it.
func reachable(op contract.ScopeOperation, older, newer *graphQL) error {
	reached := map[string]bool{}
	for _, g := range []*graphQL{older, newer} {
		own := op
		own.Fields = slices.DeleteFunc(slices.Clone(op.Fields), func(f string) bool {
			_, ok := g.offers(contract.ScopeOperation{ID: op.ID, Fields: []string{f}})
			return !ok
		})
		k, err := g.reached(own)
		if err != nil && g == older { // the newer one may have lost the types that the scope names, which is a change
			return &UnreadableError{op.ID, err}
		}
		for _, f := range own.Fields {
			kind, name, _ := strings.Cut(f, ".")
			reached[f] = reached[f] || k.fields[kind][name]
		}
	}
	for _, f := range op.Fields {
		if there, known := reached[f]; !known {
			return &UnknownOperationError{ID: f}
		} else if !there {
			g := older
			if _, has := older.offers(contract.ScopeOperation{ID: op.ID, Fields: []string{f}}); !has {
				g = newer
			}
			return &UnreadableError{op.ID, g.unled(op, f)}
		}
	}
	return nil
}

func (d *graphDiffer) add(change, at string, breaking bool) {
	c := contract.SpecChange{Change: change, At: at, Breaking: breaking}
	if d.listed[c] {
		return
	}
	if d.err = cmp.Or(d.err, d.spent.list(len(at))); d.err != nil {
		return
	}
	d.listed[c] = true
	c.Op = d.op
	d.changes = append(d.changes, c)
}

// look counts a place that is compared. All operations share one walk, which has only the limit of all.
func (d *graphDiffer) look(at string) {
	step := d.spent.step
	if d.all {
		step = d.spent.stepOfAll
	}
	d.err = cmp.Or(d.err, step(1+len(at)/100))
}

// once runs a comparison of two types later, and only the first time that it is asked for. Types refer to each
// other in circles.
func (d *graphDiffer) once(key string, run func()) {
	if !d.done[key] {
		d.done[key] = true
		op := d.op
		d.todo = append(d.todo, func() { d.op = op; run() })
	}
}

// field compares a field of the type on, which is in both.
func (d *graphDiffer) field(on string, before, after *ast.FieldDefinition) {
	at := on + "." + before.Name
	d.look(at)
	if before.Type.String() != after.Type.String() || d.directives(before.Directives, after.Directives) {
		d.add(contract.ResponseFieldChanged, at, true)
	}
	for _, name := range namesOf(before.Arguments, after.Arguments, func(a *ast.ArgumentDefinition) string { return a.Name }) {
		d.input(at+"("+name+":)", argument(before.Arguments.ForName(name)), argument(after.Arguments.ForName(name)))
	}
	if name := before.Type.Name(); name == after.Type.Name() {
		d.once("output "+name, func() { d.output(name, true) })
	}
}

// output compares a type that an answer has. With given a field has that type, and it is not only an interface
// of one that a field has: then what it stands for can come as well.
func (d *graphDiffer) output(name string, given bool) {
	x, y := d.a.schema.Types[name], d.b.schema.Types[name]
	if y == nil {
		return // nothing refers to it any more, which is listed where it was referred to
	}
	if x.Kind != y.Kind || d.directives(x.Directives, y.Directives) {
		d.add(contract.ResponseFieldChanged, name, true)
	}
	if x.Kind == ast.Enum && y.Kind == ast.Enum {
		d.values(x, y, contract.ResponseFieldChanged, true)
		return
	}
	if !x.IsCompositeType() || !y.IsCompositeType() {
		return
	}
	for _, f := range namesOf(x.Fields, y.Fields, func(f *ast.FieldDefinition) string { return f.Name }) {
		before, after := x.Fields.ForName(f), y.Fields.ForName(f)
		was, is := before != nil && d.wanted(d.old, x, before), after != nil && d.wanted(d.new, y, after)
		switch {
		case was && after == nil:
			d.add(contract.ResponseFieldRemoved, name+"."+f, true)
		case was:
			d.field(name, before, after)
		case is: // whoever asks for it knows the newer version
			d.add(contract.ResponseFieldAdded, name+"."+f, false)
		}
	}
	for _, i := range namesOf(x.Interfaces, y.Interfaces, func(s string) string { return s }) {
		if !slices.Contains(y.Interfaces, i) {
			d.add(contract.ResponseFieldRemoved, name+" implements "+i, true) // a fragment on it fits no more
		} else if !slices.Contains(x.Interfaces, i) {
			d.add(contract.ResponseFieldAdded, name+" implements "+i, false)
		} else {
			d.once("interface "+i, func() { d.output(i, false) })
		}
	}
	if given && x.IsAbstractType() && y.IsAbstractType() {
		d.members(name, d.a.possible(x), d.b.possible(y))
	}
}

// members compares what an interface or a union stands for. When that is more than a subset can hold, it is the
// types that the scope names.
func (d *graphDiffer) members(name string, was, is []string) {
	if len(was) > maxPossible && !d.all {
		named := func(list []string) []string {
			return slices.DeleteFunc(slices.Clone(list), func(kind string) bool {
				for f := range d.old.scoped {
					if strings.HasPrefix(f, kind+".") {
						return false
					}
				}
				return true
			})
		}
		was, is = named(was), named(is)
	}
	for _, kind := range namesOf(was, is, func(s string) string { return s }) {
		if !slices.Contains(is, kind) || !slices.Contains(was, kind) {
			d.add(contract.ResponseFieldChanged, name+" = "+kind, true)
			continue
		}
		d.once("output "+kind, func() { d.output(kind, true) })
	}
}

// input is an argument, or a field of an input type.
type input struct {
	kind       *ast.Type
	fallback   *ast.Value
	directives ast.DirectiveList
}

func argument(a *ast.ArgumentDefinition) *input {
	if a == nil {
		return nil
	}
	return &input{a.Type, a.DefaultValue, a.Directives}
}

func (d *graphDiffer) input(at string, before, after *input) {
	d.look(at)
	switch {
	case before == nil:
		d.add(contract.ParamAdded, at, after.kind.NonNull && after.fallback == nil)
		return
	case after == nil:
		d.add(contract.ParamRemoved, at, true)
		return
	}
	sameDefault, sameDirectives := literal(before.fallback) == literal(after.fallback), !d.directives(before.directives, after.directives)
	if before.kind.String() != after.kind.String() || !sameDefault || !sameDirectives {
		// A default for what had to be given before changes nothing for whoever gives it.
		harmless := sameDefault || before.fallback == nil && before.kind.NonNull
		d.add(contract.ParamChanged, at, !takesAll(after.kind, before.kind) || !harmless || !sameDirectives)
	}
	if name := before.kind.Name(); name == after.kind.Name() {
		d.once("input "+name, func() { d.inputType(name) })
	}
}

// takesAll tells whether one type takes every value, and every variable, of the other. GraphQL makes a list of a
// single value, and a Float of an Int, but does not let a variable of the one stand for the other.
func takesAll(newer, older *ast.Type) bool {
	if newer.NonNull && !older.NonNull || newer.NamedType != older.NamedType {
		return false
	}
	return newer.Elem == nil || takesAll(newer.Elem, older.Elem)
}

func (d *graphDiffer) inputType(name string) {
	x, y := d.a.schema.Types[name], d.b.schema.Types[name]
	if y == nil {
		return
	}
	if x.Kind != y.Kind || d.directives(x.Directives, y.Directives) {
		d.add(contract.ParamChanged, name, true)
	}
	if x.Kind == ast.Enum && y.Kind == ast.Enum {
		d.values(x, y, contract.ParamChanged, false)
	}
	if x.Kind != ast.InputObject || y.Kind != ast.InputObject {
		return
	}
	of := func(f *ast.FieldDefinition) *input {
		if f == nil {
			return nil
		}
		return &input{f.Type, f.DefaultValue, f.Directives}
	}
	for _, f := range namesOf(x.Fields, y.Fields, func(f *ast.FieldDefinition) string { return f.Name }) {
		d.input(name+"."+f, of(x.Fields.ForName(f)), of(y.Fields.ForName(f)))
	}
}

// values compares two enums. A value that is new harms nobody who sends one, and surprises whoever reads it.
func (d *graphDiffer) values(x, y *ast.Definition, change string, newBreaks bool) {
	for _, v := range namesOf(x.EnumValues, y.EnumValues, func(v *ast.EnumValueDefinition) string { return v.Name }) {
		before, after := x.EnumValues.ForName(v), y.EnumValues.ForName(v)
		if before == nil {
			d.add(change, x.Name+"."+v, newBreaks)
		} else if after == nil || d.directives(before.Directives, after.Directives) {
			d.add(change, x.Name+"."+v, true)
		}
	}
}

// directives tells whether two lists of them differ. One whose definition changed, or that is only in one of the
// versions, is listed once by its name, and not wherever it is used.
func (d *graphDiffer) directives(before, after ast.DirectiveList) bool {
	write := func(list ast.DirectiveList) string {
		var out []string
		for _, one := range list {
			another, known := d.uses[one.Name]
			if !known {
				another = definition(d.a.schema.Directives[one.Name]) != definition(d.b.schema.Directives[one.Name])
				d.uses[one.Name] = another
			}
			if another {
				d.add(contract.ResponseFieldChanged, "@"+one.Name, true)
				continue
			}
			var args []string
			for _, a := range one.Arguments {
				args = append(args, a.Name+":"+literal(a.Value))
			}
			slices.Sort(args)
			out = append(out, one.Name+"("+strings.Join(args, ",")+")")
		}
		slices.Sort(out)
		return strings.Join(out, " ")
	}
	return write(before) != write(after)
}

// definition writes the arguments of a directive in one way.
func definition(d *ast.DirectiveDefinition) string {
	if d == nil {
		return ""
	}
	args := []string{d.Name}
	for _, a := range d.Arguments {
		args = append(args, a.Name+": "+a.Type.String()+" = "+literal(a.DefaultValue))
	}
	slices.Sort(args[1:])
	return strings.Join(args, "\n")
}

// literal writes a value in one way, whatever the order of its fields is. Nothing and null differ.
func literal(v *ast.Value) string {
	if v == nil {
		return ""
	}
	if v.Kind != ast.ListValue && v.Kind != ast.ObjectValue {
		return v.String()
	}
	var out []string
	for _, c := range v.Children {
		out = append(out, c.Name+":"+literal(c.Value))
	}
	if v.Kind == ast.ObjectValue {
		slices.Sort(out)
		return "{" + strings.Join(out, ",") + "}"
	}
	return "[" + strings.Join(out, ",") + "]"
}

// namesOf gives the names in one list or the other, in order.
func namesOf[S ~[]E, E any](a, b S, name func(E) string) []string {
	all := map[string]bool{}
	for _, e := range slices.Concat(a, b) {
		if n := name(e); !strings.HasPrefix(n, "__") {
			all[n] = true
		}
	}
	return slices.Sorted(maps.Keys(all))
}
