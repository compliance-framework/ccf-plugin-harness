package graphql

import (
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/vektah/gqlparser/v2/ast"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/oas"
	"github.com/compliance-framework/ccf-plugin-harness/internal/query"
)

// maxTries is how often a type is guessed in one answer. Interfaces in interfaces of which the query does not ask
// for __typename have more combinations than can be tried.
const maxTries = 10_000

// judge holds the data of an answer against the query.
type judge struct {
	*Codec
	*findings
	call      *query.Call
	variables map[string]any
	tries     *int
	shown     map[string]bool          // the coordinates that the answer has; nil: nobody asks
	has       map[string]bool          // the places that it has something at
	place     string                   // where the judge is, with the names of the schema
	seen      map[codec.ShownPage]bool // those of connections that say whether there is a next one
	turns     *turns                   // what the answer says of them all
	from      string                   // the field that the judge is in, as more has it
	at        within                   // the same with what is around it
	text      string                   // as codec.ShownPage has it in Query
}

// within is where a field is by the names and the arguments of the fields around it, with the items of their lists in place
// and without them in in. The outer ones leave out the field itself.
type within struct{ in, place, outerIn, outerPlace string }

func (w within) field(step string) within {
	return within{w.in + step, w.place + step, w.in, w.place}
}

// judge is nil for a request that is wrong itself: nothing tells then what the answer has to be.
func (c *Codec) judge(f *findings, req *codec.Request) *judge {
	calls, batch, err := query.Read(req.Body)
	if err != nil || batch {
		return nil
	}
	variables, problems := c.prepare(calls[0])
	if len(problems) > 0 {
		return nil
	}
	return &judge{Codec: c, findings: f, call: calls[0], variables: variables, tries: new(int)}
}

func (j *judge) wrong(at, rule string) { j.add(contract.ResBodyInvalid, at, rule) }

func (j *judge) data(data any) {
	fields, isObject := data.(map[string]any)
	if !isObject {
		j.wrong("/data", "must be an object")
		return
	}
	root := j.schema.Query
	if j.call.Operation.Operation == ast.Mutation {
		root = j.schema.Mutation
	}
	j.object(root.Name, nil, []ast.SelectionSet{j.call.Operation.SelectionSet}, fields, "/data")
}

// is tells whether an object of a type is what a fragment is on.
func (j *judge) is(kind string) func(string) bool {
	return func(on string) bool { return on == kind || slices.Contains(j.index.Possible[on], kind) }
}

// object checks an object of a known type. asked is the field that gave it; nil for the root.
func (j *judge) object(kind string, asked *query.Fields, sets []ast.SelectionSet, value map[string]any, at string) {
	fields := j.call.Collect(sets, j.is(kind), j.variables)
	known := map[string]bool{}
	for _, field := range fields {
		known[field.Key] = true
		in := at + "/" + field.Key
		v, there := value[field.Key]
		if !there {
			j.wrong(in, "is missing")
			continue
		}
		if field.Name == typename {
			if v != kind {
				j.wrong(in, "is not the type of the object")
			}
			continue
		}
		def := j.definition(kind, field)
		if def == nil {
			continue // the request is judged by the subset, which has every field of a query that is right
		}
		outer, from, was := j.place, j.from, j.at
		j.place, j.from = j.place+j.step(kind, field.Name), kind+"."+field.Name
		if v != nil {
			j.show(kind, field)
		}
		if j.seen != nil {
			j.at = j.at.field(around(j.call, field.All[0]))
		}
		j.value(def.Type, field, v, in)
		j.place, j.from, j.at = outer, from, was
	}
	for _, name := range slices.Sorted(maps.Keys(value)) {
		if !known[name] {
			j.wrong(at+"/"+oas.Escape(name), "was not asked for")
		}
	}
	if asked != nil && j.pages[kind] {
		j.connection(kind, asked, fields, value, at)
	}
}

// definition is that of the object's own type, or, for a type that the subset does not have, the one that the query
// asks by.
func (j *judge) definition(kind string, field *query.Fields) *ast.FieldDefinition {
	if def := j.schema.Types[kind]; def != nil {
		if f := def.Fields.ForName(field.Name); f != nil {
			return f
		}
	}
	return field.All[0].Definition
}

func (j *judge) value(t *ast.Type, field *query.Fields, v any, at string) {
	if v == nil {
		if t.NonNull {
			j.wrong(at, "must not be null")
		}
		return
	}
	if t.Elem != nil {
		list, isList := v.([]any)
		if !isList {
			j.wrong(at, "must be a list")
			return
		}
		place := j.at.place
		for i, item := range list {
			if j.seen != nil {
				j.at.place = place + "/" + strconv.Itoa(i)
			}
			j.value(t.Elem, field, item, at+"/"+strconv.Itoa(i))
		}
		j.at.place = place
		return
	}
	def := j.schema.Types[t.NamedType]
	if def == nil {
		return
	}
	if def.IsLeafType() {
		if rule := leaf(def, v); rule != "" {
			j.wrong(at, rule)
		}
		return
	}
	object, isObject := v.(map[string]any)
	switch {
	case !isObject:
		j.wrong(at, "must be an object")
	case def.Kind == ast.Object:
		j.object(def.Name, field, field.Sets(), object, at)
	default:
		j.abstract(def.Name, field, object, at)
	}
}

// abstract checks an object of an interface or a union. __typename says what it is, when the query asks for it. Or
// else it is right when it is right for one of the types that it can be.
func (j *judge) abstract(name string, field *query.Fields, value map[string]any, at string) {
	possible := j.index.Possible[name]
	for _, one := range j.call.Collect(field.Sets(), func(string) bool { return true }, j.variables) {
		kind, isText := value[one.Key].(string)
		if one.Name != typename || !isText {
			continue
		}
		if !slices.Contains(possible, kind) {
			j.wrong(at+"/"+one.Key, "is no type that "+name+" can be")
			return
		}
		j.object(kind, field, field.Sets(), value, at)
		return
	}
	var best []codec.Finding
	tried := map[string]bool{}
	for _, kind := range possible {
		fields := j.call.Collect(field.Sets(), j.is(kind), j.variables)
		var asks strings.Builder
		fits := len(fields) == len(value)
		for _, f := range fields {
			def := j.definition(kind, f)
			if def != nil {
				fmt.Fprintf(&asks, "%p %s %s;", f.All[0], f.Key, def.Type)
			}
			_, there := value[f.Key]
			fits = fits && there
		}
		if !fits || tried[asks.String()] { // two types of which the query asks the same are one here
			continue
		}
		tried[asks.String()] = true
		if *j.tries++; *j.tries > maxTries {
			j.wrong(at, "can be of too many types to try them all: ask for __typename")
			return
		}
		try := *j
		try.findings = &findings{}
		if j.shown != nil {
			try.shown, try.has, try.seen = map[string]bool{}, map[string]bool{}, map[codec.ShownPage]bool{}
		}
		try.object(kind, field, field.Sets(), value, at)
		if len(try.list) == 0 {
			maps.Copy(j.shown, try.shown)
			maps.Copy(j.has, try.has)
			maps.Copy(j.seen, try.seen)
			return
		}
		if best == nil || len(try.list) < len(best) {
			best = try.list
		}
	}
	if best == nil {
		j.wrong(at, "has not the fields that the query asks for of any type that "+name+" can be")
	}
	for _, one := range best {
		j.add(one.Kind, one.At, one.Rule)
	}
}

// leaf tells what is wrong with a scalar or an enum. What a scalar of the vendor's own holds nobody says.
func leaf(def *ast.Definition, v any) string {
	text, isText := v.(string)
	number, isNumber := v.(json.Number)
	_, isBool := v.(bool)
	ok := true
	switch {
	case def.Kind == ast.Enum:
		if !isText || def.EnumValues.ForName(text) == nil {
			return "is not a value of " + def.Name
		}
	case def.Name == "String" || def.Name == "ID":
		ok = isText
	case def.Name == "Boolean":
		ok = isBool
	case def.Name == "Float":
		ok = isNumber
	case def.Name == "Int":
		_, err := strconv.ParseInt(number.String(), 10, 32)
		ok = isNumber && err == nil
	}
	if !ok {
		return "is no " + def.Name
	}
	return ""
}

// turns is what an answer to an operation has of connections: one, and one that says whether there is a next page.
type turns struct{ lists, told bool }

// edge is one end of a page: whether there is more behind it, and the cursor that leads there.
type edge struct {
	more, cursor any
	asked        bool // for the cursor
}

// cursorOf is the cursor of the edge at an end of a page; nil when the query does not ask for it.
func (j *judge) cursorOf(edges *query.Fields, connection map[string]any, first bool) any {
	if edges == nil {
		return nil
	}
	list, _ := connection[edges.Key].([]any)
	if len(list) == 0 {
		return nil
	}
	one, _ := list[len(list)-1].(map[string]any)
	if first {
		one, _ = list[0].(map[string]any)
	}
	for _, f := range j.call.Collect(edges.Sets(), func(string) bool { return true }, j.variables) {
		if f.Name == "cursor" {
			return one[f.Key]
		}
	}
	return nil
}

// connection checks what one page of a list can show.
func (j *judge) connection(kind string, asked *query.Fields, fields []*query.Fields, value map[string]any, at string) {
	page := func(rule string) { j.add(contract.ResPagination, at, rule) }
	items := -1
	total, hasTotal := 0, false
	var end, start edge
	lists := map[string]*query.Fields{}
	for _, f := range fields {
		v := value[f.Key]
		switch f.Name {
		case "nodes", "edges":
			list, isList := v.([]any)
			if !isList {
				continue
			}
			if items >= 0 && items != len(list) {
				page("nodes and edges have not the same length")
			}
			items, lists[f.Name] = len(list), f
		case "totalCount":
			if n, isNumber := v.(json.Number); isNumber {
				i, err := strconv.Atoi(n.String())
				total, hasTotal = i, err == nil
			}
		case "pageInfo":
			info, _ := v.(map[string]any)
			for _, i := range j.call.Collect(f.Sets(), j.is("PageInfo"), j.variables) {
				switch i.Name {
				case "hasNextPage":
					end.more = info[i.Key]
				case "endCursor":
					end.cursor, end.asked = info[i.Key], true
				case "hasPreviousPage":
					start.more = info[i.Key]
				case "startCursor":
					start.cursor, start.asked = info[i.Key], true
				}
			}
		}
	}
	arguments := map[string]any{}
	if one := asked.All[0]; one.Definition != nil {
		arguments, _ = query.Arguments(j.schema, one.Definition, one, j.variables)
	}
	behind, direction := end, "after" // whoever goes from the end to the start finds the next page before this one
	backwards := arguments["last"] != nil && arguments["first"] == nil
	if backwards {
		behind, direction = start, "before"
	}
	if behind.cursor == nil { // the edges have them too
		behind.cursor = j.cursorOf(lists["edges"], value, backwards)
	}
	if j.seen != nil {
		more, told := behind.more.(bool)
		j.turns.lists, j.turns.told = true, j.turns.told || told
		if told {
			page := codec.ShownPage{Page: pageOf(j.call, asked.All[0]), Place: j.at.outerPlace, Query: j.text, More: more}
			page.List, page.In = j.from, j.at.outerIn
			if cursor, isText := behind.cursor.(string); isText && cursor != "" && more {
				page.Next = asText(map[string]any{direction: cursor})
			}
			j.seen[page] = true
		}
	}
	for _, name := range []string{"first", "last"} {
		if n, given := arguments[name].(int); given && items > n {
			page("has more items than " + name + " asks for")
		}
	}
	if hasTotal && items > total {
		page("has more items than totalCount says")
	}
	if nodes, edges := lists["nodes"], lists["edges"]; edges != nil {
		j.edges(kind, nodes, edges, value, start, end, page)
	}
	// A client that wants no item, or those before a cursor, can get an empty page with more behind it.
	if items == 0 && end.more == true && arguments["first"] != 0 && arguments["last"] == nil && arguments["before"] == nil {
		page("has a next page after an empty one")
	}
	if items == 0 {
		return
	}
	switch {
	case end.more != true || !end.asked:
	case end.cursor == nil || end.cursor == "":
		page("has a next page and no endCursor")
	case end.cursor == arguments["after"]:
		page("has the cursor of the page itself for the next one")
	}
	if start.more == true && first(arguments) {
		page("has a previous page, and it is the first one")
	}
	switch {
	case start.more != true || !start.asked:
	case start.cursor == nil || start.cursor == "":
		page("has a previous page and no startCursor")
	case start.cursor == arguments["before"]:
		page("has the cursor of the page itself for the previous one")
	}
}

// first tells whether these arguments of a connection ask for its first page. One that nobody knows, such as an offset,
// can lead to any.
func first(arguments map[string]any) bool {
	for name, v := range arguments {
		_, isNumber := v.(int)
		if v != nil && v != "" && (name == "after" || name == "before" || isNumber && name != "first") {
			return false
		}
	}
	return true
}

// edges holds the edges of a page against its nodes, and against the cursors of the page, as far as the query asks for
// both. nodes is nil when it does not.
func (j *judge) edges(kind string, nodes, edges *query.Fields, value map[string]any, start, end edge, page func(string)) {
	list, _ := value[edges.Key].([]any)
	of := base(j.index.Fields[kind+".edges"])
	fields := j.call.Collect(edges.Sets(), j.is(of), j.variables)
	at := func(i int, name string) (*query.Fields, any) {
		one, _ := list[i].(map[string]any)
		for _, f := range fields {
			if f.Name == name {
				return f, one[f.Key]
			}
		}
		return nil, nil
	}
	if nodes != nil {
		beside, _ := value[nodes.Key].([]any)
		for i := range min(len(list), len(beside)) {
			if node, v := at(i, "node"); node != nil && !j.same(nodes, node, beside[i], v) {
				page("has other objects in edges than in nodes")
				break
			}
		}
	}
	if len(list) == 0 {
		return
	}
	differs := func(i int, info edge) bool {
		_, cursor := at(i, "cursor")
		return cursor != nil && info.cursor != nil && info.cursor != "" && cursor != info.cursor
	}
	if differs(0, start) {
		page("has another startCursor than the cursor of the first edge")
	}
	if differs(len(list)-1, end) {
		page("has another endCursor than the cursor of the last edge")
	}
}

// same tells whether two values agree in what two fields of a query both ask for. A field with arguments is left out,
// because the two can have others.
func (j *judge) same(a, b *query.Fields, one, other any) bool {
	switch one := one.(type) {
	case map[string]any:
		other, isObject := other.(map[string]any)
		if !isObject {
			return false
		}
		every := func(string) bool { return true }
		for _, x := range j.call.Collect(a.Sets(), every, j.variables) {
			for _, y := range j.call.Collect(b.Sets(), every, j.variables) {
				if x.Name != y.Name || len(x.All[0].Arguments)+len(y.All[0].Arguments) > 0 {
					continue
				}
				v, there := one[x.Key]
				w, too := other[y.Key]
				if there && too && !j.same(x, y, v, w) {
					return false
				}
			}
		}
		return true
	case []any:
		other, isList := other.([]any)
		if !isList || len(one) != len(other) {
			return false
		}
		for i := range one {
			if !j.same(a, b, one[i], other[i]) {
				return false
			}
		}
		return true
	}
	return reflect.DeepEqual(one, other)
}
