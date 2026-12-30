// Package gql answers GraphQL queries from resolvers, and cuts lists into connections.
//
// It is stricter than a vendor where a vendor's answer would hide a mistake of the emulator: a field that no resolver
// has and that is not in the object above it is a gap and no null, and so is one of which nobody looks at an argument.
// There are no subscriptions, no directives but @skip and @include, and no introspection.
package gql

import (
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"

	"github.com/vektah/gqlparser/v2/ast"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/query"
)

// Field is a field that a query asks of an object.
type Field struct {
	Coordinate string         // Type.field, with the type of the object
	Parent     map[string]any // the object; nil for the root
	Args       map[string]any // with the defaults of the schema; numbers that are no Int are json.Number
}

// Resolve gives the value of a field: an object, a list, or a leaf. known is false when no resolver has the field.
type Resolve func(f Field) (value any, known bool, err error)

// Answer is what a query gets.
type Answer struct {
	Data   map[string]any // nil when an error went up to the root
	Errors []Error
	Gaps   []string // the coordinates that nothing answers, sorted
}

// Error is what went wrong with one field. The field is null, or the nearest thing above it that can be.
type Error struct {
	Path []any // the names in the answer, and the numbers of items
	Err  error
}

// maxFields is how many fields one answer can have. Lists in lists multiply, and a client can write such a query.
const maxFields = 200_000

// ErrTooLarge is the error of a query whose answer would have more.
const ErrTooLarge = ArgumentError("the query asks for too much")

// ArgumentError says what is wrong with a request that the schema allows. It is the client's mistake, and its text holds
// no value.
type ArgumentError string

func (e ArgumentError) Error() string { return string(e) }

// BrokenError is a mistake of the emulator: nothing can be answered with what a resolver gave.
type BrokenError struct{ Coordinate, Rule string } // the field that has it, and what is wrong

func (e *BrokenError) Error() string { return e.Coordinate + ": " + e.Rule }

// Execute answers a call that is right by the schema. variables are those that its Coerce gave.
func Execute(schema *ast.Schema, index *contract.Index, call *query.Call, variables map[string]any, resolve Resolve) (*Answer, error) {
	root := schema.Query
	if call.Operation.Operation == ast.Mutation {
		root = schema.Mutation
	}
	if root == nil || call.Operation.Operation == ast.Subscription {
		return nil, errors.New("the schema has no such operation")
	}
	x := &execution{schema: schema, index: index, call: call, variables: variables, resolve: resolve, gaps: map[string]bool{}}
	data, _ := x.object(root, []ast.SelectionSet{call.Operation.SelectionSet}, nil, nil)
	switch {
	case x.broken != nil:
		return nil, x.broken
	case x.fields > maxFields:
		return nil, ErrTooLarge
	}
	x.answer.Data = data
	x.answer.Gaps = slices.Sorted(maps.Keys(x.gaps))
	return &x.answer, nil
}

type execution struct {
	schema    *ast.Schema
	index     *contract.Index
	call      *query.Call
	variables map[string]any
	resolve   Resolve
	answer    Answer
	gaps      map[string]bool
	fields    int
	broken    error
}

const typename = "__typename"

// object answers the selections on an object. ok is false when a field that must not be null is, so that the object
// itself is none.
func (x *execution) object(def *ast.Definition, sets []ast.SelectionSet, parent map[string]any, path []any) (out map[string]any, ok bool) {
	is := func(on string) bool { return on == def.Name || slices.Contains(x.index.Possible[on], def.Name) }
	out, ok = map[string]any{}, true
	for _, f := range x.call.Collect(sets, is, x.variables) {
		if x.fields++; x.fields > maxFields {
			return nil, false
		}
		if f.Name == typename {
			out[f.Key] = def.Name
			continue
		}
		at := append(slices.Clip(path), f.Key)
		field := def.Fields.ForName(f.Name)
		if field == nil { // the check of the request has every field of a query that is right
			x.gaps[def.Name+"."+f.Name] = true
			continue
		}
		value, fine := x.field(def, field, f, parent, at)
		if !fine {
			ok = false // and the others go on, so that every gap is told at once
			continue
		}
		out[f.Key] = value
	}
	if !ok {
		return nil, false
	}
	return out, true
}

func (x *execution) field(def *ast.Definition, field *ast.FieldDefinition, asked *query.Fields, parent map[string]any, path []any) (any, bool) {
	coordinate := def.Name + "." + field.Name
	args, _ := query.Arguments(x.schema, field, asked.All[0], x.variables) // the check of the request has looked at them
	value, known, err := x.resolve(Field{Coordinate: coordinate, Parent: parent, Args: args})
	if err != nil {
		x.answer.Errors = append(x.answer.Errors, Error{slices.Clone(path), err})
		return nil, !field.Type.NonNull
	}
	if !known {
		there := false
		if value, there = parent[field.Name]; !there || len(asked.All[0].Arguments) > 0 {
			x.gaps[coordinate] = true
			return nil, true // the whole answer is a gap: that a field is not null does not matter any more
		}
	}
	out, ok := x.complete(field.Type, coordinate, asked, value, path)
	return out, ok || !field.Type.NonNull
}

// complete gives a value the form that its type has. ok is false when an error below it leaves no value.
//
// What a resolver gives and the schema forbids, such as a null, is written as it is: that is a mistake of the emulator,
// and the proxy finds it at its place. An error in its stead would look like one of the vendor's.
func (x *execution) complete(t *ast.Type, coordinate string, asked *query.Fields, value any, path []any) (out any, ok bool) {
	if isNull(value) {
		return nil, true
	}
	if t.Elem != nil {
		v := reflect.ValueOf(value)
		if v.Kind() != reflect.Slice {
			return value, true
		}
		list, ok := make([]any, 0, v.Len()), true
		for i := range v.Len() {
			item, fine := x.complete(t.Elem, coordinate, asked, v.Index(i).Interface(), append(slices.Clip(path), i))
			list, ok = append(list, item), ok && (fine || !t.Elem.NonNull)
		}
		if !ok {
			return nil, false
		}
		return list, true
	}
	def := x.schema.Types[t.NamedType]
	object, isObject := value.(map[string]any)
	if def == nil || def.IsLeafType() || !isObject {
		return value, true
	}
	if def.Kind != ast.Object {
		name, _ := object[typename].(string)
		if !slices.Contains(x.index.Possible[def.Name], name) || x.schema.Types[name] == nil {
			if x.broken == nil {
				x.broken = &BrokenError{coordinate, fmt.Sprintf("an object for %s needs a %s that %s can be", def.Name, typename, def.Name)}
			}
			return nil, true
		}
		def = x.schema.Types[name]
	}
	fields, ok := x.object(def, asked.Sets(), object, path)
	if !ok {
		return nil, false
	}
	return fields, true
}

// isNull tells of nil and of a nil map, slice or pointer. An empty list is none.
func isNull(value any) bool {
	if value == nil {
		return true
	}
	switch v := reflect.ValueOf(value); v.Kind() {
	case reflect.Map, reflect.Slice, reflect.Pointer:
		return v.IsNil()
	default:
		return false
	}
}

// Body is the answer as GraphQL writes it. entry gives the message of an error, with what a vendor adds to it.
func (a *Answer) Body(entry func(error) map[string]any) map[string]any {
	out := map[string]any{"data": any(nil)}
	if a.Data != nil {
		out["data"] = a.Data
	}
	var list []any
	for _, e := range a.Errors {
		one := entry(e.Err)
		one["path"] = e.Path
		list = append(list, one)
	}
	if list != nil {
		out["errors"] = list
	}
	return out
}
