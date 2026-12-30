package query

import (
	"encoding/json"
	"maps"
	"math/big"
	"slices"
	"strconv"

	"github.com/vektah/gqlparser/v2/ast"
)

// Coerce gives the variables of a call as their types have them, with the defaults of the document. One that is
// neither given nor has a default is not in it. It is stricter than GraphQL in one thing: a variable that the
// document does not declare is a problem, because the vendor would ignore it without a word.
func (c *Call) Coerce(schema *ast.Schema) (map[string]any, []Problem) {
	out := map[string]any{}
	x := &coercer{schema: schema}
	declared := map[string]bool{}
	for _, v := range c.Operation.VariableDefinitions {
		declared[v.Variable] = true
		at := "body/variables/" + v.Variable
		value, given := c.Variables[v.Variable]
		if !given && v.DefaultValue != nil {
			value, given = plain(v.DefaultValue, nil)
		}
		if !given {
			if v.Type.NonNull {
				x.fail(at, "is missing")
			}
			continue
		}
		out[v.Variable] = x.coerce(at, v.Type, value)
	}
	for _, name := range slices.Sorted(maps.Keys(c.Variables)) {
		if !declared[name] {
			x.fail("body/variables/"+name, "is not declared by the operation")
		}
	}
	return out, x.problems
}

// Arguments gives the arguments of a field as their types have them, with the defaults of the schema. One that is
// neither given nor has a default is not in it. An Int is an int, an ID and an enum are texts, and any other
// number is a json.Number, so that it keeps its digits.
func Arguments(schema *ast.Schema, def *ast.FieldDefinition, field *ast.Field, variables map[string]any) (map[string]any, []Problem) {
	out := map[string]any{}
	x := &coercer{schema: schema}
	for _, a := range def.Arguments {
		var value any
		given := false
		if arg := field.Arguments.ForName(a.Name); arg != nil {
			value, given = plain(arg.Value, variables)
		}
		if !given && a.DefaultValue != nil {
			value, given = plain(a.DefaultValue, nil)
		}
		if !given {
			if a.Type.NonNull {
				x.fail(field.Name+"("+a.Name+":)", "is missing")
			}
			continue
		}
		out[a.Name] = x.coerce(field.Name+"("+a.Name+":)", a.Type, value)
	}
	return out, x.problems
}

// plain gives a value of the document as JSON would hold it. given is false for a variable that has no value.
func plain(v *ast.Value, variables map[string]any) (value any, given bool) {
	switch v.Kind {
	case ast.Variable:
		value, given = variables[v.Raw]
		return value, given
	case ast.IntValue, ast.FloatValue:
		return json.Number(v.Raw), true
	case ast.BooleanValue:
		return v.Raw == "true", true
	case ast.NullValue:
		return nil, true
	case ast.ListValue:
		out := []any{}
		for _, c := range v.Children {
			item, _ := plain(c.Value, variables) // in a list a variable without a value is null
			out = append(out, item)
		}
		return out, true
	case ast.ObjectValue:
		out := map[string]any{}
		for _, c := range v.Children {
			if field, given := plain(c.Value, variables); given {
				out[c.Name] = field
			}
		}
		return out, true
	}
	return v.Raw, true // a text or an enum
}

// maxDepth is how deep a value may nest. A default of an input type can be of that type again.
const maxDepth = 100

type coercer struct {
	schema   *ast.Schema
	depth    int
	problems []Problem
}

func (x *coercer) fail(at, rule string) any {
	x.problems = append(x.problems, Problem{At: at, Rule: rule, Variable: true})
	return nil
}

func (x *coercer) coerce(at string, t *ast.Type, value any) any {
	if value == nil {
		if t.NonNull {
			return x.fail(at, "must not be null")
		}
		return nil
	}
	if t.Elem != nil {
		list, isList := value.([]any)
		if !isList { // a single value stands for a list with it
			return []any{x.coerce(at, t.Elem, value)}
		}
		out := make([]any, len(list))
		for i, item := range list {
			out[i] = x.coerce(at+"/"+strconv.Itoa(i), t.Elem, item)
		}
		return out
	}
	x.depth++
	defer func() { x.depth-- }()
	def := x.schema.Types[t.NamedType]
	switch {
	case x.depth > maxDepth:
		return x.fail(at, "nests too deep")
	case def == nil:
		return x.fail(at, "has a type that the schema does not have")
	case def.Kind == ast.InputObject:
		return x.object(at, def, value)
	case def.Kind == ast.Enum:
		if text, ok := value.(string); ok && def.EnumValues.ForName(text) != nil {
			return text
		}
		return x.fail(at, "is not a value of "+def.Name)
	case !def.BuiltIn: // what a scalar of the vendor takes, its schema does not say
		return value
	}
	switch v := value.(type) {
	case string:
		if t.NamedType == "String" || t.NamedType == "ID" {
			return v
		}
	case bool:
		if t.NamedType == "Boolean" {
			return v
		}
	case int: // coerced before
		if t.NamedType == "Int" {
			return v
		}
	case json.Number:
		if t.NamedType == "Float" {
			return v
		}
		if n, ok := whole(v); ok && t.NamedType == "ID" {
			return n.String()
		} else if ok && t.NamedType == "Int" && n.IsInt64() && n.Int64() == int64(int32(n.Int64())) {
			return int(n.Int64())
		}
	}
	return x.fail(at, "is not a value of "+def.Name)
}

// whole reads a number without a fraction. One with an exponent is a Float, whatever it comes to.
func whole(n json.Number) (*big.Int, bool) { return new(big.Int).SetString(string(n), 10) }

func (x *coercer) object(at string, def *ast.Definition, value any) any {
	fields, ok := value.(map[string]any)
	if !ok {
		return x.fail(at, "is not a value of "+def.Name)
	}
	out := map[string]any{}
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		if def.Fields.ForName(name) == nil {
			x.fail(at+"/"+name, "is not a field of "+def.Name)
		}
	}
	for _, f := range def.Fields {
		field, given := fields[f.Name]
		if !given && f.DefaultValue != nil {
			field, given = plain(f.DefaultValue, nil)
		}
		if given {
			out[f.Name] = x.coerce(at+"/"+f.Name, f.Type, field)
		} else if f.Type.NonNull {
			x.fail(at+"/"+f.Name, "is missing")
		}
	}
	if def.Directives.ForName("oneOf") != nil && (len(out) != 1 || slices.Contains(slices.Collect(maps.Values(out)), nil)) {
		x.fail(at, "must have exactly one field")
	}
	return out
}
