package shape

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
)

type kind string

const (
	anyKind     kind = ""
	objectKind  kind = "object"
	arrayKind   kind = "array"
	stringKind  kind = "string"
	booleanKind kind = "boolean"
	integerKind kind = "integer"
	numberKind  kind = "number"
)

// node describes one value of a format.
type node struct {
	kind     kind
	nullable bool
	doc      string

	fields []field // object with fixed keys
	keys   string  // map: the rule of its keys
	items  *node   // array, and map: what it holds

	nonempty bool // array, and map
	unique   bool // array
	single   bool // array: one item alone stands for a list with it

	scalar bool // any: a text, a number or a boolean

	rule     string   // string
	enum     []string // string
	time     bool     // string: RFC 3339
	min, max *int64   // integer
}

type field struct {
	name     string
	required bool
	unless   string   // the field in whose absence this one is required
	with     []string // of which that field needs one beside it to stand for this one
	node     *node
}

// describe reads a type. A field is required unless its json tag has omitempty or omitzero, and a
// pointer that is required may be null. The other tags of a field:
//
//	rule:"slug"             a rule of rules.go, for a string or for each string of a list or a map
//	enum:"read|auth"        the values, in the same places
//	min:"1" max:"9"         the limits of an integer, in the same places
//	list:"nonempty unique"  for a list; single: one item alone will do as well
//	of:"scalar"             for a value of any type, or a map of them: a text, a number, or true or false
//	keys:"slug"             the rule of a map's keys
//	map:"nonempty"          for a map
//	unless:"extends"        required when the object does not have that field; for one with omitempty or omitzero
//	with:"faults|auth"      beside unless: that field needs one of these too, which is no empty list
//	doc:"..."               what the field means
func describe(t reflect.Type, tag reflect.StructTag) *node {
	n := &node{}
	switch {
	case t == reflect.TypeFor[time.Time]():
		n.kind, n.time = stringKind, true
	case t == reflect.TypeFor[json.RawMessage]() || t.Kind() == reflect.Interface:
		n.scalar = tag.Get("of") == "scalar"
		return n
	case t.Kind() == reflect.Pointer:
		n = describe(t.Elem(), tag)
	case t.Kind() == reflect.Struct:
		n.kind = objectKind
		for f := range t.Fields() {
			name, options, _ := strings.Cut(f.Tag.Get("json"), ",")
			switch {
			case name == "-" || !f.IsExported() && !f.Anonymous:
				continue
			case f.Anonymous && name == "":
				n.fields = append(n.fields, describe(f.Type, "").fields...)
				continue
			case name == "":
				panic("shape: no json name for " + t.String() + "." + f.Name)
			}
			child := describe(f.Type, f.Tag)
			child.doc = f.Tag.Get("doc")
			required := options != "omitempty" && options != "omitzero"
			child.nullable = required && f.Type.Kind() == reflect.Pointer
			n.fields = append(n.fields, field{name, required, f.Tag.Get("unless"), strings.FieldsFunc(f.Tag.Get("with"), func(r rune) bool { return r == '|' }), child})
		}
	case t.Kind() == reflect.Slice:
		n.kind, n.items = arrayKind, describe(t.Elem(), tag)
		n.nonempty = strings.Contains(tag.Get("list"), "nonempty")
		n.unique = strings.Contains(tag.Get("list"), "unique")
		n.single = strings.Contains(tag.Get("list"), "single")
	case t.Kind() == reflect.Map:
		n.keys, n.nonempty = tag.Get("keys"), tag.Get("map") == "nonempty"
		inside := strings.Replace(strings.Replace(string(tag), `keys:"`+n.keys+`"`, "", 1), `map:"nonempty"`, "", 1) // a map in it has rules of its own
		n.kind, n.items = objectKind, describe(t.Elem(), reflect.StructTag(inside))
	case t.Kind() == reflect.String:
		n.kind, n.rule = stringKind, tag.Get("rule")
		if e := tag.Get("enum"); e != "" {
			n.enum = strings.Split(e, "|")
		}
	case t.Kind() == reflect.Bool:
		n.kind = booleanKind
	case t.Kind() == reflect.Int || t.Kind() == reflect.Int64:
		n.kind, n.min, n.max = integerKind, limit(tag.Get("min")), limit(tag.Get("max"))
	case t.Kind() == reflect.Float64:
		n.kind = numberKind
	default:
		panic("shape: no JSON form for " + t.String())
	}
	if _, known := rules[n.rule]; n.rule != "" && !known {
		panic("shape: no rule " + n.rule)
	}
	return n
}

func limit(s string) *int64 {
	if s == "" {
		return nil
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		panic("shape: " + err.Error())
	}
	return &v
}

// Decode checks a parsed document against the type T and returns it as one. A number in a field of any type is
// a json.Number, with every digit that the document has: a float64 does not hold every id of 64 bits.
func Decode[T any](v any) (T, []Problem) {
	var out T
	if problems := describe(reflect.TypeFor[T](), "").check(v, ""); len(problems) > 0 {
		return out, problems
	}
	data, err := json.Marshal(v)
	if err == nil {
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.UseNumber()
		err = dec.Decode(&out)
	}
	if err != nil { // describe and the type disagree
		return out, []Problem{{"", "cannot be read as " + reflect.TypeFor[T]().String()}}
	}
	return out, nil
}

func (n *node) check(v any, at string) []Problem {
	problem := func(format string, args ...any) []Problem {
		return []Problem{{at, fmt.Sprintf(format, args...)}}
	}
	if v == nil {
		if n.nullable || n.kind == anyKind && !n.scalar {
			return nil
		}
		return problem("must not be null")
	}
	switch n.kind {
	case anyKind:
		switch v.(type) {
		case map[string]any, []any:
			if n.scalar {
				return problem("must be a text, a number, or true or false")
			}
		}
	case objectKind:
		m, ok := v.(map[string]any)
		if !ok {
			return problem("must be an object")
		}
		if n.items != nil {
			return n.checkMap(m, at)
		}
		return n.checkFields(m, at)
	case arrayKind:
		list, ok := v.([]any)
		if !ok && n.single {
			return n.items.check(v, at)
		}
		if !ok {
			return problem("must be a list")
		}
		if n.nonempty && len(list) == 0 {
			return problem("must not be empty")
		}
		var out []Problem
		for i, e := range list {
			out = append(out, n.items.check(e, index(at, i))...)
			if n.unique && slices.ContainsFunc(list[:i], func(o any) bool { return reflect.DeepEqual(o, e) }) {
				out = append(out, Problem{index(at, i), "is there twice"})
			}
		}
		return out
	case stringKind:
		s, ok := v.(string)
		if !ok {
			return problem("must be a string")
		}
		if len(n.enum) > 0 && !slices.Contains(n.enum, s) {
			return problem("must be %s", strings.Join(n.enum, " or "))
		}
		if n.rule != "" && !Accepts(n.rule, s) {
			return problem("must be %s", rules[n.rule].what)
		}
		if _, err := time.Parse(time.RFC3339, s); n.time && err != nil {
			return problem("must be a time such as 2026-01-15T12:00:00Z")
		}
	case booleanKind:
		if _, ok := v.(bool); !ok {
			return problem("must be true or false")
		}
	case integerKind, numberKind:
		number, ok := v.(json.Number)
		if !ok {
			return problem("must be a number")
		}
		if n.kind == numberKind {
			return nil
		}
		i, err := strconv.ParseInt(string(number), 10, 64)
		if err != nil {
			return problem("must be a whole number")
		}
		if n.min != nil && i < *n.min || n.max != nil && i > *n.max {
			return problem("must be %s", n.limits())
		}
	}
	return nil
}

func (n *node) limits() string {
	switch {
	case n.max == nil:
		return fmt.Sprintf("at least %d", *n.min)
	case n.min == nil:
		return fmt.Sprintf("at most %d", *n.max)
	}
	return fmt.Sprintf("from %d to %d", *n.min, *n.max)
}

func (n *node) checkFields(m map[string]any, at string) []Problem {
	var out []Problem
	for _, f := range n.fields {
		if v, there := m[f.name]; there {
			out = append(out, f.node.check(v, join(at, f.name))...)
		} else if _, instead := m[f.unless]; f.required || f.unless != "" && !instead {
			out = append(out, Problem{join(at, f.name), "is missing"})
		} else if len(f.with) > 0 && !slices.ContainsFunc(f.with, func(name string) bool { return isThere(m[name]) }) {
			last := len(f.with) - 1
			out = append(out, Problem{join(at, f.name), fmt.Sprintf("is missing, and so are %s and %s: %s alone changes nothing", strings.Join(f.with[:last], ", "), f.with[last], f.unless)})
		}
	}
	for _, k := range sorted(m) {
		if !slices.ContainsFunc(n.fields, func(f field) bool { return f.name == k }) {
			out = append(out, Problem{join(at, k), "is not a key of this format"})
		}
	}
	return out
}

func isThere(v any) bool {
	list, isList := v.([]any)
	return v != nil && (!isList || len(list) > 0)
}

func (n *node) checkMap(m map[string]any, at string) []Problem {
	if n.nonempty && len(m) == 0 {
		return []Problem{{at, "must not be empty"}}
	}
	var out []Problem
	for _, k := range sorted(m) {
		if n.keys != "" && !Accepts(n.keys, k) {
			out = append(out, Problem{join(at, k), "the key must be " + rules[n.keys].what})
		}
		out = append(out, n.items.check(m[k], join(at, k))...)
	}
	return out
}
