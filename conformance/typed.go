package conformance

import (
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"strings"
)

// An answer of GraphQL has the fields that the client asked for, by the client's own names. What a client library makes of
// it, and what the emulator stores, are brought to the same form here before they are compared.

// restrict takes from what is stored, and from what an answer has, the fields that only one of them has: an answer has what
// the client asked for. as gives the stored name of a field that the answer has under another one. missing are the fields of
// the answer that nothing stored has. What is left of both can be compared.
func restrict(want, got []any, as map[string]string) (stored, answered []any, missing []string) {
	for _, one := range want {
		object, isObject := one.(map[string]any)
		if !isObject {
			stored = append(stored, one)
			continue
		}
		object = maps.Clone(object)
		renamed := maps.Clone(object)
		for name, of := range as {
			delete(renamed, name)
			if value, there := field(object, of); there {
				renamed[name] = value
			}
		}
		stored = append(stored, renamed)
	}
	asked := fieldsOf(got)
	stored = asked.of(stored)
	have := fieldsOf(stored)
	return stored, have.of(got), asked.without(have, "")
}

// fields are the names that some values have, with those inside them. Items of a list count together.
type fields map[string]fields

func fieldsOf(values []any) fields {
	out := fields{}
	for _, v := range values {
		out.add(v)
	}
	return out
}

func (f fields) add(v any) {
	switch v := v.(type) {
	case []any:
		for _, item := range v {
			f.add(item)
		}
	case map[string]any:
		for name, value := range v {
			if f[name] == nil {
				f[name] = fields{}
			}
			f[name].add(value)
		}
	}
}

// of takes the other fields out of some values.
func (f fields) of(values []any) []any {
	out := make([]any, len(values))
	for i, v := range values {
		switch v := v.(type) {
		case []any:
			out[i] = f.of(v)
		case map[string]any:
			left := map[string]any{}
			for name, inside := range f {
				if value, there := v[name]; there {
					left[name] = inside.of([]any{value})[0]
				}
			}
			out[i] = left
		default:
			out[i] = v
		}
	}
	return out
}

// without lists the fields that others do not have, by their paths.
func (f fields) without(others fields, before string) (out []string) {
	for _, name := range slices.Sorted(maps.Keys(f)) {
		inside, there := others[name]
		if !there {
			out = append(out, before+"/"+name)
		} else if len(inside) > 0 {
			out = append(out, f[name].without(inside, before+"/"+name)...)
		}
	}
	return out
}

// typedAnswer is the value of a client's type under the names of the answer. A library for GraphQL has no names of JSON in
// its types: a field has the text of the query in its tag, or the name of the answer's field in other letters.
func typedAnswer(value, answer any) (any, error) {
	return typed(reflect.ValueOf(value), answer)
}

var marshaler = reflect.TypeFor[json.Marshaler]()

func typed(v reflect.Value, answer any) (any, error) {
	for v.IsValid() && (v.Kind() == reflect.Pointer || v.Kind() == reflect.Interface) && !v.Type().Implements(marshaler) {
		v = v.Elem()
	}
	if !v.IsValid() {
		return nil, nil
	}
	if v.Type().Implements(marshaler) || reflect.PointerTo(v.Type()).Implements(marshaler) {
		return plain(v.Interface())
	}
	if v.Kind() == reflect.Slice && v.Type().Elem().Kind() == reflect.Uint8 {
		return plain(v.Interface()) // bytes, in base64
	}
	switch v.Kind() {
	case reflect.Map:
		if v.Type().Key().Kind() != reflect.String {
			return plain(v.Interface())
		}
		object, _ := answer.(map[string]any)
		out := map[string]any{}
		for _, key := range v.MapKeys() {
			var err error
			if out[key.String()], err = typed(v.MapIndex(key), object[key.String()]); err != nil {
				return nil, err
			}
		}
		return out, nil
	case reflect.Slice:
		items, _ := answer.([]any)
		out := make([]any, v.Len())
		for i := range out {
			var item any
			if i < len(items) {
				item = items[i]
			}
			var err error
			if out[i], err = typed(v.Index(i), item); err != nil {
				return nil, err
			}
		}
		return out, nil
	case reflect.Struct:
		object, _ := answer.(map[string]any)
		out := map[string]any{}
		if name, value, isUnion := memberOf(v, object); isUnion {
			one, err := typed(value, object[name])
			out[name] = one
			return out, err
		}
		return out, fill(out, v, object)
	default:
		return plain(v.Interface())
	}
}

// fill puts the fields of a struct in an object, and those of a fragment, which have no name of their own, beside them.
func fill(out map[string]any, v reflect.Value, answer map[string]any) error {
	for i := range v.NumField() {
		f := v.Type().Field(i)
		if !f.IsExported() && !f.Anonymous || f.Name == "ResultMetadata" && isOfAWS(v.Type()) { // which AWS's library adds
			continue
		}
		name, fragment := nameIn(f, answer)
		if name == "-" {
			continue
		}
		inside := v.Field(i)
		for fragment && inside.Kind() == reflect.Pointer && !inside.IsNil() {
			inside = inside.Elem()
		}
		if fragment && inside.Kind() == reflect.Struct {
			if err := fill(out, inside, answer); err != nil {
				return err
			}
			continue
		}
		value, err := typed(inside, answer[name])
		if err != nil {
			return err
		}
		if have, there := out[name]; !there || hollow(have) { // two fragments can have the same field
			out[name] = value
		}
	}
	return nil
}

// nameIn is the name that a field of a client's type has in the answer. A fragment has none.
func nameIn(f reflect.StructField, answer map[string]any) (name string, fragment bool) {
	if tag, there := f.Tag.Lookup("graphql"); there {
		tag = strings.TrimSpace(tag)
		if strings.HasPrefix(tag, "...") {
			return "", true
		}
		if i := strings.IndexAny(tag, ":(@ {"); i >= 0 { // an alias, arguments or a directive
			tag = tag[:i]
		}
		return tag, false
	}
	if tag, _, _ := strings.Cut(f.Tag.Get("json"), ","); tag != "" {
		return tag, false
	}
	if f.Anonymous {
		return "", true
	}
	for _, key := range sortedKeys(answer) {
		if strings.EqualFold(key, f.Name) {
			return key, false
		}
	}
	return strings.ToLower(f.Name[:1]) + f.Name[1:], false
}

// isOfAWS tells whether a type is one of those that AWS's library has for a shape of a model.
func isOfAWS(t reflect.Type) bool {
	_, is := t.FieldByName("noSmithyDocumentSerde")
	return is
}

// memberOf reads what AWS's library has for a union: a type for each member, such as InsideMemberText, with the field Value.
func memberOf(v reflect.Value, answer map[string]any) (name string, value reflect.Value, ok bool) {
	_, member, isMember := strings.Cut(v.Type().Name(), "Member")
	value = v.FieldByName("Value")
	if !isMember || !value.IsValid() || !isOfAWS(v.Type()) {
		return "", value, false
	}
	for _, key := range sortedKeys(answer) {
		if strings.EqualFold(key, member) {
			return key, value, true
		}
	}
	return member, value, true
}
