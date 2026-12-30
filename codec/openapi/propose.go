package openapi

import (
	"encoding/json"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// Example gives an object that a scoped operation can answer with, from the vendor's own example. Many
// examples do not fit their schema, so what does not is repaired, and each repair is named by its place.
// For a list it is the first item. ok is false when the operation answers with no object.
func (c *Codec) Example(id string) (object map[string]any, repairs []string, ok bool) {
	op := c.operations[id]
	if op == nil {
		return nil, nil, false
	}
	for status := http.StatusOK; status < http.StatusMultipleChoices; status++ {
		declared := op.route.Operation.Responses.Value(strconv.Itoa(status))
		if declared == nil || declared.Value == nil {
			continue
		}
		media := jsonOf(declared.Value.Content)
		if media == nil || media.Schema == nil || media.Schema.Value == nil {
			continue
		}
		schema, value := media.Schema.Value, exampleOf(media)
		if text, isText := value.(string); isText && !hasType(schema, openapi3.TypeString) { // some write their JSON as a text
			var v any
			if json.Unmarshal([]byte(text), &v) == nil {
				value = v
			}
		}
		if !hasType(schema, openapi3.TypeObject) {
			d := &declaration{fields: map[string][]*openapi3.Schema{}}
			collectAll(d, schema, 0)
			if len(d.items) == 0 {
				continue
			}
			schema = d.items[0]
			if list, isList := value.([]any); isList && len(list) > 0 {
				value = list[0]
			}
		}
		r := &repairer{}
		if value == nil {
			r.note("", "the specification has no example")
		}
		object, ok = r.repair(value, schema, "", 0).(map[string]any)
		if !ok {
			continue
		}
		f := &findings{}
		c.schemas.check(f, schema, object, asResponse, contract.ResBodyInvalid, contract.ResFieldUndeclared)
		for _, left := range f.list {
			r.note(left.At, "has to be written by hand: "+left.Rule)
		}
		return object, r.notes, true
	}
	return nil, nil, false
}

func exampleOf(media *openapi3.MediaType) any {
	if media.Example != nil {
		return media.Example
	}
	for _, name := range sortedKeys(media.Examples) {
		if e := media.Examples[name]; e != nil && e.Value != nil && e.Value.Value != nil {
			return e.Value.Value
		}
	}
	return media.Schema.Value.Example
}

// hasType tells whether a schema is of a type, by itself or by a part of it.
func hasType(s *openapi3.Schema, kind string) bool {
	if s.Type != nil && len(*s.Type) > 0 {
		return s.Type.Includes(kind)
	}
	if kind == openapi3.TypeObject && len(s.Properties) > 0 {
		return true
	}
	for _, parts := range []openapi3.SchemaRefs{s.AllOf, s.OneOf, s.AnyOf} {
		if slices.ContainsFunc(parts, func(p *openapi3.SchemaRef) bool { return p.Value != nil && hasType(p.Value, kind) }) {
			return true
		}
	}
	return false
}

type repairer struct{ notes []string }

func (r *repairer) note(at, what string) {
	if at == "" {
		at = "the whole object"
	}
	r.notes = append(r.notes, at+": "+what)
}

// repair makes a value fit a schema, with as few changes as it can.
func (r *repairer) repair(value any, schema *openapi3.Schema, at string, depth int) any {
	if schema == nil || depth > 20 {
		return value
	}
	if value == nil && nullable(schema) {
		return nil
	}
	if !fits(value, schema) {
		if value != nil || at != "" {
			r.note(at, "was no value of its schema")
		}
		value = sample(schema)
	}
	switch v := value.(type) {
	case map[string]any:
		d := &declaration{fields: map[string][]*openapi3.Schema{}}
		collectAll(d, schema, 0)
		out := map[string]any{}
		for _, name := range sortedKeys(v) {
			switch {
			case d.fields[name] != nil:
				out[name] = r.repair(v[name], d.fields[name][0], at+"/"+name, depth+1)
			case d.values != nil:
				out[name] = r.repair(v[name], d.values[0], at+"/"+name, depth+1)
			case len(d.fields) == 0:
				out[name] = v[name]
			default:
				r.note(at+"/"+name, "is not in the schema, so it is left out")
			}
		}
		for _, name := range required(schema, 0) {
			if _, there := out[name]; !there {
				r.note(at+"/"+name, "is required and was missing")
				var field *openapi3.Schema
				if d.fields[name] != nil {
					field = d.fields[name][0]
				}
				out[name] = (&repairer{}).repair(sample(field), field, "", depth+1)
			}
		}
		return out
	case []any:
		d := &declaration{fields: map[string][]*openapi3.Schema{}}
		collectAll(d, schema, 0)
		if len(d.items) == 0 {
			return v
		}
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = r.repair(item, d.items[0], at+"/"+strconv.Itoa(i), depth+1)
		}
		return out
	case float64:
		if math.Abs(v) >= 1<<53 {
			r.note(at, "is a number whose last digits are lost here: take it from the specification")
		}
	}
	return value
}

func nullable(s *openapi3.Schema) bool {
	if s.Nullable || s.Type.Includes(openapi3.TypeNull) || s.Type == nil && len(s.AllOf)+len(s.OneOf)+len(s.AnyOf)+len(s.Properties) == 0 {
		return true
	}
	null := func(p *openapi3.SchemaRef) bool { return p.Value != nil && nullable(p.Value) }
	return slices.ContainsFunc(s.OneOf, null) || slices.ContainsFunc(s.AnyOf, null) || s.Type == nil && len(s.Properties) == 0 && len(s.AllOf) > 0 && !slices.ContainsFunc(s.AllOf, func(p *openapi3.SchemaRef) bool { return !null(p) })
}

// fits looks at the value itself, and not at what is in it.
func fits(value any, s *openapi3.Schema) bool {
	if len(s.Enum) > 0 && !slices.Contains(s.Enum, value) {
		return false
	}
	kind := ""
	switch v := value.(type) {
	case nil:
		return false
	case map[string]any:
		kind = openapi3.TypeObject
	case []any:
		kind = openapi3.TypeArray
	case string:
		kind = openapi3.TypeString
		if s.Format == "date-time" || s.Format == "date" || s.Format == "uri" || s.Format == "email" || s.Format == "uuid" || s.Pattern != "" {
			if (&schemas{options: newSchemas(&openapi3.T{OpenAPI: "3.0.3"}).options}).validate(s, v, asResponse) != nil {
				return false
			}
		}
	case bool:
		kind = openapi3.TypeBoolean
	case float64:
		if v == float64(int64(v)) && hasType(s, openapi3.TypeInteger) {
			return true
		}
		kind = openapi3.TypeNumber
	}
	untyped := s.Type == nil && len(s.AllOf)+len(s.OneOf)+len(s.AnyOf)+len(s.Properties) == 0
	return untyped || hasType(s, kind)
}

func required(s *openapi3.Schema, depth int) []string {
	out := slices.Clone(s.Required)
	for _, part := range s.AllOf {
		if part.Value != nil && depth < 20 {
			out = append(out, required(part.Value, depth+1)...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// sample is a value of a schema, without the fields that an object has to have.
func sample(s *openapi3.Schema) any {
	if s == nil || nullable(s) {
		return nil
	}
	if s.Example != nil && fits(s.Example, s) {
		return s.Example
	}
	switch s.Format {
	case "uri":
		return "https://example.com"
	case "email":
		return "somebody@example.com"
	case "uuid":
		return "00000000-0000-4000-8000-000000000000"
	}
	if valid, _ := values(s); len(valid) > 0 {
		return valid[0]
	}
	// In an object that the emulator holds any value will do that fits. To a request nobody would add one.
	step := 1.0
	if s.MultipleOf != nil {
		step = *s.MultipleOf
	}
	for _, v := range []any{1.0, step, strings.Repeat("x", max(int(min(s.MinLength, 1000)), 1))} {
		if s.Type != nil && fits(v, s) && s.VisitJSON(v) == nil {
			return v
		}
	}
	switch {
	case hasType(s, openapi3.TypeObject):
		return map[string]any{}
	case hasType(s, openapi3.TypeArray):
		out := []any{}
		for s.Items != nil && len(out) < int(min(s.MinItems, 100)) {
			out = append(out, sample(s.Items.Value))
		}
		return out
	}
	for _, parts := range []openapi3.SchemaRefs{s.AllOf, s.OneOf, s.AnyOf} {
		for _, part := range parts {
			if v := sample(part.Value); v != nil {
				return v
			}
		}
	}
	return ""
}
