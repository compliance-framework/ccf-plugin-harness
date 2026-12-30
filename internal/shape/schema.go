package shape

import (
	"bytes"
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"strings"
)

func sorted[V any](m map[string]V) []string { return slices.Sorted(maps.Keys(m)) }

// Schema writes the JSON Schema of a type.
func Schema(t reflect.Type, id, title string) []byte {
	s := object{
		{"$schema", "https://json-schema.org/draft/2020-12/schema"},
		{"$id", id},
		{"title", title},
	}
	var b bytes.Buffer
	write(&b, append(s, describe(t, "").schema()...), 0)
	b.WriteByte('\n')
	return b.Bytes()
}

// object keeps its keys in order.
type object []member

type member struct {
	key   string
	value any // object, []any, or one string, number or boolean
}

func (n *node) schema() object {
	var s object
	add := func(key string, value any) { s = append(s, member{key, value}) }
	if n.doc != "" {
		add("description", n.doc)
	}
	if n.single {
		list := *n
		list.single, list.doc = false, ""
		return append(s, member{"anyOf", []any{n.items.schema(), list.schema()}})
	}
	switch {
	case n.kind != anyKind && n.nullable:
		add("type", []any{string(n.kind), "null"})
	case n.kind != anyKind:
		add("type", string(n.kind))
	}
	if n.kind == objectKind && n.items == nil {
		var required []any
		properties := object{}
		for _, f := range n.fields {
			if f.required {
				required = append(required, f.name)
			}
			properties = append(properties, member{f.name, f.node.schema()})
		}
		add("additionalProperties", false)
		if len(required) > 0 {
			add("required", required)
		}
		add("properties", properties)
	}
	if n.keys != "" {
		add("propertyNames", ruleSchema(n.keys))
	}
	if n.nonempty {
		add("minItems", 1)
	}
	if n.unique {
		add("uniqueItems", true)
	}
	if n.items != nil {
		add(map[kind]string{arrayKind: "items", objectKind: "additionalProperties"}[n.kind], n.items.schema())
	}
	if len(n.enum) > 0 {
		values := make([]any, len(n.enum))
		for i, e := range n.enum {
			values[i] = e
		}
		add("enum", values)
	}
	if n.time {
		add("format", "date-time")
	}
	if n.min != nil {
		add("minimum", *n.min)
	}
	if n.max != nil {
		add("maximum", *n.max)
	}
	if n.rule != "" {
		s = append(s, ruleSchema(n.rule)...)
	}
	return s
}

// ruleSchema is a rule as JSON Schema keywords.
func ruleSchema(name string) object {
	r := rules[name]
	s := object{{"pattern", r.pattern}}
	if r.not != "" {
		s = append(s, member{"not", object{{"pattern", r.not}}})
	}
	if r.max > 0 {
		s = append(s, member{"maxLength", r.max})
	}
	return s
}

const width = 120

// write puts a value on one line when it fits, and one entry on each line when it does not.
func write(b *bytes.Buffer, v any, depth int) {
	var line bytes.Buffer
	oneLine(&line, v)
	if 2*depth+line.Len() <= width {
		b.Write(line.Bytes())
		return
	}
	indent := "\n" + strings.Repeat("  ", depth+1)
	switch v := v.(type) {
	case object:
		for i, m := range v {
			b.WriteString([]string{"{", ","}[min(i, 1)] + indent)
			oneLine(b, m.key)
			b.WriteString(": ")
			write(b, m.value, depth+1)
		}
		b.WriteString(indent[:len(indent)-2] + "}")
	case []any:
		for i, e := range v {
			b.WriteString([]string{"[", ","}[min(i, 1)] + indent)
			write(b, e, depth+1)
		}
		b.WriteString(indent[:len(indent)-2] + "]")
	default:
		b.Write(line.Bytes())
	}
}

func oneLine(b *bytes.Buffer, v any) {
	switch v := v.(type) {
	case object:
		b.WriteByte('{')
		for i, m := range v {
			if i > 0 {
				b.WriteString(", ")
			}
			oneLine(b, m.key)
			b.WriteString(": ")
			oneLine(b, m.value)
		}
		b.WriteByte('}')
	case []any:
		b.WriteByte('[')
		for i, e := range v {
			if i > 0 {
				b.WriteString(", ")
			}
			oneLine(b, e)
		}
		b.WriteByte(']')
	default:
		enc := json.NewEncoder(b)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(v) // a string, a number or a boolean
		b.Truncate(b.Len() - 1)
	}
}
