package protobuf

import (
	"slices"
	"strings"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
)

var _ codec.Selector = (*Codec)(nil)

// Selects implements codec.Selector. A field has its name in JSON or in the specification, and one of a message inside has
// the name of that one before it, such as asset.name.
func (c *Codec) Selects(id, name string) (has []string, ok bool) {
	op := c.operations[id]
	if op == nil {
		return nil, false
	}
	return plainFields(op.method.Input(), true), jsonPath(op.method.Input(), name) != nil
}

// plainFields lists the fields of a message that have a plain value, and with inside those of the messages in it.
func plainFields(d protoreflect.MessageDescriptor, inside bool) (out []string) {
	for i := range d.Fields().Len() {
		f := d.Fields().Get(i)
		switch {
		case isPlain(f):
			out = append(out, f.JSONName())
		case inside && isInside(f):
			for _, one := range plainFields(f.Message(), false) {
				out = append(out, f.JSONName()+"."+one)
			}
		}
	}
	return out
}

// isPlain tells whether a field, or each item of its list, is a text, a number or a boolean in JSON.
func isPlain(f protoreflect.FieldDescriptor) bool {
	switch {
	case f.IsMap():
		return false
	case f.Message() == nil:
		return true
	}
	return ownJSON(f.Message()) && !slices.Contains([]protoreflect.Name{"Any", "Struct", "Value", "ListValue"}, f.Message().Name())
}

// isInside tells whether a field holds one message with fields of its own.
func isInside(f protoreflect.FieldDescriptor) bool {
	return f.Message() != nil && !f.IsList() && !f.IsMap() && !ownJSON(f.Message())
}

// jsonPath gives the names in JSON that lead to a field with a plain value; nil when there is none.
func jsonPath(d protoreflect.MessageDescriptor, name string) (out []string) {
	first, rest, deeper := strings.Cut(name, ".")
	f := fieldOf(d, first)
	switch {
	case f == nil:
		return nil
	case !deeper && isPlain(f):
		return []string{f.JSONName()}
	case deeper && isInside(f):
		if way := jsonPath(f.Message(), rest); way != nil {
			return append([]string{f.JSONName()}, way...)
		}
	}
	return nil
}

// Fits implements codec.Selector. A field without presence that is not in the message has its default value, for nobody can
// tell the two apart.
func (c *Codec) Fits(id string, req *codec.Request, _ codec.Match, want map[string]string) bool {
	op := c.operations[id]
	if op == nil {
		return false
	}
	m := c.request(op, req)
	if m == nil {
		return false
	}
	byName, _ := c.value(m, true)
	byNumber, _ := c.write(m, protojson.MarshalOptions{EmitDefaultValues: true, UseEnumNumbers: true})
	for name, value := range want {
		way := jsonPath(op.method.Input(), name)
		if !slices.ContainsFunc([]any{byName, byNumber}, func(message any) bool { return slices.Contains(codec.Texts(follow(message, way)), value) }) {
			return false
		}
	}
	return true
}

// follow gives what an object has at the end of a way of names.
func follow(v any, way []string) any {
	for _, step := range way {
		object, _ := v.(map[string]any)
		v = object[step]
	}
	return v
}
