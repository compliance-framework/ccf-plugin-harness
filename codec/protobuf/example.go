package protobuf

import (
	"fmt"
	"slices"
	"strings"

	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/compliance-framework/ccf-plugin-harness/internal/protospec"
)

// Example makes up what an operation answers. A .proto file has no examples, so there is a value for every field whose
// absence nobody could see: a client reads such a field as empty, 0 or false. repairs says what is made up, and what is
// left out.
func (c *Codec) Example(id string) (object map[string]any, repairs []string, ok bool) {
	op := c.operations[id]
	if op == nil {
		return nil, nil, false
	}
	e := &example{patterns: (&protospec.Spec{Files: c.files}).Patterns(), next: strings.TrimPrefix(op.paging.Next, "/")}
	object = e.message(op.method.Output(), "", nil)
	repairs = []string{"every value is made up, because a .proto file has no examples"}
	if len(e.left) > 0 {
		repairs = append(repairs, "left out, because a client can see that they are not there: "+strings.Join(e.left, ", "))
	}
	return object, repairs, true
}

type example struct {
	patterns map[string][]string
	next     string   // the field at the top that leads to another page, which there is none of
	left     []string // the fields that were left out, as pointers
}

// message fills in a message. A message inside of itself ends with an empty list.
func (e *example) message(d protoreflect.MessageDescriptor, at string, above []protoreflect.FullName) map[string]any {
	out := map[string]any{}
	above = append(slices.Clone(above), d.FullName())
	for i := range d.Fields().Len() {
		f := d.Fields().Get(i)
		name, here := f.JSONName(), at+"/"+f.JSONName()
		switch inside := f.Message(); {
		case at == "" && name == e.next:
			out[name] = ""
		case f.IsMap():
			out[name] = map[string]any{}
			if v, ok := e.value(f.MapValue(), here+"/*", above); ok {
				out[name] = map[string]any{keyFor(f.MapKey()): v}
			}
		case f.IsList():
			out[name] = []any{}
			if v, ok := e.value(f, here+"/*", above); ok {
				out[name] = []any{v}
			}
		case f.HasPresence() || inside != nil:
			e.left = append(e.left, here)
		default:
			out[name], _ = e.value(f, here, above)
		}
	}
	return out
}

// value makes up one value of a field, in the form that protobuf's JSON mapping gives it.
func (e *example) value(f protoreflect.FieldDescriptor, at string, above []protoreflect.FullName) (v any, ok bool) {
	switch f.Kind() {
	case protoreflect.BoolKind:
		return true, true
	case protoreflect.StringKind:
		return e.text(f), true
	case protoreflect.BytesKind:
		return "ZXhhbXBsZQ==", true
	case protoreflect.FloatKind, protoreflect.DoubleKind:
		return 1.5, true
	case protoreflect.EnumKind:
		values := f.Enum().Values()
		for i := range values.Len() {
			if one := values.Get(i); one.Number() != 0 {
				return string(one.Name()), true
			}
		}
		return string(values.Get(0).Name()), true
	case protoreflect.MessageKind:
		d := f.Message()
		if protospec.InLibrary(d.ParentFile().Path()) {
			v, ok = library[d.FullName()]
			return v, ok
		}
		if slices.Contains(above, d.FullName()) {
			return nil, false
		}
		return e.message(d, at, above), true
	}
	if has64Bits(f.Kind()) {
		return "1", true
	}
	return 1, true
}

// library has values of the messages that come with every compiler and that have a form of their own in JSON.
var library = map[protoreflect.FullName]any{
	"google.protobuf.Timestamp":   "2026-01-15T12:00:00Z",
	"google.protobuf.Duration":    "1s",
	"google.protobuf.FieldMask":   "name",
	"google.protobuf.Struct":      map[string]any{"example": "example"},
	"google.protobuf.Value":       "example",
	"google.protobuf.ListValue":   []any{"example"},
	"google.protobuf.StringValue": "example",
	"google.protobuf.BoolValue":   true,
	"google.protobuf.Int32Value":  1,
	"google.protobuf.UInt32Value": 1,
	"google.protobuf.Int64Value":  "1",
	"google.protobuf.UInt64Value": "1",
	"google.protobuf.FloatValue":  1.5,
	"google.protobuf.DoubleValue": 1.5,
	"google.protobuf.BytesValue":  "ZXhhbXBsZQ==",
}

// text makes up a text. The name of a resource follows the pattern that the specification has for it.
func (e *example) text(f protoreflect.FieldDescriptor) string {
	kinds, _ := protospec.Resources(f)
	for _, kind := range kinds {
		for _, pattern := range e.patterns[kind] {
			if pattern == "*" {
				continue
			}
			return variable.ReplaceAllStringFunc(pattern, func(one string) string {
				name, _, _ := strings.Cut(strings.Trim(one, "{}"), "=") // of {crate} or {crate=**}
				return "example-" + strings.ReplaceAll(name, "_", "-")
			})
		}
	}
	return "example-" + strings.ReplaceAll(string(f.Name()), "_", "-")
}

func keyFor(f protoreflect.FieldDescriptor) string {
	switch f.Kind() {
	case protoreflect.StringKind:
		return "example"
	case protoreflect.BoolKind:
		return fmt.Sprint(true)
	}
	return "1"
}
