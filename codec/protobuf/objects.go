package protobuf

import (
	"encoding/json"
	"maps"
	"slices"
	"strconv"

	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/internal/grpcwire"
	"github.com/compliance-framework/ccf-plugin-harness/internal/oas"
)

// What an emulator needs to know of the specification beside the checks of an exchange. A schema is a message here, by its
// full name.

// HasSchema tells whether the subset has a message.
func (c *Codec) HasSchema(ref string) bool { return c.message(ref) != nil }

// CheckObject lists what a message cannot hold of an object that is no message: a stored one. own are fields that the
// message does not have and that are allowed.
func (c *Codec) CheckObject(ref string, object map[string]any, own []string) []codec.Finding {
	d := c.message(ref)
	if d == nil {
		return []codec.Finding{place{}.misfit("the subset does not have the message").finding()}
	}
	public := make(map[string]any, len(object))
	for name, value := range object {
		if !slices.Contains(own, name) {
			public[name] = value
		}
	}
	_, broken := c.encode(d, public)
	var out []codec.Finding
	for _, one := range broken {
		out = append(out, one.finding())
	}
	return out
}

// IsText tells whether a message has a text at a path of fields, where [] stands for the items of a list.
func (c *Codec) IsText(ref string, path []string) bool {
	d := c.message(ref)
	var f protoreflect.FieldDescriptor
	for _, step := range path {
		switch {
		case f != nil && f.IsMap(): // step is a key
			f = f.MapValue()
		case step == "[]":
			continue
		case d == nil:
			return false
		default:
			if f = fieldOf(d, step); f == nil {
				return false
			}
		}
		d = f.Message()
	}
	return f != nil && f.Kind() == protoreflect.StringKind
}

// Declares tells whether a scoped operation may answer with a status. A .proto file declares no errors, so it is what the
// scope lists.
func (c *Codec) Declares(id string, status int) bool {
	op := c.operations[id]
	return op != nil && (status == grpcwire.OK.HTTP() || slices.Contains(op.Errors, status))
}

// AsRead gives an object that fits a message as the view of the message has it, so that a handler can compare the two: the
// fields by their names in JSON, enums by name, and numbers of 64 bits as text. Fields that the message does not have stay
// as they are, and so do those with their default value, which the view leaves out.
func (c *Codec) AsRead(ref string, object map[string]any) map[string]any {
	d := c.message(ref)
	if d == nil {
		return object
	}
	return asRead(d, object)
}

func asRead(d protoreflect.MessageDescriptor, object map[string]any) map[string]any {
	out := make(map[string]any, len(object))
	for name, v := range object {
		f := fieldOf(d, name)
		if f == nil {
			out[name] = v
			continue
		}
		list, isList := v.([]any)
		entries, isMap := v.(map[string]any)
		switch {
		case f.IsList() && isList:
			items := make([]any, len(list))
			for i, item := range list {
				items[i] = valueAsRead(f, item)
			}
			v = items
		case f.IsMap() && isMap:
			values := make(map[string]any, len(entries))
			for key, value := range entries {
				values[key] = valueAsRead(f.MapValue(), value)
			}
			v = values
		default:
			v = valueAsRead(f, v)
		}
		out[f.JSONName()] = v
	}
	return out
}

func valueAsRead(f protoreflect.FieldDescriptor, v any) any {
	object, isObject := v.(map[string]any)
	number, isNumber := v.(json.Number)
	switch {
	case isObject && f.Message() != nil && !ownJSON(f.Message()):
		return asRead(f.Message(), object)
	case isNumber && f.Enum() != nil:
		if n, err := strconv.ParseInt(number.String(), 10, 32); err == nil {
			if value := f.Enum().Values().ByNumber(protoreflect.EnumNumber(n)); value != nil {
				return string(value.Name())
			}
		}
	case isNumber && has64Bits(f.Kind()):
		return number.String()
	}
	return v
}

func has64Bits(k protoreflect.Kind) bool {
	return slices.Contains([]protoreflect.Kind{protoreflect.Int64Kind, protoreflect.Uint64Kind, protoreflect.Sint64Kind, protoreflect.Fixed64Kind, protoreflect.Sfixed64Kind}, k)
}

// LeavesOut lists the fields without presence that an object does not have, as JSON pointers with a * for the items of a
// list and for the keys of a map. It says nothing of a message that no scoped operation answers with. A client reads such a
// field as false, 0 or empty, and nobody can tell whether the emulator meant that.
func (c *Codec) LeavesOut(ref string, object map[string]any) []string {
	d := c.message(ref)
	if d == nil || !c.answersWith(d) {
		return nil
	}
	out := map[string]bool{}
	leftOut(d, object, "", out)
	return slices.Sorted(maps.Keys(out))
}

func leftOut(d protoreflect.MessageDescriptor, object map[string]any, at string, out map[string]bool) {
	there := map[protoreflect.FullName]any{}
	for name, v := range object {
		if f := fieldOf(d, name); f != nil && v != nil {
			there[f.FullName()] = v
		}
	}
	for i := range d.Fields().Len() {
		f := d.Fields().Get(i)
		v, ok := there[f.FullName()]
		here, inside := at+"/"+oas.Escape(f.JSONName()), f.Message()
		if !ok {
			if !f.HasPresence() {
				out[here] = true
			}
			continue
		}
		var parts []any
		object, isObject := v.(map[string]any)
		list, isList := v.([]any)
		switch {
		case f.IsMap() && isObject:
			inside, parts, here = f.MapValue().Message(), slices.Collect(maps.Values(object)), here+"/*"
		case isObject:
			parts = []any{object}
		case isList:
			parts, here = list, here+"/*"
		}
		if inside == nil || ownJSON(inside) {
			continue
		}
		for _, part := range parts {
			if part, ok := part.(map[string]any); ok {
				leftOut(inside, part, here, out)
			}
		}
	}
}

// answersWith tells whether an answer of a scoped operation can have a message in it.
func (c *Codec) answersWith(d protoreflect.MessageDescriptor) bool {
	seen := map[protoreflect.FullName]bool{}
	var reach func(protoreflect.MessageDescriptor)
	reach = func(m protoreflect.MessageDescriptor) {
		if m == nil || seen[m.FullName()] {
			return
		}
		seen[m.FullName()] = true
		for i := range m.Fields().Len() {
			reach(m.Fields().Get(i).Message()) // that of a map is its entry, which has the value as a field
		}
	}
	for _, op := range c.operations {
		reach(op.method.Output())
	}
	return seen[d.FullName()]
}
