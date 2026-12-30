package protospec

import (
	"google.golang.org/protobuf/reflect/protoreflect"
)

// Patterns are the forms that the names of each type of resource can have, as google/api/resource.proto declares them.
func (s *Spec) Patterns() map[string][]string {
	out := map[string][]string{}
	add := func(m protoreflect.Message) {
		f := m.Descriptor().Fields().ByName("pattern")
		if f == nil || !f.IsList() {
			return
		}
		for list, i := m.Get(f).List(), 0; i < list.Len(); i++ {
			out[text(m, "type")] = append(out[text(m, "type")], list.Get(i).String())
		}
	}
	var messages func(protoreflect.MessageDescriptors)
	messages = func(all protoreflect.MessageDescriptors) {
		for i := range all.Len() {
			if v, ok := Option(all.Get(i), "google.api.resource"); ok {
				add(v.Message())
			}
			messages(all.Get(i).Messages())
		}
	}
	s.Files.RangeFiles(func(f protoreflect.FileDescriptor) bool {
		if v, ok := Option(f, definition); ok {
			for i := range v.List().Len() {
				add(v.List().Get(i).Message())
			}
		}
		messages(f.Messages())
		return true
	})
	return out
}

// Resources are the types of which a field has a name: those that it refers to, and that of its message when the field is
// where the message has its own name. parentOf are those of which it names the parent.
func Resources(f protoreflect.FieldDescriptor) (kinds, parentOf []string) {
	if v, ok := Option(f, "google.api.resource_reference"); ok {
		if kind := text(v.Message(), "type"); kind != "" {
			kinds = append(kinds, kind)
		}
		if kind := text(v.Message(), "child_type"); kind != "" {
			parentOf = append(parentOf, kind)
		}
	}
	if v, ok := Option(f.ContainingMessage(), "google.api.resource"); ok {
		if own := text(v.Message(), "name_field"); own == string(f.Name()) || own == "" && f.Name() == "name" {
			kinds = append(kinds, text(v.Message(), "type"))
		}
	}
	return kinds, parentOf
}

// Required is the value of google.api.FieldBehavior with that name.
const Required protoreflect.EnumNumber = 2

// IsRequired tells whether google.api.field_behavior says that a request has to have a field.
func IsRequired(f protoreflect.FieldDescriptor) bool {
	v, ok := Option(f, "google.api.field_behavior")
	if !ok {
		return false
	}
	for i := range v.List().Len() {
		if v.List().Get(i).Enum() == Required {
			return true
		}
	}
	return false
}

// text reads a text of an option; empty when there is no such field.
func text(m protoreflect.Message, name protoreflect.Name) string {
	f := m.Descriptor().Fields().ByName(name)
	if f == nil || f.Kind() != protoreflect.StringKind || f.IsList() {
		return ""
	}
	return m.Get(f).String()
}
