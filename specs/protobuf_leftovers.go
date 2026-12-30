package specs

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/compliance-framework/ccf-plugin-harness/internal/protospec"
)

// protoLeftovers are the parts of a protobuf specification that the comparison of its methods leaves out, by their name and
// then by their place.
type protoLeftovers struct {
	from  *protobuf
	spent *budget
	err   error

	asked, told map[protoreflect.FullName]protoreflect.Descriptor // the types that requests and answers lead to
	notes       map[protoreflect.FullName]protoreflect.Descriptor // the types that only say what an annotation can have
	kinds       map[string]bool                                   // the types of resources that a field of asked or told names
	seen        map[string]bool                                   // the places that were looked at
	at          map[string]map[string]string                      // what is said of a place, which counts when both versions have it
	alone       map[string]map[string]string                      // what is a part by itself
}

const (
	strayTypes       = "types that no operation leads to"
	strayServices    = "services of files that are imported"
	strayResources   = "patterns of resources that no field names"
	fieldExtensions  = "extensions of messages"
	extensionNumbers = "numbers for extensions"
)

// readOptions are those that the comparison reads, and those that are only for generated code or for a reader. What
// features and syntax do to a field or an enum is in its form, but for the rules of a text, so those two are named.
var readOptions = func() map[string]bool {
	out := map[string]bool{}
	for _, name := range strings.Fields(`
		google.api.http google.api.default_host google.api.oauth_scopes google.api.resource google.api.resource_definition
		google.api.resource_reference google.api.method_signature
		FileOptions.java_package FileOptions.java_outer_classname FileOptions.java_multiple_files FileOptions.java_generate_equals_and_hash
		FileOptions.java_string_check_utf8 FileOptions.optimize_for FileOptions.go_package FileOptions.cc_generic_services
		FileOptions.java_generic_services FileOptions.py_generic_services FileOptions.cc_enable_arenas FileOptions.objc_class_prefix
		FileOptions.csharp_namespace FileOptions.swift_prefix FileOptions.php_class_prefix FileOptions.php_namespace
		FileOptions.php_metadata_namespace FileOptions.ruby_package FileOptions.deprecated
		MessageOptions.no_standard_descriptor_accessor MessageOptions.deprecated MessageOptions.map_entry
		FieldOptions.ctype FieldOptions.packed FieldOptions.jstype FieldOptions.lazy FieldOptions.unverified_lazy FieldOptions.deprecated
		FieldOptions.weak FieldOptions.debug_redact FieldOptions.retention FieldOptions.targets
		EnumOptions.allow_alias EnumOptions.deprecated EnumValueOptions.deprecated EnumValueOptions.debug_redact
		ServiceOptions.deprecated MethodOptions.deprecated MethodOptions.idempotency_level`) {
		if !strings.HasPrefix(name, "google.") {
			name = "google.protobuf." + name
		}
		out[name] = true
	}
	return out
}()

func (p *protobuf) uncompared(newer versioned, ids []string, all bool, spent *budget) ([]string, error) {
	b, ok := newer.(*protobuf)
	if !ok {
		return nil, nil
	}
	x, y := leftoversOf(p, ids, all, spent), leftoversOf(b, ids, all, spent)
	if err := cmp.Or(x.err, y.err); err != nil {
		return nil, &UnreadableError{"what is not compared", err}
	}
	return unlike(x.beside(y), y.beside(x)), nil
}

// beside gives the parts without those that are compared, or listed as new or gone, because of what the other version has.
func (l *protoLeftovers) beside(other *protoLeftovers) map[string]map[string]string {
	out := map[string]map[string]string{}
	put := func(all map[string]map[string]string, counts func(name, at string) bool) {
		for name, places := range all {
			out[name] = map[string]string{}
			for at, text := range places {
				if counts(name, at) {
					out[name][at] = text
				}
			}
		}
	}
	put(l.at, func(_, at string) bool { return other.seen[at] })
	put(l.alone, func(name, at string) bool {
		of := protoreflect.FullName(at)
		return (name != strayTypes || !other.leads(of) && other.notes[of] == nil) && (name != strayResources || !other.kinds[at])
	})
	return out
}

func (l *protoLeftovers) leads(name protoreflect.FullName) bool {
	return l.asked[name] != nil || l.told[name] != nil
}

func leftoversOf(p *protobuf, ids []string, all bool, spent *budget) *protoLeftovers {
	l := &protoLeftovers{from: p, spent: spent, kinds: map[string]bool{}, seen: map[string]bool{}, at: map[string]map[string]string{}, alone: map[string]map[string]string{}}
	if all { // those too that only this version has, or else what they lead to would seem to belong to none
		ids = keys(p.list(), nil)
	}
	var in, out []protoreflect.Descriptor
	for _, id := range ids {
		m := p.Method(id)
		in, out = append(in, m.Input()), append(out, m.Output())
		l.options(string(m.FullName()), m)
		l.options(string(m.Parent().FullName()), m.Parent())
	}
	l.asked, l.told = l.led(in), l.led(out)
	l.file(p.Root)
	for _, types := range []map[protoreflect.FullName]protoreflect.Descriptor{l.asked, l.told} {
		for _, d := range types {
			l.declared(d)
		}
	}
	if all {
		l.everything()
	}
	return l
}

func (l *protoLeftovers) look(length int) { l.err = cmp.Or(l.err, l.spent.stepOfAll(1+length/100)) }

// led gives these types and all that their fields lead to.
func (l *protoLeftovers) led(todo []protoreflect.Descriptor) map[protoreflect.FullName]protoreflect.Descriptor {
	out := map[protoreflect.FullName]protoreflect.Descriptor{}
	for len(todo) > 0 && l.err == nil {
		next := todo[0]
		todo = todo[1:]
		if out[next.FullName()] != nil || protospec.InLibrary(next.ParentFile().Path()) {
			continue
		}
		out[next.FullName()] = next
		if m, ok := next.(protoreflect.MessageDescriptor); ok {
			for i := range m.Fields().Len() {
				l.look(0)
				todo = append(todo, typesOf(m.Fields().Get(i))...)
			}
		}
	}
	return out
}

func typesOf(f protoreflect.FieldDescriptor) []protoreflect.Descriptor {
	switch {
	case f.Message() != nil:
		return []protoreflect.Descriptor{f.Message()}
	case f.Enum() != nil:
		return []protoreflect.Descriptor{f.Enum()}
	}
	return nil
}

// declared looks at a message or an enum, at everything in it and at its file.
func (l *protoLeftovers) declared(d protoreflect.Descriptor) {
	at := string(d.FullName())
	if l.err != nil || l.seen[at] {
		return
	}
	l.file(d.ParentFile())
	l.options(at, d)
	switch d := d.(type) {
	case protoreflect.MessageDescriptor:
		for i := range d.Fields().Len() {
			f := d.Fields().Get(i)
			l.options(string(f.FullName()), f)
			for _, kind := range namesOfKinds(f) {
				if l.leads(d.FullName()) {
					l.kinds[strings.TrimPrefix(kind, "parent of ")] = true
				}
			}
		}
		for i := range d.Oneofs().Len() {
			l.options(string(d.Oneofs().Get(i).FullName()), d.Oneofs().Get(i))
		}
		var numbers []string
		for i := range d.ExtensionRanges().Len() {
			numbers = append(numbers, fmt.Sprint(d.ExtensionRanges().Get(i)))
		}
		if slices.Sort(numbers); numbers != nil {
			l.say(l.at, extensionNumbers, at, strings.Join(numbers, " "))
		}
	case protoreflect.EnumDescriptor:
		for i := range d.Values().Len() {
			l.options(at+"."+string(d.Values().Get(i).Name()), d.Values().Get(i))
		}
	}
}

func (l *protoLeftovers) file(f protoreflect.FileDescriptor) {
	if !l.seen[f.Path()] {
		l.options(f.Path(), f)
		l.say(l.at, "syntax", f.Path(), f.Syntax().String())
	}
}

// options keeps the options of a declaration that nothing else reads.
func (l *protoLeftovers) options(at string, d protoreflect.Descriptor) {
	l.seen[at] = true
	l.look(len(at))
	d.Options().ProtoReflect().Range(func(option protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		name := string(option.FullName())
		if readOptions[name] {
			return true
		}
		text := optionText(option, v)
		if f, ok := d.(protoreflect.FieldDescriptor); ok && name == "google.api.field_behavior" {
			text = l.behavior(f, v.List())
		}
		if text != "" {
			l.say(l.at, strings.TrimPrefix(name, "google.protobuf."), at, text)
		}
		return true
	})
}

// behavior writes google.api.field_behavior without the REQUIRED of a request, which is compared. The order says nothing.
func (l *protoLeftovers) behavior(f protoreflect.FieldDescriptor, all protoreflect.List) string {
	var out []string
	for i := range all.Len() {
		if n := all.Get(i).Enum(); n != protospec.Required || l.asked[f.ContainingMessage().FullName()] == nil {
			out = append(out, fmt.Sprint(n))
		}
	}
	slices.Sort(out)
	return strings.Join(slices.Compact(out), " ")
}

func (l *protoLeftovers) say(parts map[string]map[string]string, name, at, text string) {
	l.look(len(text))
	if parts[name] == nil {
		parts[name] = map[string]string{}
	}
	parts[name][at] = text
}

func optionText(option protoreflect.FieldDescriptor, v protoreflect.Value) string {
	one := func(v protoreflect.Value) string {
		if option.Message() != nil {
			return "{" + bytesOf(v.Message()) + "}" // an empty one says something too
		}
		return fmt.Sprintf("%q", v.String())
	}
	if !option.IsList() {
		return one(v)
	}
	var out strings.Builder
	for i := range v.List().Len() {
		out.WriteString(one(v.List().Get(i)))
	}
	return out.String()
}

// everything looks at what no operation leads to as well.
func (l *protoLeftovers) everything() {
	var annotations, types []protoreflect.Descriptor
	extend := func(all protoreflect.ExtensionDescriptors) (ofOptions bool) {
		for i := range all.Len() {
			f := all.Get(i)
			if of := f.ContainingMessage(); protospec.InLibrary(of.ParentFile().Path()) && strings.HasSuffix(string(of.Name()), "Options") {
				annotations, ofOptions = append(annotations, typesOf(f)...), true
			} else {
				l.say(l.alone, fieldExtensions, string(f.FullName()), string(of.FullName())+" "+wireForm(f))
			}
		}
		return ofOptions
	}
	var add func(protoreflect.EnumDescriptors, protoreflect.MessageDescriptors)
	add = func(enums protoreflect.EnumDescriptors, messages protoreflect.MessageDescriptors) {
		for i := range enums.Len() {
			types = append(types, enums.Get(i))
		}
		for i := range messages.Len() {
			if m := messages.Get(i); !m.IsMapEntry() {
				types = append(types, m)
				extend(m.Extensions())
				add(m.Enums(), m.Messages())
			}
		}
	}
	l.from.Files.RangeFiles(func(f protoreflect.FileDescriptor) bool {
		if protospec.InLibrary(f.Path()) {
			return true
		}
		l.file(f)
		first := len(types)
		add(f.Enums(), f.Messages())
		// What stands beside an annotation of Google's is for whoever writes a specification.
		if extend(f.Extensions()) && strings.HasPrefix(f.Path(), "google/api/") {
			annotations = append(annotations, types[first:]...)
		}
		if f.Path() != l.from.Root.Path() {
			for i := range f.Services().Len() {
				l.say(l.alone, strayServices, string(f.Services().Get(i).FullName()), l.service(f.Services().Get(i)))
			}
		}
		return l.err == nil
	})
	l.notes = l.led(annotations)
	for _, d := range types {
		if !l.leads(d.FullName()) && l.notes[d.FullName()] == nil {
			l.declared(d)
			l.say(l.alone, strayTypes, string(d.FullName()), shapeOf(d))
		}
	}
	for kind, patterns := range l.from.patterns() {
		if !l.kinds[kind] {
			l.say(l.alone, strayResources, kind, strings.Join(slices.Sorted(slices.Values(patterns)), "\n"))
		}
	}
}

// service writes the methods of a service, and what stands before them.
func (l *protoLeftovers) service(s protoreflect.ServiceDescriptor) string {
	l.options(string(s.FullName()), s)
	out := []string{textOption(s, "google.api.default_host") + " " + textOption(s, "google.api.oauth_scopes")}
	for i := range s.Methods().Len() {
		m := s.Methods().Get(i)
		l.options(string(m.FullName()), m)
		out = append(out, fmt.Sprintf("%s %s %s %t %t %q", m.Name(), m.Input().FullName(), m.Output().FullName(), m.IsStreamingClient(), m.IsStreamingServer(), restRules(m)))
	}
	slices.Sort(out[1:])
	return strings.Join(out, "\n")
}

// shapeOf writes what the comparison reads of a type.
func shapeOf(d protoreflect.Descriptor) string {
	var out []string
	switch d := d.(type) {
	case protoreflect.MessageDescriptor:
		beside := partners(d, d)
		for i := range d.Fields().Len() {
			f := d.Fields().Get(i)
			out = append(out, fmt.Sprintf("%s %s %s %q", f.Name(), wireForm(f), beside[f.Name()], namesOfKinds(f)))
		}
	case protoreflect.EnumDescriptor:
		out = append(out, fmt.Sprint(d.IsClosed()))
		for i := range d.Values().Len() {
			out = append(out, fmt.Sprint(d.Values().Get(i).Name(), " ", d.Values().Get(i).Number()))
		}
	}
	slices.Sort(out)
	return strings.Join(out, "\n")
}
