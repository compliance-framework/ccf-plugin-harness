package protobuf

import (
	"regexp"
	"slices"
	"strings"

	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/compliance-framework/ccf-plugin-harness/internal/protospec"
)

// resources are the patterns that the names of each type of resource can have, as google/api/resource.proto declares
// them. A type without an entry is not known, and its names are not judged.
type resources map[string][]*regexp.Regexp

var variable = regexp.MustCompile(`\{[^}]*\}`)

func resourcesOf(s *protospec.Spec) resources {
	out := resources{}
	for kind, patterns := range s.Patterns() {
		for _, pattern := range patterns {
			out[kind] = append(out[kind], nameOf(kind, pattern))
			if parent := parentOf(pattern); parent != "" {
				out["parent of "+kind] = append(out["parent of "+kind], nameOf(kind, parent))
			}
		}
	}
	return out
}

// nameOf reads a pattern, such as depots/{depot}/crates/{crate}. A name can have the service before it, as in
// //depot.example.com/depots/north. A part of a name can be -, which stands for any.
func nameOf(kind, pattern string) *regexp.Regexp {
	if pattern == "*" {
		return regexp.MustCompile(``)
	}
	var out strings.Builder
	rest := pattern
	for _, one := range variable.FindAllString(pattern, -1) {
		before, after, _ := strings.Cut(rest, one)
		out.WriteString(regexp.QuoteMeta(before))
		if strings.HasSuffix(one, "=**}") {
			out.WriteString(`.+`)
		} else {
			out.WriteString(`[^/]+`)
		}
		rest = after
	}
	service, _, _ := strings.Cut(kind, "/")
	return regexp.MustCompile(`^(?://` + regexp.QuoteMeta(service) + `/)?` + out.String() + regexp.QuoteMeta(rest) + `$`)
}

// parentOf takes the last collection and its id from a pattern. One that has no id at its end, such as
// users/{user}/settings, stands alone below its parent.
func parentOf(pattern string) string {
	parts := strings.Split(pattern, "/")
	n := len(parts) - 1
	if strings.HasPrefix(parts[n], "{") {
		n--
	}
	return strings.Join(parts[:max(n, 0)], "/")
}

// wrongName tells whether a text is no name of the resource that the field refers to, or that its message is.
func (r resources) wrongName(f protoreflect.FieldDescriptor, name string) bool {
	kinds, parents := protospec.Resources(f)
	for _, kind := range parents {
		kinds = append(kinds, "parent of "+kind)
	}
	for _, kind := range kinds {
		if patterns := r[kind]; patterns != nil && !matches(patterns, name) {
			return true
		}
	}
	return false
}

// judges tells whether the specification declares how the resource of a field is named.
func (r resources) judges(f protoreflect.FieldDescriptor) bool {
	kinds, parents := protospec.Resources(f)
	return slices.ContainsFunc(kinds, func(kind string) bool { return r[kind] != nil }) || slices.ContainsFunc(parents, func(kind string) bool { return r["parent of "+kind] != nil })
}

func matches(patterns []*regexp.Regexp, name string) bool {
	for _, p := range patterns {
		if p.MatchString(name) {
			return true
		}
	}
	return false
}

// masked are the messages that a field mask of a message can be for: those beside it, which an update has, and what comes
// back. No annotation says which, so a path has to be in one of them.
func masked(m, answer protoreflect.MessageDescriptor) []protoreflect.MessageDescriptor {
	var out []protoreflect.MessageDescriptor
	add := func(d protoreflect.MessageDescriptor) {
		if d != nil && d.Fields().Len() > 0 && d.ParentFile().Package() != "google.protobuf" && d.ParentFile().Package() != "google.longrunning" {
			out = append(out, d)
		}
	}
	fields := func(d protoreflect.MessageDescriptor) {
		for i := range d.Fields().Len() {
			if f := d.Fields().Get(i); !f.IsMap() {
				add(f.Message())
			}
		}
	}
	fields(m)
	if add(answer); answer.ParentFile().Package() != "google.longrunning" {
		fields(answer)
	}
	return out
}

// hasPath tells whether a path of a field mask leads to a field, as google/protobuf/field_mask.proto and AIP-161 write it.
func hasPath(d protoreflect.MessageDescriptor, path string) bool {
	parts := strings.Split(path, ".")
	for i, part := range parts {
		if part == "*" && (i > 0 || len(parts) == 1) {
			continue
		}
		f := d.Fields().ByName(protoreflect.Name(part))
		switch {
		case f == nil:
			return false
		case i == len(parts)-1 || f.IsMap(): // behind a map stands a key, which can have any form
			return true
		case f.Message() == nil:
			return false
		case f.Message().ParentFile().Package() == "google.protobuf":
			return true
		}
		d = f.Message()
	}
	return true
}
