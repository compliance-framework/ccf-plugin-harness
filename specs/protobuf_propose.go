package specs

import (
	"fmt"
	"net"
	"slices"
	"strings"
	"unicode"

	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/protospec"
	"github.com/compliance-framework/ccf-plugin-harness/internal/shape"
)

// ProtobufProposal is what the .proto files of a vendor tell of harness.yaml, for the operations of a scope.
type ProtobufProposal struct {
	Hosts     []string // where the services are, by google.api.default_host
	Resources []contract.Resource
	Pages     map[string]contract.PageParams // of the operations whose fields have other names than AIP-158 gives them
	Notes     []string                       // what a person has to write or to check

	Operations []contract.IndexOperation // all that the specification has
}

// ProposeProtobuf reads a bundle of .proto files for what a person would look up in it.
func ProposeProtobuf(data []byte, ops []contract.ScopeOperation) (*ProtobufProposal, error) {
	p, err := parseProtobuf(data)
	if err != nil {
		return nil, err
	}
	out := &ProtobufProposal{Pages: map[string]contract.PageParams{}, Operations: p.Operations()}
	named := map[string]protoreflect.FullName{} // the message of each resource
	for _, op := range ops {
		m := p.Method(op.ID)
		if m == nil {
			return nil, &UnknownOperationError{ID: op.ID}
		}
		if v, ok := protospec.Option(m.Parent(), "google.api.default_host"); ok {
			host := v.String()
			if name, _, err := net.SplitHostPort(host); err == nil {
				host = name
			}
			if host = strings.ToLower(host); host != "" && !slices.Contains(out.Hosts, host) {
				out.Hosts = append(out.Hosts, host)
			}
		}
		if op.Use != contract.UseRead {
			continue
		}
		if op.Pagination != contract.PaginationNone {
			pages, known := proposePages(m)
			if !known {
				out.Notes = append(out.Notes, fmt.Sprintf("%s has pages, and its fields do not tell which of them lead there: write cursor, size and next for it under pages in %s", op.ID, contract.ConfigFile))
			} else if pages != (contract.PageParams{}) {
				out.Pages[op.ID] = pages
			}
		}
		objects := objectsOf(m, op.Pagination != contract.PaginationNone)
		if len(objects) == 0 {
			out.Notes = append(out.Notes, fmt.Sprintf("no message in the answer of %s has a field name, id or uid, which would tell its objects apart: write its resource in %s", op.ID, contract.ConfigFile))
		}
		for _, d := range objects {
			name := labelOf(string(d.Name()))
			switch other := named[name]; {
			case other == d.FullName():
			case !shape.Accepts("label", name):
				out.Notes = append(out.Notes, fmt.Sprintf("%s gives no name that a resource can have: write one for it in %s", d.FullName(), contract.ConfigFile))
			case other == "":
				named[name] = d.FullName()
				out.Resources = append(out.Resources, contract.Resource{Name: name, Schema: string(d.FullName()), Key: []string{keyOf(d)}})
			default:
				out.Notes = append(out.Notes, fmt.Sprintf("%s and %s would both be the resource %s, and %s has the first one: write the other one", other, d.FullName(), name, contract.ConfigFile))
			}
		}
	}
	return out, nil
}

// objectsOf finds the messages that an emulator stores for a method. A method without pages gives one object, which can have
// lists of its own. Otherwise they are those in the lists of its answer, or the answer when it has none. One that nothing
// tells apart is left out.
func objectsOf(m protoreflect.MethodDescriptor, paged bool) []protoreflect.MessageDescriptor {
	answer := m.Output()
	if !paged && keyOf(answer) != "" {
		return []protoreflect.MessageDescriptor{answer}
	}
	var out []protoreflect.MessageDescriptor
	lists := false
	for i := range answer.Fields().Len() {
		f := answer.Fields().Get(i)
		if d := f.Message(); d != nil && f.IsList() {
			lists = true
			if keyOf(d) != "" && !protospec.InLibrary(d.ParentFile().Path()) && !slices.Contains(out, d) {
				out = append(out, d)
			}
		}
	}
	if !lists && keyOf(answer) != "" {
		out = append(out, answer)
	}
	return out
}

// keyOf is the field that tells two objects apart. AIP-122 calls it name, and a message can say that it has another.
func keyOf(d protoreflect.MessageDescriptor) string {
	names := []protoreflect.Name{"name", "id", "uid"}
	if v, ok := protospec.Option(d, "google.api.resource"); ok {
		if f := v.Message().Descriptor().Fields().ByName("name_field"); f != nil {
			names = append([]protoreflect.Name{protoreflect.Name(v.Message().Get(f).String())}, names...)
		}
	}
	for _, name := range names {
		if f := d.Fields().ByName(name); f != nil && f.Kind() == protoreflect.StringKind && !f.IsList() {
			return f.JSONName()
		}
	}
	return ""
}

// proposePages finds the fields that lead to a page. The names of AIP-158 need no entry; others get one when only one field
// can be meant.
func proposePages(m protoreflect.MethodDescriptor) (pages contract.PageParams, known bool) {
	text := []protoreflect.Kind{protoreflect.StringKind}
	number := []protoreflect.Kind{protoreflect.Int32Kind, protoreflect.Uint32Kind}
	cursor := fieldFor(m.Input(), text, "page_token", "token", "cursor")
	size := fieldFor(m.Input(), number, "page_size", "size", "limit", "max")
	next := fieldFor(m.Output(), text, "next_page_token", "next", "cursor")
	if cursor == nil || size == nil || next == nil {
		return pages, false
	}
	if cursor.Name() != "page_token" {
		pages.Cursor = cursor.JSONName()
	}
	if size.Name() != "page_size" {
		pages.Size = size.JSONName()
	}
	if next.Name() != "next_page_token" {
		pages.Next = "/" + next.JSONName()
	}
	return pages, true
}

// fieldFor finds a field by its usual name, or else the only one that has one of some words in its name.
func fieldFor(d protoreflect.MessageDescriptor, kinds []protoreflect.Kind, usual protoreflect.Name, words ...string) protoreflect.FieldDescriptor {
	fits := func(f protoreflect.FieldDescriptor) bool { return !f.IsList() && slices.Contains(kinds, f.Kind()) }
	if f := d.Fields().ByName(usual); f != nil && fits(f) {
		return f
	}
	var found []protoreflect.FieldDescriptor
	for i := range d.Fields().Len() {
		f := d.Fields().Get(i)
		if parts := strings.Split(string(f.Name()), "_"); fits(f) && slices.ContainsFunc(words, func(word string) bool { return slices.Contains(parts, word) }) {
			found = append(found, f)
		}
	}
	if len(found) != 1 {
		return nil
	}
	return found[0]
}

// labelOf writes the name of a message as a label: ResourceSearchResult is resource_search_result, and IAMPolicy iam_policy.
func labelOf(name string) string {
	var out strings.Builder
	letters := []rune(name)
	for i, r := range letters {
		if i > 0 && unicode.IsUpper(r) && letters[i-1] != '_' && (!unicode.IsUpper(letters[i-1]) || i+1 < len(letters) && unicode.IsLower(letters[i+1])) {
			out.WriteByte('_')
		}
		out.WriteRune(unicode.ToLower(r))
	}
	return out.String()
}
