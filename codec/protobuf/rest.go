package protobuf

import (
	"cmp"
	"encoding/json"
	"maps"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/protospec"
)

// The parameters that every REST call of Google can have. What they ask for is a matter of the form and of no message.
var (
	formParams   = []string{"$alt", "alt"}
	prettyParams = []string{"$prettyPrint", "prettyPrint"}
)

const (
	plainJSON   = "json"
	enumNumbers = "json;enum-encoding=int" // what the clients that Google generates send
)

// notStrict is the rule for a body that parsed does not read.
const notStrict = "is not JSON, or has something behind it, a name twice or bytes that are not UTF-8"

const notUTF8 = "is not UTF-8"

// noREST says why the REST calls of a method cannot be played; nil when they can.
func noREST(m protoreflect.MethodDescriptor) error {
	what := ""
	switch rule, _ := protospec.Option(m, "google.api.http"); {
	case m.IsStreamingServer():
		what = "streams of answers over REST"
	case m.Input().FullName() == "google.api.HttpBody" || m.Output().FullName() == "google.api.HttpBody":
		what = "bodies of google.api.HttpBody"
	case rule.IsValid() && answersWithAField(rule.Message()):
		what = "a REST call that has response_body"
	default:
		return nil
	}
	return contract.NotBuilt(what)
}

func answersWithAField(rule protoreflect.Message) bool {
	fields := rule.Descriptor().Fields()
	if f := fields.ByName("response_body"); f != nil && rule.Has(f) {
		return true
	}
	if f := fields.ByName("additional_bindings"); f != nil {
		for list, i := rule.Get(f).List(), 0; i < list.Len(); i++ {
			if answersWithAField(list.Get(i).Message()) {
				return true
			}
		}
	}
	return false
}

// find gives the REST call that a request is, with the variables of its path.
func (c *Codec) find(req *codec.Request) (*restCall, map[string]string) {
	for i := range c.calls {
		if call := &c.calls[i]; call.Method == req.Method {
			if vars, ok := call.template.Match(req.Path); ok {
				return call, vars
			}
		}
	}
	return nil, nil
}

// assemble makes the message of a REST call from its body, its path and its query. It is nil when the body cannot be read;
// what else does not fit is left out of it.
func (c *Codec) assemble(op *operation, req *codec.Request) (*dynamicpb.Message, []codec.Finding) {
	f, d := &findings{}, op.method.Input()
	call, vars := c.find(req)
	if call == nil || call.op != op.ID {
		f.add(contract.ReqBodyInvalid, "body", "is that of no call of the method")
		return nil, f.list
	}
	m := c.fromBody(f, d, call.Body, req)
	if m == nil {
		return nil, f.list
	}
	for _, name := range slices.Sorted(maps.Keys(vars)) {
		if !utf8.ValidString(vars[name]) { // Go would put another character there without a word
			f.add(contract.ReqParamInvalid, "path/"+name, notUTF8)
			continue
		}
		one, broken := c.encode(d, nested(d, name, []string{vars[name]}))
		if broken != nil {
			f.add(contract.ReqParamInvalid, "path/"+name, broken[0].Rule)
			continue
		}
		// A client can send the whole message as the body, with what the path has too.
		if have, ok := plainValue(m, name); ok && have[0] != "" {
			if want, _ := plainValue(one, name); have[0] != want[0] {
				f.add(contract.ReqBodyInvalid, pointer(d, name), "has another value than the path")
			}
		}
		proto.Merge(m, one)
	}
	query, ok := splitQuery(req.RawQuery)
	if !ok {
		f.add(contract.ReqParamInvalid, "query", "is not encoded as a query")
	}
	for _, name := range slices.Sorted(maps.Keys(query)) {
		values, at := query[name], "query/"+name
		first, _, _ := strings.Cut(name, ".")
		field := fieldOf(d, first)
		_, inPath := vars[name]
		switch {
		case slices.Contains(formParams, name):
			if len(values) > 1 || values[0] != plainJSON && values[0] != enumNumbers {
				f.add(contract.ReqParamInvalid, at, "is not "+plainJSON+" or "+enumNumbers+", the forms that the harness has")
			}
		case slices.Contains(prettyParams, name):
			if len(values) > 1 || !slices.Contains([]string{"", "true", "false"}, values[0]) {
				f.add(contract.ReqParamInvalid, at, "is not true or false")
			}
		case codec.TakesParam(c.signIn, op.ID, name): // the check of the sign-in reads it
		case field == nil:
			f.add(contract.ReqParamUndeclared, at, "is not declared")
		case slices.ContainsFunc(values, func(v string) bool { return !utf8.ValidString(v) }):
			f.add(contract.ReqParamInvalid, at, notUTF8)
		case inPath:
			f.add(contract.ReqParamInvalid, at, "is in the path already")
		case call.Body == "*" || call.Body == string(field.Name()):
			f.add(contract.ReqParamUndeclared, at, "belongs into the body")
		default:
			one, broken := c.encode(d, nested(d, name, values))
			if broken == nil {
				proto.Merge(m, one)
			} else if broken[0].Undeclared {
				f.add(contract.ReqParamUndeclared, at, "is not declared")
			} else {
				f.add(contract.ReqParamInvalid, at, broken[0].Rule)
			}
		}
	}
	return m, f.list
}

// fromBody reads the part of a message that the body holds: all of it, one field, or nothing.
func (c *Codec) fromBody(f *findings, d protoreflect.MessageDescriptor, holds string, req *codec.Request) *dynamicpb.Message {
	empty := dynamicpb.NewMessage(d)
	switch {
	case len(req.Body) == 0:
		return empty
	case holds == "":
		f.add(contract.ReqBodyInvalid, "body", "must be empty")
		return empty
	case !codec.IsJSON(req.Header.Get("Content-Type")):
		f.add(contract.ReqContentType, "header/content-type", "is not JSON")
	}
	value, ok := parsed(req.Body)
	if !ok {
		f.add(contract.ReqBodyInvalid, "body", notStrict)
		return nil
	}
	if holds != "*" {
		value = map[string]any{holds: value}
	}
	m, broken := c.encode(d, value)
	for _, b := range broken {
		kind := contract.ReqBodyInvalid
		if b.Undeclared {
			kind = contract.ReqBodyFieldUndeclared
		}
		f.add(kind, b.At, b.Rule)
	}
	return m
}

// nested writes the texts of a parameter such as asset.name as the JSON that stands for it.
func nested(d protoreflect.MessageDescriptor, path string, values []string) any {
	name, rest, deeper := strings.Cut(path, ".")
	f := fieldOf(d, name)
	switch {
	case f == nil:
		return map[string]any{name: nil} // it is found to be undeclared
	case deeper && f.Message() != nil && !f.IsList() && !f.IsMap() && !ownJSON(f.Message()):
		return map[string]any{name: nested(f.Message(), rest, values)}
	case deeper:
		return map[string]any{path: nil}
	}
	var list []any
	for _, text := range values {
		list = append(list, scalar(f, text))
	}
	if f.IsList() || len(list) > 1 { // more than one for a field that has one does not fit it
		return map[string]any{name: list}
	}
	return map[string]any{name: list[0]}
}

// scalar writes a text as the JSON of a field. The library reads numbers from texts too.
func scalar(f protoreflect.FieldDescriptor, text string) any {
	isBool := f.Kind() == protoreflect.BoolKind || f.Message() != nil && f.Message().FullName() == "google.protobuf.BoolValue"
	switch {
	case isBool && (text == "true" || text == "false"):
		return text == "true"
	case f.Enum() != nil && text != "" && strings.Trim(text, "0123456789") == "":
		return json.Number(cmp.Or(strings.TrimLeft(text, "0"), "0"))
	}
	return text
}

// pointer writes the path of a field as a finding has it.
func pointer(d protoreflect.MessageDescriptor, path string) string {
	at := ""
	for name := range strings.SplitSeq(path, ".") {
		f := fieldOf(d, name)
		if f == nil {
			break
		}
		at += "/" + f.JSONName()
		d = f.Message()
		if d == nil {
			break
		}
	}
	return at
}

// splitQuery reads a query. A ; is a part of a value, as the generated clients of Google have it in $alt.
func splitQuery(raw string) (query url.Values, ok bool) {
	query, ok = url.Values{}, true
	for part := range strings.SplitSeq(raw, "&") {
		name, value, _ := strings.Cut(part, "=")
		name, err := url.QueryUnescape(name)
		value, failed := url.QueryUnescape(value)
		if err != nil || failed != nil {
			ok = false
		} else if part != "" {
			query.Add(name, value)
		}
	}
	return query, ok
}

// legibleBody does for a body that is no message what legible does for one: it can be that of a field.
func (c *Codec) legibleBody(d protoreflect.MessageDescriptor, req *codec.Request, v any) any {
	if call, _ := c.find(req); call != nil && call.Body != "" && call.Body != "*" {
		whole := map[string]any{call.Body: v}
		c.legible(d, whole)
		return whole[call.Body]
	}
	return c.legible(d, v)
}

// legibleQuery writes the fields of type bytes in a query as legible does those of a body.
func (c *Codec) legibleQuery(d protoreflect.MessageDescriptor, raw string) string {
	parts := strings.Split(raw, "&")
	for i, part := range parts {
		name, value, _ := strings.Cut(part, "=")
		path, err := url.QueryUnescape(name)
		text, failed := url.QueryUnescape(value)
		if err == nil && failed == nil && isBytes(d, path) {
			parts[i] = name + "=" + url.QueryEscape(c.plainBytes(text))
		}
	}
	return strings.Join(parts, "&")
}

func isBytes(d protoreflect.MessageDescriptor, path string) bool {
	name, rest, deeper := strings.Cut(path, ".")
	f := fieldOf(d, name)
	switch {
	case f == nil || f.IsMap():
		return false
	case f.Message() == nil:
		return !deeper && f.Kind() == protoreflect.BytesKind
	}
	return !deeper && f.Message().FullName() == "google.protobuf.BytesValue" || deeper && isBytes(f.Message(), rest)
}

// checkREST judges a request that did not come over gRPC.
func (c *Codec) checkREST(f *findings, op *operation, req *codec.Request) {
	if err := noREST(op.method); err != nil {
		f.add(contract.ReqBodyInvalid, "body", err.Error())
		return
	}
	m, broken := c.assemble(op, req)
	for _, b := range broken {
		f.add(b.Kind, b.At, b.Rule)
	}
	if m != nil {
		c.checkMessages(f, []protoreflect.Message{m}, false, op.method.Output())
		f.routed(op.method, req.Header, m)
	}
}

// request reads the message of a request, whichever way it came; nil when it cannot be read.
func (c *Codec) request(op *operation, req *codec.Request) *dynamicpb.Message {
	if !isGRPC(op.ID, req) {
		if noREST(op.method) != nil {
			return nil
		}
		m, _ := c.assemble(op, req)
		return m
	}
	messages, err := c.readMessages(op.method.Input(), req.Header, req.Body, maxRequest)
	if err != nil || len(messages) != 1 {
		return nil
	}
	return messages[0]
}

// checkNames judges the texts in a request of gRPC that stand in the path over REST, where the specification does not declare
// the resource that they name: many files of Google refer to a location, and none has it. A text that can come in another
// way too, such as in the query, has no form.
func (c *Codec) checkNames(f *findings, op *operation, m protoreflect.Message) {
	fits := map[string]bool{} // by the path of the field
	for _, call := range c.calls {
		if call.op != op.ID {
			continue
		}
		for _, path := range call.template.Variables() {
			d, text := textAt(m, path)
			if d == nil || text == "" || c.resources.judges(d) {
				continue
			}
			if name, isFull := strings.CutPrefix(text, "//"); isFull {
				_, text, _ = strings.Cut(name, "/")
			}
			fits[path] = fits[path] || call.template.Takes(path, text)
		}
	}
	for _, path := range slices.Sorted(maps.Keys(fits)) {
		everywhere := !slices.ContainsFunc(c.calls, func(call restCall) bool {
			return call.op == op.ID && !slices.Contains(call.template.Variables(), path)
		})
		if everywhere && !fits[path] {
			f.add(contract.ReqBodyInvalid, pointer(m.Descriptor(), path), "resource name")
		}
	}
}

// textAt gives the field to which a path such as asset.name leads and the text of its value; nil when that is a list or a map, or there is no such field.
func textAt(m protoreflect.Message, path string) (protoreflect.FieldDescriptor, string) {
	name, rest, deeper := strings.Cut(path, ".")
	f := fieldOf(m.Descriptor(), name)
	switch {
	case f == nil || f.IsList() || f.IsMap():
	case deeper && f.Message() != nil:
		return textAt(m.Get(f).Message(), rest)
	case !deeper:
		return f, m.Get(f).String()
	}
	return nil, ""
}
