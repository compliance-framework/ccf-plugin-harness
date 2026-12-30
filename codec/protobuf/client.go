package protobuf

import (
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/internal/grpcwire"
	"github.com/compliance-framework/ccf-plugin-harness/internal/oas"
	"github.com/compliance-framework/ccf-plugin-harness/internal/protospec"
)

// What a client that knows the specification can make of an operation. A parameter is a field of the request message, by its
// name in JSON.

// Params lists the fields of the request of a scoped operation, with values to try. Only what the specification itself shows
// is tried: the values of an enum, and both of a boolean that tells false from nothing. A nil among the wrong values is a
// field that is left out.
func (c *Codec) Params(id string) []codec.Param {
	op := c.operations[id]
	if op == nil {
		return nil
	}
	var out []codec.Param
	in := op.method.Input()
	for i := range in.Fields().Len() {
		f := in.Fields().Get(i)
		p := codec.Param{Name: f.JSONName(), In: "body", Required: protospec.IsRequired(f)}
		if one := f.ContainingOneof(); one != nil { // that of an optional field has no other member
			for i := range one.Fields().Len() {
				if name := one.Fields().Get(i).JSONName(); name != p.Name {
					p.Or = append(p.Or, name)
				}
			}
		}
		p.Valid, p.Invalid = c.values(f)
		if p.Required {
			p.Invalid = append([]any{nil}, p.Invalid...)
		}
		p.Invalid = slices.DeleteFunc(p.Invalid, func(v any) bool { return !c.refuses(id, p.Name, v) })
		out = append(out, p)
	}
	return out
}

// values gives some that a field takes, and some that it does not when the check of a request agrees.
func (c *Codec) values(f protoreflect.FieldDescriptor) (valid, invalid []any) {
	switch {
	case f.IsMap():
		return nil, nil
	case f.Enum() != nil:
		all := f.Enum().Values()
		most := protoreflect.EnumNumber(0)
		for i := range all.Len() {
			if one := all.Get(i); one.Number() != 0 { // 0 says that nothing was said
				valid = append(valid, string(one.Name()))
			}
			most = max(most, all.Get(i).Number())
		}
		invalid = []any{int64(most) + 1}
	case f.Kind() == protoreflect.BoolKind && f.HasPresence():
		valid = []any{true, false}
	case f.Kind() == protoreflect.BoolKind:
		valid = []any{true}
	case f.Kind() == protoreflect.StringKind:
		for _, text := range []string{"not-a-name", "not/a/name"} { // one of the two fits no pattern
			if c.resources.wrongName(f, text) {
				invalid = []any{text}
				break
			}
		}
	}
	if f.IsList() {
		for _, list := range [][]any{valid, invalid} {
			for i := range list {
				list[i] = []any{list[i]}
			}
		}
	}
	return valid, invalid
}

// refuses tells whether the check of a request finds something wrong with a field when it has a value.
func (c *Codec) refuses(id, name string, value any) bool {
	req, err := c.Build(id, map[string]any{name: value})
	return err == nil && slices.ContainsFunc(c.CheckRequest(req, c.Identify(req)), func(f codec.Finding) bool { return isIn(name, f.At) })
}

// isIn tells whether a finding is about a parameter.
func isIn(name, at string) bool {
	own := "/" + oas.Escape(name)
	return at == own || strings.HasPrefix(at, own+"/")
}

// Needs tells whether an operation cannot be called without a field.
func (c *Codec) Needs(id string) bool {
	return slices.ContainsFunc(c.Params(id), func(p codec.Param) bool { return p.Required })
}

// Untried lists the fields that Params gives no value for.
func (c *Codec) Untried(id string) []string {
	var out []string
	for _, p := range c.Params(id) {
		if !p.Required && len(p.Valid) == 0 {
			out = append(out, "query/"+p.Name)
		}
	}
	return out
}

// Errors lists the statuses that the specification declares for an operation: a .proto file has none.
func (c *Codec) Errors(string) []int { return nil }

// Build writes the call of a scoped operation over gRPC. A parameter that is nil is left out. The request has no Base and no
// credential.
func (c *Codec) Build(id string, params map[string]any) (*codec.Request, error) {
	op := c.operations[id]
	if op == nil {
		return nil, fmt.Errorf("%s is not in the scope", id)
	}
	given := map[string]any{} // a nil map is no message
	maps.Copy(given, params)
	maps.DeleteFunc(given, func(_ string, v any) bool { return v == nil })
	if wrong := unknown(op, given); len(wrong) > 0 {
		return nil, fmt.Errorf("%s: %s", id, wrong[0])
	}
	m, broken := c.encode(op.method.Input(), given)
	if broken != nil {
		return nil, fmt.Errorf("%s: %s", id, misfitText(broken[0]))
	}
	data, err := proto.MarshalOptions{AllowPartial: true, Deterministic: true}.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("%s: the request cannot be written", id)
	}
	return &codec.Request{Method: http.MethodPost, Path: "/" + id, Header: http.Header{"Content-Type": {grpcwire.MediaType}, "Te": {"trailers"}}, Body: grpcwire.Frame(nil, data)}, nil
}

func misfitText(m misfit) string { return strings.TrimPrefix(m.shown, "/") + " " + m.Rule }

// unknown says which parameters are no fields of the request.
func unknown(op *operation, params map[string]any) (out []string) {
	in := op.method.Input()
	for _, name := range slices.Sorted(maps.Keys(params)) {
		switch f := fieldOf(in, name); {
		case f == nil:
			out = append(out, fmt.Sprintf("%s is no field of %s", name, in.FullName()))
		case f.JSONName() != name:
			out = append(out, name+" is called "+f.JSONName()+" here, as in JSON")
		}
	}
	return out
}

// Misfit says which of these parameters the specification does not allow, and what it wants.
func (c *Codec) Misfit(id string, params map[string]any) []string {
	op := c.operations[id]
	if op == nil {
		return nil
	}
	if out := unknown(op, params); len(out) > 0 {
		return out
	}
	if params == nil {
		params = map[string]any{}
	}
	if _, broken := c.encode(op.method.Input(), params); broken != nil {
		out := make([]string, len(broken))
		for i, one := range broken {
			out[i] = misfitText(one)
		}
		return out
	}
	req, err := c.Build(id, params)
	if err != nil {
		return []string{err.Error()}
	}
	var out []string
	for _, f := range c.CheckRequest(req, c.Identify(req)) {
		if !strings.HasPrefix(f.At, "/") { // the request has no credential yet
			continue
		}
		rule := f.Rule
		switch rule {
		case "required":
			rule = "is missing"
		case "enum":
			rule = "is no value of the enum"
		case "resource name":
			rule = "is no name that the pattern of the resource allows"
		case "field mask":
			rule = "has a path that leads to no field"
		}
		out = append(out, strings.TrimPrefix(f.At, "/")+" "+rule)
	}
	return out
}

// Sent gives the value that a request has for a parameter, whichever way it came. A field that cannot tell its default value
// from nothing always has one.
func (c *Codec) Sent(id string, req *codec.Request, name string) (value any, was bool) {
	op := c.operations[id]
	if op == nil {
		return nil, false
	}
	m := c.request(op, req)
	if m == nil {
		return nil, false
	}
	v, _ := c.value(m, true)
	fields, _ := v.(map[string]any)
	value, was = fields[name]
	return value, was
}

// Received gives a good answer as JSON has it, with a field of type bytes in base64: what a client library makes of its value
// too, and what the store has. defaults says whether the fields with their default value are there. It is nil for any other
// answer.
func (c *Codec) Received(id string, resp *codec.Response, defaults bool) any {
	op := c.operations[id]
	if op == nil {
		return nil
	}
	messages, ok := c.good(op, resp)
	if !ok {
		return nil
	}
	list := []any{}
	for _, m := range messages {
		v, ok := c.value(m, defaults)
		if !ok {
			return nil
		}
		list = append(list, v)
	}
	switch {
	case op.method.IsStreamingServer():
		return list
	case len(list) == 1:
		return list[0]
	}
	return nil
}

// Items is the place of the list that an answer is about: the first repeated field, as AIP-4233 has it. It is empty when
// there is none.
func (c *Codec) Items(id string) string {
	op := c.operations[id]
	if op == nil {
		return ""
	}
	if f := listIn(op.method.Output()); f != nil {
		return "/" + f.JSONName()
	}
	return ""
}

// PlacesOf lists where an answer has a message, or a list of them. An empty text is the answer itself. In a stream it is
// where each message of it has one or some, whatever list says. Without a schema any list of messages is one.
func (c *Codec) PlacesOf(id, schema string, list bool) []string {
	op := c.operations[id]
	if op == nil {
		return nil
	}
	streams := op.method.IsStreamingServer()
	var out []string
	is := func(d protoreflect.MessageDescriptor) bool {
		return d != nil && schema != "" && string(d.FullName()) == schema
	}
	var look func(d protoreflect.MessageDescriptor, at string, around []protoreflect.FullName)
	look = func(d protoreflect.MessageDescriptor, at string, around []protoreflect.FullName) {
		if (streams || !list) && is(d) {
			out = append(out, at)
			return
		}
		if slices.Contains(around, d.FullName()) || ownJSON(d) {
			return
		}
		for i := range d.Fields().Len() {
			switch f := d.Fields().Get(i); {
			case f.IsMap() || f.Message() == nil:
			case f.IsList():
				if (streams || list) && (is(f.Message()) || schema == "") {
					out = append(out, at+"/"+f.JSONName())
				}
			default:
				look(f.Message(), at+"/"+f.JSONName(), append(around, d.FullName()))
			}
		}
	}
	look(op.method.Output(), "", nil)
	return out
}

// Instead lists where an answer has something in the place of what stands at a place: the other members of each oneof that
// the way there leads through.
func (c *Codec) Instead(id, at string) (out []string) {
	op := c.operations[id]
	if op == nil {
		return nil
	}
	d, before := op.method.Output(), ""
	for step := range strings.SplitSeq(strings.TrimPrefix(at, "/"), "/") {
		f := fieldOf(d, oas.Unescape(step))
		if f == nil {
			break
		}
		if one := f.ContainingOneof(); one != nil { // that of an optional field has no other member
			for i := range one.Fields().Len() {
				if other := one.Fields().Get(i); other != f {
					out = append(out, before+"/"+oas.Escape(other.JSONName()))
				}
			}
		}
		if d, before = f.Message(), before+"/"+oas.Escape(f.JSONName()); d == nil {
			break
		}
	}
	return out
}

// Stored gives a stored object as the answer to a request has it at a place: with every field that has its default value,
// without those that the message there does not have, and without those that a field mask of the request leaves out. at is
// one of PlacesOf, or leads to the list or the object in another way. req can be nil.
func (c *Codec) Stored(id, at string, object map[string]any, req *codec.Request) map[string]any {
	op := c.operations[id]
	if op == nil {
		return object
	}
	d := op.method.Output()
	for step := range strings.SplitSeq(strings.Trim(at, "/"), "/") {
		if step == "" {
			break
		}
		f := fieldOf(d, oas.Unescape(step))
		if f == nil || f.IsMap() || f.Message() == nil {
			return object
		}
		d = f.Message()
	}
	object = declared(d, object)
	if req != nil {
		if paths := pathsFor(c.request(op, req), d, at); len(paths) > 0 {
			whole := object
			object = map[string]any{}
			for _, path := range paths {
				take(object, whole, strings.Split(path, "."))
			}
		}
	}
	m, broken := c.encode(d, object)
	if broken != nil {
		return object
	}
	v, _ := c.value(m, true)
	if out, ok := v.(map[string]any); ok {
		return out
	}
	return object
}

// pathsFor gives the paths, as JSON has them, of the field mask that a request has for the message at a place of its answer.
// There is none when a path leads to nothing there: then the mask is for something else.
func pathsFor(m *dynamicpb.Message, d protoreflect.MessageDescriptor, at string) (paths []string) {
	if m == nil {
		return nil
	}
	in := m.Descriptor().Fields()
	for i := range in.Len() {
		f := in.Get(i)
		if f.IsList() || f.Message() == nil || f.Message().FullName() != fieldMask || !m.Has(f) {
			continue
		}
		list := m.Get(f).Message().Get(f.Message().Fields().ByName("paths")).List()
		for i := range list.Len() {
			path := list.Get(i).String()
			if !hasPath(d, path) { // it can begin at the answer itself, such as crates.name
				path = strings.TrimPrefix(path, snake(strings.ReplaceAll(strings.Trim(at, "/"), "/", "."))+".")
			}
			if !hasPath(d, path) || strings.Contains(path, "*") {
				return nil
			}
			paths = append(paths, camel(path))
		}
	}
	return paths
}

// take copies what a path leads to, also into every item of a list.
func take(to, from map[string]any, path []string) {
	name := path[0]
	value, there := from[name]
	if !there {
		return
	}
	object, isObject := value.(map[string]any)
	list, isList := value.([]any)
	switch part, _ := to[name].(map[string]any); {
	case len(path) == 1:
		to[name] = value
	case isObject:
		if part == nil {
			part = map[string]any{}
		}
		take(part, object, path[1:])
		to[name] = part
	case isList:
		parts, _ := to[name].([]any)
		if parts == nil {
			parts = make([]any, len(list))
		}
		for i, item := range list {
			inside, _ := parts[i].(map[string]any)
			if inside == nil {
				inside = map[string]any{}
			}
			if object, ok := item.(map[string]any); ok {
				take(inside, object, path[1:])
			}
			parts[i] = inside
		}
		to[name] = parts
	}
}

// declared leaves out what a message does not have, on every level.
func declared(d protoreflect.MessageDescriptor, object map[string]any) map[string]any {
	out := map[string]any{}
	for name, v := range object {
		f := fieldOf(d, name)
		if f == nil {
			continue
		}
		inside := f.Message()
		if f.IsMap() {
			inside = f.MapValue().Message()
		}
		if inside != nil && !ownJSON(inside) {
			v = declaredIn(f, inside, v)
		}
		out[name] = v
	}
	return out
}

// declaredIn does the same for the value of a field that has messages.
func declaredIn(f protoreflect.FieldDescriptor, d protoreflect.MessageDescriptor, v any) any {
	one := func(v any) any {
		if object, ok := v.(map[string]any); ok {
			return declared(d, object)
		}
		return v
	}
	switch in := v.(type) {
	case []any:
		out := make([]any, len(in))
		for i, item := range in {
			out[i] = one(item)
		}
		return out
	case map[string]any:
		if f.IsMap() {
			out := map[string]any{}
			for key, value := range in {
				out[key] = one(value)
			}
			return out
		}
	}
	return one(v)
}
