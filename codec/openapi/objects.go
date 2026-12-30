package openapi

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// What an emulator needs to know of the specification beside the checks of an exchange.

func (c *Codec) component(ref string) *openapi3.Schema {
	name, ok := strings.CutPrefix(ref, "#/components/schemas/")
	if found := c.components[name]; ok && found != nil {
		return found.Value
	}
	return nil
}

// HasSchema tells whether the subset has a schema.
func (c *Codec) HasSchema(ref string) bool { return c.component(ref) != nil }

// CheckObject lists what breaks a schema in an object that is no message: a stored one. own are fields
// that the schema does not have and that are allowed.
func (c *Codec) CheckObject(ref string, object map[string]any, own []string) []codec.Finding {
	schema := c.component(ref)
	if schema == nil {
		return []codec.Finding{{Kind: contract.ResBodyInvalid, At: "body", Rule: "the subset does not have the schema"}}
	}
	public := make(map[string]any, len(object))
	for name, value := range object {
		if !slices.Contains(own, name) {
			public[name] = value
		}
	}
	f := &findings{}
	c.schemas.check(f, schema, public, asResponse, contract.ResBodyInvalid, contract.ResFieldUndeclared)
	return f.list
}

// IsText tells whether the schema has a text at a path of fields, where [] stands for the items of a
// list.
func (c *Codec) IsText(ref string, path []string) bool {
	at := []*openapi3.Schema{c.component(ref)}
	for _, step := range path {
		d := &declaration{fields: map[string][]*openapi3.Schema{}}
		for _, schema := range at {
			collectAll(d, schema, 0)
		}
		if step == "[]" {
			at = d.items
		} else if at = d.fields[step]; at == nil {
			at = d.values
		}
	}
	return slices.ContainsFunc(at, func(s *openapi3.Schema) bool { return s != nil && s.Type.Includes(openapi3.TypeString) })
}

// collectAll gathers what a schema and all its parts declare, whatever the value is.
func collectAll(d *declaration, schema *openapi3.Schema, depth int) {
	if schema == nil || depth > 20 {
		return
	}
	for name, field := range schema.Properties {
		d.fields[name] = append(d.fields[name], field.Value)
	}
	if schema.Items != nil {
		d.items = append(d.items, schema.Items.Value)
	}
	if extra := schema.AdditionalProperties.Schema; extra != nil {
		d.values = append(d.values, extra.Value)
	}
	for _, parts := range []openapi3.SchemaRefs{schema.AllOf, schema.OneOf, schema.AnyOf} {
		for _, part := range parts {
			collectAll(d, part.Value, depth+1)
		}
	}
}

// Declares tells whether a scoped operation may answer with a status: the specification has it, or the
// scope lists it.
func (c *Codec) Declares(id string, status int) bool {
	op := c.operations[id]
	return op != nil && (response(op, status) != nil || slices.Contains(op.Errors, status))
}

// Errors lists the error statuses that the specification declares for an operation, one by one.
func (c *Codec) Errors(id string) []int {
	op := c.operations[id]
	if op == nil {
		return nil
	}
	var out []int
	for code := range op.route.Operation.Responses.Map() {
		if status, err := strconv.Atoi(code); err == nil && status >= http.StatusBadRequest {
			out = append(out, status)
		}
	}
	slices.Sort(out)
	return out
}

// Statuses lists what a scoped operation may answer with, as the specification writes it, such as 404 or 4XX, and the errors
// that the plan adds.
func (c *Codec) Statuses(id string) []string {
	op := c.operations[id]
	if op == nil {
		return nil
	}
	out := slices.Collect(maps.Keys(op.route.Operation.Responses.Map()))
	for _, status := range op.Errors {
		out = append(out, strconv.Itoa(status))
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// HasBody tells whether the specification declares a body for an operation's answer of a status.
func (c *Codec) HasBody(id string, status int) bool {
	op := c.operations[id]
	if op == nil || noBody(op.route.Method, status) {
		return false
	}
	declared := response(op, status)
	return declared != nil && len(declared.Content) > 0
}

// SaysByStatus tells whether every good answer of an operation has no body, so that its status is all that it says. statuses
// has them, and the 404 when it has one.
func (c *Codec) SaysByStatus(id string) (statuses []int, ok bool) {
	for _, code := range c.Statuses(id) {
		status, err := strconv.Atoi(strings.Replace(code, "XX", "00", 1))
		if err != nil || status >= http.StatusBadRequest {
			continue
		}
		if c.HasBody(id, status) {
			return nil, false
		}
		if status >= http.StatusOK && !strings.HasSuffix(code, "XX") && status != http.StatusNotModified {
			statuses = append(statuses, status)
		}
	}
	if ok = len(statuses) > 0; ok && c.Declares(id, http.StatusNotFound) {
		statuses = append(statuses, http.StatusNotFound)
	}
	return statuses, ok
}

// ErrorForm gives an error the form that the specification has for an operation's answer of this status: its
// media type, which is empty when there is no content, and what the schema declares of the body. A vendor's
// errors do not all have one form, and an emulator writes them from one template. more is what the kit has to say
// beside that, such as which field is wrong; it is left out where the vendor has no place for it. For a media type
// that is not JSON there is no body.
func (c *Codec) ErrorForm(id string, status int, body any, more map[string]any) (mediaType string, out any) {
	const usual = "application/json"
	op := c.operations[id]
	if op == nil {
		return usual, body
	}
	schema := c.envelope
	mediaType = usual
	if declared := response(op, status); declared != nil {
		if len(declared.Content) == 0 {
			return "", nil
		}
		names := slices.SortedFunc(maps.Keys(declared.Content), func(a, b string) int { // the usual one first, then JSON
			return cmp.Or(cmp.Compare(rank(a), rank(b)), strings.Compare(a, b))
		})
		mediaType = names[0]
		if rank(mediaType) == notJSON {
			return mediaType, nil
		}
		media := declared.Content[mediaType]
		if strings.Contains(mediaType, "*") {
			mediaType = usual
		}
		if schema = nil; media != nil && media.Schema != nil {
			schema = media.Schema.Value
		}
	}
	if schema == nil {
		return mediaType, body
	}
	if fields, isObject := body.(map[string]any); isObject && len(more) > 0 {
		whole := maps.Clone(fields)
		maps.Copy(whole, more)
		if out, _ = c.fitting([]*openapi3.Schema{schema}, whole); c.fits(schema, out) {
			return mediaType, out
		}
	}
	if out, _ = c.fitting([]*openapi3.Schema{schema}, body); out == nil {
		out = map[string]any{}
	}
	if !c.fits(schema, out) { // this status has another form than the vendor's other errors
		if whole := c.complete([]*openapi3.Schema{schema}, out, firstText(body), status, 0); c.fits(schema, whole) {
			return mediaType, whole
		}
	}
	return mediaType, out
}

// complete adds to a value what a schema requires and the template of the vendor's errors does not have: a text is the
// message then, and a number the status.
func (c *Codec) complete(schemas []*openapi3.Schema, value any, message string, status, depth int) any {
	const deepest = 5
	if depth > deepest {
		return value
	}
	d := &declaration{fields: map[string][]*openapi3.Schema{}}
	for _, schema := range schemas {
		collectAll(d, schema, 0)
	}
	is := func(kind string) bool {
		return slices.ContainsFunc(schemas, func(s *openapi3.Schema) bool { return hasType(s, kind) })
	}
	switch value := value.(type) {
	case map[string]any:
		out := maps.Clone(value)
		for _, schema := range schemas {
			for _, name := range required(schema, 0) {
				if _, there := out[name]; !there {
					out[name] = c.complete(d.fields[name], nil, message, status, depth+1)
				}
			}
		}
		return out
	case nil:
		for _, schema := range schemas {
			if len(schema.Enum) > 0 {
				return schema.Enum[0]
			}
		}
		switch {
		case is(openapi3.TypeObject):
			return c.complete(schemas, map[string]any{}, message, status, depth)
		case is(openapi3.TypeArray):
			return []any{c.complete(d.items, nil, message, status, depth+1)}
		case is(openapi3.TypeString):
			return message
		case is(openapi3.TypeInteger), is(openapi3.TypeNumber):
			return status
		case is(openapi3.TypeBoolean):
			return false
		}
	}
	return value
}

// firstText is the message in the body of an error: the first text that is neither an address nor a number.
func firstText(v any) string {
	switch v := v.(type) {
	case string:
		if _, err := strconv.Atoi(v); err != nil && !strings.Contains(v, "://") {
			return v
		}
	case []any:
		for _, item := range v {
			if text := firstText(item); text != "" {
				return text
			}
		}
	case map[string]any:
		for _, name := range sortedKeys(v) {
			if text := firstText(v[name]); text != "" {
				return text
			}
		}
	}
	return ""
}

func (c *Codec) fits(schema *openapi3.Schema, v any) bool {
	f := &findings{}
	c.schemas.check(f, schema, v, asResponse, contract.ResBodyInvalid, contract.ResFieldUndeclared)
	return len(f.list) == 0
}

// fitting gives a value of an error in the form that one of these schemas has. What an object or a list has too much
// is left out. A status that is a text becomes a number where one is wanted. The kit lists what is wrong with a
// request as objects with a field and a code, and a vendor can have texts there, also beside another operation with
// objects. ok is false for a value that has no such form, and then it is left out itself.
func (c *Codec) fitting(schemas []*openapi3.Schema, value any) (v any, ok bool) {
	fits := func(v any) bool {
		return slices.ContainsFunc(schemas, func(s *openapi3.Schema) bool { return c.fits(s, v) })
	}
	if fits(value) {
		return value, true
	}
	d := &declaration{fields: map[string][]*openapi3.Schema{}}
	for _, schema := range schemas {
		collectAll(d, schema, 0)
	}
	switch value := value.(type) {
	case string:
		if _, err := strconv.Atoi(value); err == nil && fits(json.Number(value)) {
			return json.Number(value), true
		}
	case map[string]any:
		if len(d.fields)+len(d.values) == 0 {
			return value, false
		}
		out := map[string]any{}
		for name, field := range value {
			in := d.fields[name]
			if in == nil {
				in = d.values
			}
			if v, ok := c.fitting(in, field); ok && in != nil {
				out[name] = v
			}
		}
		return out, len(out) > 0
	case []any:
		var out, texts []any
		for _, one := range value {
			if object, _ := one.(map[string]any); object["field"] != nil {
				texts = append(texts, fmt.Sprintf("%v: %v", object["field"], object["code"]))
			}
			if v, ok := c.fitting(d.items, one); ok {
				out = append(out, v)
			}
		}
		if len(out) == 0 && fits(texts) {
			return texts, len(texts) > 0
		}
		return out, len(out) > 0
	}
	return nil, false
}

const notJSON = 3

func rank(mediaType string) int {
	switch {
	case strings.HasPrefix(mediaType, "application/json"):
		return 0
	case codec.IsJSON(mediaType):
		return 1
	case mediaType == "*/*" || mediaType == "application/*":
		return 2
	}
	return notJSON
}

// OnlyDeclared takes the fields away, at every depth, that the specification does not have in an answer
// of this status: an object that is stored has more than each answer shows of it.
func (c *Codec) OnlyDeclared(id string, status int, body any) any {
	if schema := c.answer(id, status); schema != nil {
		return onlyDeclared(body, []*openapi3.Schema{schema})
	}
	return body
}

// OnlyDeclaredItem does the same for an object of the list that an answer is, or that it has.
func (c *Codec) OnlyDeclaredItem(id string, status int, object any) any {
	d := &declaration{fields: map[string][]*openapi3.Schema{}}
	collectAll(d, c.answer(id, status), 0)
	items := d.items
	for _, name := range sortedKeys(d.fields) {
		if len(items) > 0 {
			break
		}
		inside := &declaration{fields: map[string][]*openapi3.Schema{}}
		for _, schema := range d.fields[name] {
			collectAll(inside, schema, 0)
		}
		items = inside.items
	}
	return onlyDeclared(object, items)
}

// answer is the schema of the JSON that an operation answers with; nil when the specification has none.
func (c *Codec) answer(id string, status int) *openapi3.Schema {
	op := c.operations[id]
	if op == nil {
		return nil
	}
	if declared := response(op, status); declared != nil {
		if media := jsonOf(declared.Content); media != nil && media.Schema != nil {
			return media.Schema.Value
		}
	}
	return nil
}

// jsonOf finds the JSON among the media types of a body: application/json, or a type of the vendor's own such as
// application/scim+json.
func jsonOf(content openapi3.Content) *openapi3.MediaType {
	if media := content.Get("application/json"); media != nil {
		return media
	}
	for _, name := range sortedKeys(content) {
		if codec.IsJSON(name) {
			return content[name]
		}
	}
	return nil
}

func onlyDeclared(value any, schemas []*openapi3.Schema) any {
	d := &declaration{fields: map[string][]*openapi3.Schema{}}
	for _, schema := range schemas {
		collectAll(d, schema, 0)
	}
	switch value := value.(type) {
	case map[string]any:
		out := map[string]any{}
		for name, field := range value {
			switch {
			case d.fields[name] != nil:
				out[name] = onlyDeclared(field, d.fields[name])
			case d.values != nil:
				out[name] = onlyDeclared(field, d.values)
			case len(d.fields) == 0:
				out[name] = field // the specification does not say what is in it
			}
		}
		return out
	case []any:
		out := make([]any, len(value))
		for i, item := range value {
			out[i] = onlyDeclared(item, d.items)
		}
		return out
	}
	return value
}

// PlaceOf finds the field of an operation's answer that is an object with a schema, given as
// #/components/schemas/<name>: some vendors put the one object of an answer into another one. It is empty when the
// answer has no such field, or several.
func (c *Codec) PlaceOf(id string, status int, ref string) string {
	op := c.operations[id]
	if op == nil {
		return ""
	}
	declared := response(op, status)
	if declared == nil {
		return ""
	}
	media := jsonOf(declared.Content)
	if media == nil || media.Schema == nil || media.Schema.Ref == ref {
		return ""
	}
	found := map[string]bool{}
	var look func(s *openapi3.Schema, depth int)
	look = func(s *openapi3.Schema, depth int) {
		if s == nil || depth > 20 {
			return
		}
		for name, field := range s.Properties {
			if refersTo(field, ref, 0) {
				found[name] = true
			}
		}
		for _, part := range slices.Concat(s.AllOf, s.OneOf, s.AnyOf) {
			look(part.Value, depth+1)
		}
	}
	look(media.Schema.Value, 0)
	if len(found) != 1 {
		return ""
	}
	return "/" + strings.ReplaceAll(strings.ReplaceAll(sortedKeys(found)[0], "~", "~0"), "/", "~1")
}

// refersTo tells whether a schema is the one of a reference, also in an allOf, which is how a field gets a word of its
// own beside it.
func refersTo(s *openapi3.SchemaRef, ref string, depth int) bool {
	if s == nil || depth > 5 {
		return false
	}
	return s.Ref == ref || s.Value != nil && slices.ContainsFunc(s.Value.AllOf, func(part *openapi3.SchemaRef) bool { return refersTo(part, ref, depth+1) })
}

// Takes tells whether a scoped operation declares a body of a media type.
func (c *Codec) Takes(id, mediaType string) bool {
	op := c.operations[id]
	return op != nil && op.route.Operation.RequestBody != nil && op.route.Operation.RequestBody.Value.Content[mediaType] != nil
}
