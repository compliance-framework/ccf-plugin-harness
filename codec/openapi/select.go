package openapi

import (
	"net/url"
	"slices"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
)

var _ codec.Selector = (*Codec)(nil)

// Selects implements codec.Selector. A parameter that is an object has the names of the keys that the query has for it.
func (c *Codec) Selects(id, name string) (has []string, ok bool) {
	op := c.operations[id]
	if op == nil {
		return nil, false
	}
	for _, p := range op.params {
		switch {
		case p.In == openapi3.ParameterInPath:
			has, ok = append(has, p.Name), ok || p.Name == name
		case p.In != openapi3.ParameterInQuery:
		case names(p, p.Name):
			has, ok = append(has, p.Name), ok || p.Name == name
		default:
			ok = ok || names(p, name)
			if names(p, p.Name+"[]") {
				has = append(has, p.Name+"[...]")
				continue
			}
			has = append(has, sortedKeys(p.Schema.Value.Properties)...)
		}
	}
	return has, ok
}

// Fits implements codec.Selector. What comes more than once in the query is a list, and so is one text of an array that is
// not spread.
func (c *Codec) Fits(id string, req *codec.Request, m codec.Match, want map[string]string) bool {
	op := c.operations[id]
	if op == nil {
		return false
	}
	// The path with its parameters as they were sent: an item of a list can have the separator in it, encoded.
	_, sent, ok := c.router.find(req.Method, strings.ReplaceAll(req.Path, "%", "%25"))
	for name, value := range want {
		if !slices.ContainsFunc(op.params, func(p *openapi3.Parameter) bool {
			switch {
			case p.In == openapi3.ParameterInPath && p.Name == name:
				return m.Params[name] == value || ok && slices.Contains(items(p, sent[name], url.PathUnescape), value)
			case names(p, name):
				return slices.ContainsFunc(inQuery(req.RawQuery, name), func(text string) bool {
					whole, err := url.QueryUnescape(text)
					return err == nil && whole == value || slices.Contains(items(p, text, url.QueryUnescape), value)
				})
			}
			return false
		}) {
			return false
		}
	}
	return true
}

// inQuery gives the values of a key as they were sent.
func inQuery(query, key string) (out []string) {
	for pair := range strings.SplitSeq(query, "&") {
		name, value, _ := strings.Cut(pair, "=")
		if name, err := url.QueryUnescape(name); err == nil && name == key && !strings.Contains(pair, ";") { // which Go reads no value from
			out = append(out, value)
		}
	}
	return out
}

// items takes one text of a list apart by the style of the parameter, and then decodes each item. An encoded separator beside a
// plain one belongs to its item, so a%2Cb,c has the items "a,b" and "c", where the validator, which decodes first, has three.
// Many clients encode every separator, so an encoded one counts when there is no plain one. It is nil when the parameter is no
// list that comes in one text.
func items(p *openapi3.Parameter, sent string, unescape func(string) (string, error)) []string {
	how, err := p.SerializationMethod()
	if err != nil || p.Schema == nil || !takesList(p.Schema, 0) {
		return nil
	}
	before, between := "", ","
	switch how.Style {
	case openapi3.SerializationSimple:
	case openapi3.SerializationLabel:
		before = "."
		if how.Explode {
			between = "."
		}
	case openapi3.SerializationMatrix:
		before = ";" + p.Name + "="
		if how.Explode {
			between = before
		}
	case openapi3.SerializationSpaceDelimited:
		between = " "
	case openapi3.SerializationPipeDelimited:
		between = "|"
	}
	if p.In == openapi3.ParameterInQuery && how.Explode {
		return nil // each item is a value of its own
	}
	for end := range min(len(sent), 3*len(before)) + 1 { // what stands before the first item can be encoded too
		if head, err := unescape(sent[:end]); err == nil && head == before {
			sent = sent[end:]
			break
		}
	}
	if !strings.Contains(sent, between) {
		whole, err := unescape(sent)
		if err != nil {
			return nil
		}
		return strings.Split(whole, between)
	}
	var out []string
	for item := range strings.SplitSeq(sent, between) {
		if text, err := unescape(item); err == nil {
			out = append(out, text)
		}
	}
	return out
}

// takesList tells whether a schema is that of an array, or has one among its choices.
func takesList(ref *openapi3.SchemaRef, depth int) bool {
	if ref == nil || ref.Value == nil || depth > 5 { // one can lead to itself
		return false
	}
	return ref.Value.Type.Includes(openapi3.TypeArray) || slices.ContainsFunc(slices.Concat(ref.Value.OneOf, ref.Value.AnyOf, ref.Value.AllOf), func(one *openapi3.SchemaRef) bool { return takesList(one, depth+1) })
}
