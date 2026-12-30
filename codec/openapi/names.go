package openapi

import (
	"github.com/getkin/kin-openapi/openapi3"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// Names implements codec.Namer.
func (c *Codec) Names(id string, status int) map[string]bool {
	out := map[string]bool{}
	op := c.operations[id]
	if op == nil {
		return out
	}
	var content openapi3.Content
	if status == 0 {
		if ref := op.route.Operation.RequestBody; ref != nil && ref.Value != nil {
			content = ref.Value.Content
		}
	} else if declared := response(op, status); declared != nil {
		content = declared.Content
	}
	if op.exchange == contract.AuthOAuth2 && status == 0 { // whatever the specification says of them
		for _, name := range codec.TokenParams {
			out[name] = true
		}
	}
	seen := map[*openapi3.Schema]bool{}
	for _, media := range content {
		if media != nil {
			namesOf(media.Schema, seen, out)
		}
	}
	if status >= 400 && c.envelope != nil {
		namesOf(&openapi3.SchemaRef{Value: c.envelope}, seen, out)
	}
	return out
}

// namesOf gathers the names of a schema and of all that it leads to. One can lead to itself.
func namesOf(ref *openapi3.SchemaRef, seen map[*openapi3.Schema]bool, out map[string]bool) {
	if ref == nil || ref.Value == nil || seen[ref.Value] {
		return
	}
	s := ref.Value
	seen[s] = true
	for name, field := range s.Properties {
		out[name] = true
		namesOf(field, seen, out)
	}
	for _, parts := range []openapi3.SchemaRefs{s.AllOf, s.OneOf, s.AnyOf, {s.Items, s.Not, s.AdditionalProperties.Schema}} {
		for _, part := range parts {
			namesOf(part, seen, out)
		}
	}
}

var _ codec.Namer = (*Codec)(nil)
