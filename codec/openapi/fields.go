package openapi

import (
	"slices"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/internal/oas"
)

// deepest is how far down the fields of an answer are told apart. A schema can hold itself.
const deepest = 20

// Fields implements codec.Teller. The items of a list have one place together. A list that is empty, and an object that is
// null, lack everything that could stand in them, which is one place with a * at its end. For an answer of which the
// specification declares no field both are empty.
func (c *Codec) Fields(id string, resp *codec.Response) (has, lacks []string) {
	schema := c.answer(id, resp.Status)
	if schema == nil || resp.Status/100 != 2 || !declaresFields([]*openapi3.Schema{schema}) {
		return nil, nil
	}
	value, err := codec.Decode(resp.Body)
	if err != nil {
		return nil, nil
	}
	seen, missed := map[string]bool{}, map[string]bool{}
	c.schemas.fields([]*openapi3.Schema{schema}, value, "", 0, seen, missed)
	for _, at := range sortedKeys(missed) {
		if !seen[at] {
			lacks = append(lacks, at)
		}
	}
	return sortedKeys(seen), lacks
}

func (s schemas) fields(all []*openapi3.Schema, value any, at string, depth int, seen, missed map[string]bool) {
	if depth > deepest {
		return
	}
	switch value := value.(type) {
	case nil:
		if declaresFields(all) {
			missed[at+"/*"] = true
		}
	case []any:
		d := s.declared(all, value, asResponse)
		if len(value) == 0 && declaresFields(d.items) {
			missed[at+"/*"] = true
		}
		for _, item := range value {
			s.fields(d.items, item, at, depth+1, seen, missed)
		}
	case map[string]any:
		seen[at+"/*"] = true
		d := s.declared(all, value, asResponse)
		for name, in := range d.fields {
			place := at + "/" + oas.Escape(name)
			if field, there := value[name]; there {
				seen[place] = true
				s.fields(in, field, place, depth+1, seen, missed)
			} else {
				missed[place] = true
			}
		}
	}
}

// declaresFields tells whether something with these schemas can have fields, itself or in a list.
func declaresFields(all []*openapi3.Schema) bool {
	d := &declaration{fields: map[string][]*openapi3.Schema{}}
	for _, schema := range all {
		collectAll(d, schema, 0)
	}
	return len(d.fields) > 0 || len(d.items) > 0 && !slices.Equal(d.items, all) && declaresFields(d.items)
}

// DeclaresField tells whether an answer of an operation can have a field at a place, as Fields names it. Where the
// specification does not say what is in an object, it can have any.
func (c *Codec) DeclaresField(id string, status int, at string) bool {
	all := []*openapi3.Schema{c.answer(id, status)}
	for step := range strings.SplitSeq(strings.TrimPrefix(at, "/"), "/") {
		d := &declaration{fields: map[string][]*openapi3.Schema{}}
		for range deepest { // a list of lists
			d.items = nil
			for _, schema := range all {
				collectAll(d, schema, 0)
			}
			if len(d.items) == 0 || len(d.fields) > 0 {
				break
			}
			all = d.items
		}
		if in := d.fields[oas.Unescape(step)]; in != nil {
			all = in
		} else {
			return len(d.values) > 0 || len(d.fields) == 0 || slices.ContainsFunc(all, func(s *openapi3.Schema) bool {
				return s != nil && s.AdditionalProperties.Has != nil && *s.AdditionalProperties.Has
			})
		}
	}
	return true
}

// Places finds the fields that a good answer of an operation can have and whose path ends with these names, such as
// /data/attributes/mfa for attributes and mfa: those nearest to the top.
func (c *Codec) Places(id string, names []string) []string {
	op := c.operations[id]
	if op == nil {
		return nil
	}
	type place struct {
		at      string
		schemas []*openapi3.Schema
	}
	var level []place
	add := func(status string) {
		if ref := op.route.Operation.Responses.Value(status); ref != nil && ref.Value != nil {
			if media := jsonOf(ref.Value.Content); media != nil && media.Schema != nil {
				level = append(level, place{"", []*openapi3.Schema{media.Schema.Value}})
			}
		}
	}
	for _, status := range sortedKeys(op.route.Operation.Responses.Map()) {
		if strings.HasPrefix(status, "2") {
			add(status)
		}
	}
	if level == nil { // or else this is the form of the errors
		add("default")
	}
	end := ""
	for _, name := range names {
		end += "/" + oas.Escape(name)
	}
	visits := map[*openapi3.Schema]int{}
	for range deepest {
		var next []place
		found := map[string]bool{}
		for _, p := range level {
			d := &declaration{fields: map[string][]*openapi3.Schema{}}
			for _, schema := range p.schemas {
				if visits[schema]++; visits[schema] <= len(names)+1 { // or else a schema that holds itself has no end
					collectAll(d, schema, 0)
				}
			}
			if len(d.items) > 0 {
				next = append(next, place{p.at, d.items})
			}
			for _, name := range sortedKeys(d.fields) {
				at := p.at + "/" + oas.Escape(name)
				if strings.HasSuffix(at, end) {
					found[at] = true
				}
				next = append(next, place{at, d.fields[name]})
			}
		}
		if len(found) > 0 {
			return sortedKeys(found)
		}
		level = next
	}
	return nil
}

var _ codec.Teller = (*Codec)(nil)
