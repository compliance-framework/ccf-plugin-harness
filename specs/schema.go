package specs

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/internal/oas"
)

// What reads a schema goes through here: one way to follow a reference, one guard against schemas that
// hold themselves, and one rule for a keyword that nothing here knows, which is kept as it stands.

// place is a part of a document with its pointer. Two places with one pointer are the same, which is how
// a loop is seen.
type place struct {
	pointer string
	node    any
}

func (p place) child(node any, steps ...string) place {
	for _, s := range steps {
		p.pointer += "/" + oas.Escape(s)
	}
	return place{p.pointer, node}
}

// conj is one or more schemas that all have to hold. An empty one says nothing.
type conj []place

// outline is what a conj says when its references are followed and its allOf are merged.
type outline struct {
	id       string           // the places that say something; two outlines with one id are the same
	limits   map[string][]any // keywords about the value itself, and unknown ones, with every value they have
	fields   map[string]conj
	required map[string]bool
	items    conj            // nil: the schema says nothing of them
	values   conj            // additionalProperties, when it is a schema
	closed   bool            // additionalProperties: false
	open     bool            // additionalProperties: true
	choices  []choice        // every oneOf and anyOf
	names    map[string]conj // what the values of a discriminator stand for
	parts    map[string]conj // schemas under the other keywords that hold some, by keyword
}

type choice struct {
	keyword  string
	branches []conj
}

// v31 tells whether keywords beside a $ref count.
func (d *openAPI) v31() bool {
	version, _ := d.doc["openapi"].(string)
	return !strings.HasPrefix(version, "3.0")
}

// follow goes from a reference to what it names. A place that is no reference stays.
func (d *openAPI) follow(p place) (place, bool, error) {
	m, _ := p.node.(map[string]any)
	ref, ok := m["$ref"].(string)
	if !ok {
		return p, false, nil
	}
	node, err := d.target(ref)
	if err != nil {
		return p, false, err
	}
	steps, err := pointer(ref)
	if err != nil {
		return p, false, err
	}
	return place{"#", nil}.child(node, steps...), true, nil
}

// expand reads a conj. It fails on a reference that cannot be followed: an empty schema would mean that
// the specification does not say.
func (d *openAPI) expand(c conj) (*outline, error) {
	key := ""
	for _, p := range c {
		key += p.pointer + "\n"
	}
	if s := d.outlines[key]; s != nil {
		return s, nil
	}
	s := &outline{limits: map[string][]any{}, fields: map[string]conj{}, required: map[string]bool{}, names: map[string]conj{}, parts: map[string]conj{}}
	seen, says, todo := map[string]bool{}, []string{}, slices.Clone(c)
	for len(todo) > 0 {
		p := todo[0]
		todo = todo[1:]
		if seen[p.pointer] {
			continue
		}
		seen[p.pointer] = true
		if p.node == false { // a schema that nothing fits
			s.limits["false"] = []any{true}
			says = append(says, p.pointer)
			continue
		}
		node, ok := p.node.(map[string]any)
		if !ok && p.node != true {
			return nil, fmt.Errorf("%s: is not a schema", p.pointer)
		}
		to, isRef, err := d.follow(p)
		if err != nil {
			return nil, err
		}
		if isRef {
			todo = append(todo, to)
			if !d.v31() {
				continue
			}
		}
		if parts, ok := node["allOf"].([]any); ok {
			for i, part := range parts {
				todo = append(todo, p.child(part, "allOf", strconv.Itoa(i)))
			}
		}
		n := len(says)
		if err := d.read(s, p, node, func() {
			if len(says) == n {
				says = append(says, p.pointer)
			}
		}); err != nil {
			return nil, err
		}
	}
	slices.Sort(says)
	s.id = strings.Join(says, "\n")
	d.outlines[key] = s
	return s, nil
}

// schemaKeywords hold one schema, a list of them, or some by name.
var schemaKeywords = map[string]bool{
	"not": true, "if": true, "then": true, "else": true, "contains": true, "propertyNames": true, "prefixItems": true, "contentSchema": true,
	"unevaluatedItems": true, "unevaluatedProperties": true, "patternProperties": true, "dependentSchemas": true,
}

// read adds the keywords of one schema to an outline. says is called when there is one that means something.
func (d *openAPI) read(s *outline, p place, node map[string]any, says func()) error {
	for _, key := range slices.Sorted(maps.Keys(node)) {
		value := node[key]
		if key == "$ref" || key == "allOf" || isWords(key) || isDefault(key, value) {
			continue
		}
		says()
		at := p.child(value, key)
		list, isList := value.([]any)
		switch {
		case key == "properties":
			for name, field := range object(value) {
				s.fields[name] = append(s.fields[name], at.child(field, name))
			}
		case key == "required" && isList:
			for _, name := range list {
				s.required[fmt.Sprint(name)] = true
			}
		case key == "items" && !isList:
			s.items = append(s.items, at)
		case key == "additionalProperties":
			switch value {
			case true:
				s.open = true
			case false:
				s.closed = true
			default:
				s.values = append(s.values, at)
			}
		case key == "oneOf" || key == "anyOf":
			c := choice{keyword: key}
			for i, branch := range list {
				c.branches = append(c.branches, conj{at.child(branch, strconv.Itoa(i))})
			}
			s.choices = append(s.choices, c)
		case key == "discriminator":
			if err := d.discriminator(s, node, object(value)); err != nil {
				return err
			}
		case schemaKeywords[key] || key == "items":
			s.part(key, at)
		case key == "type":
			s.limit(key, types(value, node["nullable"] == true))
		case key == "nullable":
			if node["type"] == nil { // or else it is one of the types
				s.limit(key, true)
			}
		default:
			s.limit(key, value)
		}
	}
	return nil
}

// isWords are the keywords that only a reader needs, or that say something of the document itself.
func isWords(key string) bool {
	return strings.HasPrefix(key, "x-") || slices.Contains([]string{
		"description", "title", "summary", "example", "examples", "externalDocs", "deprecated", "$comment", "$defs", "definitions", "$schema", "$id",
	}, key)
}

// isDefault tells whether a keyword says what holds without it.
func isDefault(key string, value any) bool {
	switch key {
	case "nullable", "readOnly", "writeOnly", "uniqueItems", "exclusiveMinimum", "exclusiveMaximum", "required", "allowEmptyValue", "allowReserved":
		list, isList := value.([]any)
		return value == false || isList && len(list) == 0
	case "minLength", "minItems", "minProperties":
		return fmt.Sprint(value) == "0"
	case "items":
		m, isMap := value.(map[string]any)
		return value == true || isMap && len(m) == 0
	}
	return false
}

func types(value any, nullable bool) []any {
	list, isList := value.([]any)
	if !isList && value != nil {
		list = []any{value}
	}
	words := []string{}
	for _, w := range list {
		words = append(words, fmt.Sprint(w))
	}
	if nullable {
		words = append(words, "null")
	}
	slices.Sort(words)
	out := []any{}
	for _, w := range slices.Compact(words) {
		out = append(out, w)
	}
	return out
}

func (s *outline) limit(key string, value any) { s.limits[key] = append(s.limits[key], value) }

// part keeps the schemas below a keyword apart, by the name or the number that they have there.
func (s *outline) part(key string, at place) {
	add := func(name string, p place) {
		for i := 2; s.parts[name] != nil; i++ { // two of one conj do not hold as one
			name = strings.TrimSuffix(name, " "+strconv.Itoa(i-1)) + " " + strconv.Itoa(i)
		}
		s.parts[name] = conj{p}
	}
	switch v := at.node.(type) {
	case []any:
		for i, e := range v {
			add(key+"/"+strconv.Itoa(i), at.child(e, strconv.Itoa(i)))
		}
	case map[string]any:
		if key != "patternProperties" && key != "dependentSchemas" {
			add(key, at)
			return
		}
		for _, name := range slices.Sorted(maps.Keys(v)) {
			add(key+"/"+name, at.child(v[name], name))
		}
	default:
		add(key, at)
	}
}

// discriminator reads which schema a value of the property stands for. A branch that no mapping names
// goes by the name of its component, and only there a component's name has a meaning.
func (d *openAPI) discriminator(s *outline, node, value map[string]any) error {
	s.limit("discriminator", value["propertyName"])
	mapped := map[string]bool{}
	mapping := object(value["mapping"])
	add := func(name, ref string) error {
		p, _, err := d.follow(place{"", map[string]any{"$ref": ref}})
		if err != nil {
			return err
		}
		s.names[name], mapped[p.pointer] = conj{p}, true
		return nil
	}
	for _, name := range slices.Sorted(maps.Keys(mapping)) {
		ref := fmt.Sprint(mapping[name])
		if !strings.Contains(ref, "#") { // the name of a schema is allowed too
			ref = "#/components/schemas/" + oas.Escape(ref)
		}
		if err := add(name, ref); err != nil {
			return err
		}
	}
	for _, keyword := range []string{"oneOf", "anyOf"} {
		branches, _ := node[keyword].([]any)
		for _, branch := range branches {
			ref, ok := object(branch)["$ref"].(string)
			if !ok {
				continue
			}
			p, _, err := d.follow(place{"", branch})
			if err != nil {
				return err
			}
			if !mapped[p.pointer] {
				if err := add(p.pointer[strings.LastIndex(p.pointer, "/")+1:], ref); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func object(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

// has tells whether a schema declares a path of fields; [] at the end of a step goes into a list. It is
// enough that one branch of a choice has it. Where the specification does not say what is in an object,
// everything may be.
func (d *openAPI) has(c conj, path []string) (bool, error) {
	return d.hasStep(c, path, map[string]bool{})
}

func (d *openAPI) hasStep(c conj, path []string, seen map[string]bool) (bool, error) {
	s, err := d.expand(c)
	if err != nil || seen[s.id] && s.id != "" {
		return false, err
	}
	seen[s.id] = true
	if !s.allows("object") {
		return false, nil
	}
	name, isList := strings.CutSuffix(path[0], "[]")
	if field := s.fields[name]; field != nil {
		nexts := []conj{field}
		if isList {
			if nexts, err = d.itemsOf(field); err != nil {
				return false, err
			}
		}
		if len(path) == 1 {
			return len(nexts) > 0, nil
		}
		for _, next := range nexts {
			if ok, err := d.has(next, path[1:]); ok || err != nil {
				return ok, err
			}
		}
		return false, nil
	}
	if len(s.fields)+len(s.choices) == 0 && !s.closed || s.values != nil || s.open || s.hasPatterns() {
		return true, nil
	}
	for _, choice := range s.choices {
		for _, branch := range choice.branches {
			if ok, err := d.hasStep(branch, path, seen); ok || err != nil {
				return ok, err
			}
		}
	}
	return false, nil
}

// hasPatterns tells whether fields can come under names that the schema gives as patterns.
func (s *outline) hasPatterns() bool {
	for name := range s.parts {
		if strings.HasPrefix(name, "patternProperties/") {
			return true
		}
	}
	return false
}

// allows tells whether a value of a type can fit.
func (s *outline) allows(kind string) bool {
	return !slices.ContainsFunc(s.limits["type"], func(t any) bool {
		list, _ := t.([]any)
		return !slices.Contains(list, any(kind))
	})
}

// itemsOf lists what the lists of a schema hold, those of its choices included. A list of which the
// specification does not say what it holds gives a schema that says nothing.
func (d *openAPI) itemsOf(c conj) ([]conj, error) {
	var out []conj
	seen := map[string]bool{}
	for todo := []conj{c}; len(todo) > 0; todo = todo[1:] {
		s, err := d.expand(todo[0])
		if err != nil {
			return nil, err
		}
		if seen[s.id] {
			continue
		}
		seen[s.id] = true
		if s.items != nil {
			out = append(out, s.items)
		} else if s.allows("array") && len(s.fields)+len(s.choices) == 0 {
			out = append(out, conj{})
		}
		for _, choice := range s.choices {
			todo = append(todo, choice.branches...)
		}
	}
	return out, nil
}
