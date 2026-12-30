package specs

import (
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/internal/oas"
)

// What a comparison does not read. A report that says that nothing changed names each such part that differs, or else
// its reader would take it for compared.

// leftovers are the parts of an OpenAPI description that the comparison of its operations leaves out, by their name and
// then by their place.
type leftovers struct {
	from   *openAPI
	spent  *budget
	parts  map[string]map[string]string
	seen   map[string]bool
	copies map[string]collector // what the parts of one name reach
	err    error
}

// readKeys are the keys of each kind of object that the comparison reads, and the kind of what is under them: one, or a
// list, or with {} before it some by name. Under - nothing is read, and * is every key that is not here. An extension
// is never read, and words do not count.
var readKeys = map[string]map[string]string{
	"document":  {"openapi": "", "info": "info", "servers": "server", "security": "", "tags": "", "paths": "paths", "components": ""},
	"info":      {"version": "", "termsOfService": "", "contact": "", "license": ""},
	"paths":     {"*": ""},
	"item":      {"$ref": "", "servers": "server", "parameters": "parameter", "get": "", "put": "", "post": "", "delete": "", "options": "", "head": "", "patch": "", "trace": ""},
	"operation": {"operationId": "", "tags": "", "servers": "server", "security": "", "parameters": "parameter", "requestBody": "body", "responses": "responses"},
	"server":    {"url": "", "name": "", "variables": "{}variable"},
	"variable":  {"default": "", "enum": ""},
	"parameter": {"schema": "schema", "content": "{}media", "*": ""},
	"body":      {"required": "", "content": "{}media"},
	"responses": {"*": "response"},
	"response":  {"headers": "{}parameter", "content": "{}media"},
	"media":     {"schema": "schema"},
	"scheme":    {"flows": "flows", "*": ""},
	"flows":     {"*": "flow"},
	"flow":      {"scopes": "-", "*": ""},
	"schema":    {"properties": "{}schema", "items": "schema", "additionalProperties": "schema", "allOf": "schema", "oneOf": "schema", "anyOf": "schema", "*": ""},
}

func init() {
	for key := range schemaKeywords {
		readKeys["schema"][key] = "schema"
	}
	for _, key := range []string{"patternProperties", "dependentSchemas"} {
		readKeys["schema"][key] = "{}schema"
	}
}

// of finds what is left out in some operations. With all it looks at what belongs to none as well.
func (l *leftovers) of(ids []string, all bool) {
	d := l.from
	if all {
		l.walk("document", place{"", d.doc})
		version, _ := d.doc["openapi"].(string)
		if parts := strings.SplitN(version, ".", 3); len(parts) > 1 { // the third number changes no meaning
			l.parts["openapi"] = map[string]string{"openapi": parts[0] + "." + parts[1]}
		}
	} else {
		l.walk("server", place{"servers", d.doc["servers"]})
	}
	for _, id := range ids {
		op := d.find(id)
		l.walk("item", place{op.key, op.item})
		l.walk("operation", place{id, op.object})
		requirements, own := op.object["security"].([]any)
		if !own {
			requirements, _ = d.doc["security"].([]any)
		}
		for _, r := range requirements {
			for name := range object(r) {
				l.refer("scheme", "#/components/securitySchemes/"+oas.Escape(name))
			}
		}
	}
}

// refer goes on behind a reference. One that cannot be followed makes the operation undecided, which is said there.
func (l *leftovers) refer(kind string, ref any) {
	if to, isRef, err := l.from.follow(place{"", map[string]any{"$ref": ref}}); isRef && err == nil {
		l.walk(kind, to)
	}
}

func (l *leftovers) walk(kind string, p place) {
	if list, isList := p.node.([]any); isList {
		for i, one := range list {
			l.walk(kind, p.child(one, fmt.Sprint(i)))
		}
		return
	}
	node := object(p.node)
	if at := kind + " " + p.pointer; node == nil || l.err != nil || l.seen[at] {
		return
	} else {
		l.seen[at] = true
	}
	if l.err = l.spent.stepOfAll(1 + len(node)); l.err != nil {
		return
	}
	for _, key := range slices.Sorted(maps.Keys(node)) {
		at := p.child(node[key], key)
		if p.pointer == "" {
			at.pointer = key
		}
		below, known := readKeys[kind][key]
		if !known {
			below, known = readKeys[kind]["*"]
		}
		isExtension := strings.HasPrefix(key, "x-")
		switch {
		case kind == "parameter" && key == "x-multi-segment":
		case kind == "item" && l.from.v32() && (key == "query" || key == "additionalOperations"):
		case isWords(key) && !isExtension && kind != "paths" && kind != "responses":
		case key == "$ref" && kind != "document":
			l.refer(kind, node[key])
		case kind == "schema" && key == "discriminator":
			for _, name := range object(object(node[key])["mapping"]) {
				ref := fmt.Sprint(name)
				if !strings.Contains(ref, "#") {
					ref = "#/components/schemas/" + oas.Escape(ref)
				}
				l.refer("schema", ref)
			}
		case isExtension || !known || below == "-":
			l.keep(key, at)
		case strings.HasPrefix(below, "{}"):
			for name, one := range object(node[key]) {
				l.walk(below[2:], at.child(one, name))
			}
		case below != "":
			l.walk(below, at)
		}
	}
}

// keep writes down a part that is left out, and for one that is no extension whatever it refers to.
func (l *leftovers) keep(name string, p place) {
	if l.parts[name] == nil {
		l.parts[name] = map[string]string{}
		l.copies[name] = collector{from: l.from, components: map[string]any{}}
	}
	add := func(at string, node any, names bool) {
		text := written(node)
		if !strings.HasPrefix(name, "x-") {
			text = plain(node, names)
		}
		if l.err == nil {
			l.err = l.spent.stepOfAll(1 + len(text)/100)
		}
		l.parts[name][at] = text
	}
	add(p.pointer, p.node, true)
	if strings.HasPrefix(name, "x-") {
		return
	}
	reached := l.copies[name].components
	before := map[string]int{}
	for kind, group := range reached {
		before[kind] = len(object(group))
	}
	holder := name
	if !oas.HoldsNames(name) {
		holder = "paths" // webhooks, and whatever comes: a name in it is no keyword
	}
	c := l.copies[name]
	if err := c.collect(map[string]any{holder: p.node}); err != nil { // nobody can tell whether it is the same
		l.parts[name][p.pointer] += fmt.Sprintf(" of %p", l.from)
	}
	for kind, group := range reached {
		if len(object(group)) == before[kind] {
			continue
		}
		for component, node := range object(group) {
			at := "#/components/" + oas.Escape(kind) + "/" + oas.Escape(component)
			if _, there := l.parts[name][at]; !there {
				add(at, node, false)
			}
		}
	}
}

// plain writes a value without what is only for a reader. With names its keys are names, and no keywords.
func plain(v any, names bool) string {
	switch v := v.(type) {
	case map[string]any:
		var out strings.Builder
		for _, key := range slices.Sorted(maps.Keys(v)) {
			switch data := key == "default" || key == "enum" || key == "const" || strings.HasPrefix(key, "x-"); {
			case !names && data:
				fmt.Fprintf(&out, "%q:%s,", key, written(v[key]))
			case names || !isWords(key):
				fmt.Fprintf(&out, "%q:%s,", key, plain(v[key], !names && oas.HoldsNames(key)))
			}
		}
		return "{" + out.String() + "}"
	case []any:
		out := make([]string, len(v))
		for i := range v {
			out[i] = plain(v[i], false)
		}
		return "[" + strings.Join(out, ",") + "]"
	}
	return written(v)
}

// maxNotes is how many kinds of left out parts a report names.
const maxNotes = 20

func (d *openAPI) uncompared(newer versioned, ids []string, all bool, spent *budget) ([]string, error) {
	b, ok := newer.(*openAPI)
	if !ok {
		return nil, nil
	}
	var sides [2]*leftovers
	for i, from := range []*openAPI{d, b} {
		sides[i] = &leftovers{from: from, spent: spent, parts: map[string]map[string]string{}, seen: map[string]bool{}, copies: map[string]collector{}}
		if sides[i].of(ids, all); sides[i].err != nil {
			return nil, &UnreadableError{"what is not compared", sides[i].err}
		}
	}
	return unlike(sides[0].parts, sides[1].parts), nil
}

// unlike names the parts that are not the same in two versions. They stand under their name and their place.
func unlike(before, after map[string]map[string]string) []string {
	var out []string
	more := 0
	for _, name := range keys(before, after) {
		was, is := before[name], after[name]
		var at []string
		for _, one := range keys(was, is) {
			if was[one] != is[one] {
				at = append(at, one)
			}
		}
		switch {
		case len(at) == 0:
		case len(out) == maxNotes:
			more++
		default:
			out = append(out, leftOut(short(name)+", at "+short(at[0]), len(at)-1))
		}
	}
	if more > 0 {
		out = append(out, leftOut(fmt.Sprintf("%d other parts", more), 0))
	}
	return out
}

// leftOut is the note on a part that is not compared.
func leftOut(what string, more int) string {
	if more > 0 {
		what += fmt.Sprintf(", and %d more", more)
	}
	return "not compared, and not the same in both versions: " + what
}

// serversOf gives the addresses that an operation is served at, the first of which a client takes. The path of that one
// is a part of the operation's own, and stands nowhere here.
func (d *openAPI) serversOf(op operation) []string {
	var out []string
	for i, server := range servers(op.object, op.item, d.doc) {
		address := serverAddress(server)
		if u, err := url.Parse(address); err == nil {
			if u.Path = strings.TrimSuffix(u.Path, "/"); i == 0 {
				u.Path = ""
			}
			u.RawPath = ""
			address = u.String()
		}
		variables := object(object(server)["variables"])
		for _, name := range slices.Sorted(maps.Keys(variables)) {
			if values, _ := object(variables[name])["enum"].([]any); len(values) > 0 {
				texts := make([]string, len(values))
				for j := range values {
					texts[j] = written(values[j])
				}
				slices.Sort(texts)
				address += fmt.Sprintf(" %q", texts)
			}
		}
		out = append(out, address)
	}
	if len(out) == 0 {
		return []string{""} // the one that gave the description
	}
	return out
}
