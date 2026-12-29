package specs

import (
	"encoding/json"
	"fmt"
	"maps"
	"mime"
	"net/http"
	"slices"
	"strconv"

	"github.com/compliance-framework/ccf-plugin-harness/internal/oas"
)

// parameter is what a parameter or a header says: its schema, or that of its media types, whether it is
// required, and how it is written.
type parameter struct {
	required bool
	schemas  map[string]conj // by media type; one that is given by itself has none
	written  string
}

func (d *openAPI) parameter(p place) (*parameter, error) {
	node, at, err := d.objectAt(p)
	if err != nil {
		return nil, err
	}
	out := &parameter{required: node["required"] == true, schemas: map[string]conj{}}
	rest := map[string]any{}
	for key, value := range node {
		switch {
		case key == "schema":
			out.schemas[""] = conj{at.child(value, key)}
		case key == "content":
			out.schemas = mediaTypes(at.child(value, key))
		case key == "x-multi-segment" && value == true:
			rest["multi-segment"] = true // the one extension that changes what a request means here
		case !isWords(key) && !isDefault(key, value) && key != "required" && key != "name" && key != "in":
			rest[key] = value
		}
	}
	// What holds when nothing is said.
	style, in := "simple", node["in"]
	if in == "query" || in == "cookie" {
		style = "form"
	}
	if rest["style"] == nil {
		rest["style"] = style
	}
	if rest["explode"] == nil {
		rest["explode"] = rest["style"] == "form"
	}
	written, err := json.Marshal(rest) // keys come sorted
	out.written = string(written)
	return out, err
}

// mediaTypes gives the schemas of media types. A charset does not tell two apart, and any other parameter
// does.
func mediaTypes(p place) map[string]conj {
	out := map[string]conj{}
	content := object(p.node)
	for _, name := range slices.Sorted(maps.Keys(content)) {
		schema := p.child(content[name], name)
		if s, there := object(content[name])["schema"]; there {
			out[mediaName(name)] = conj{schema.child(s, "schema")}
		} else {
			out[mediaName(name)] = conj{}
		}
	}
	return out
}

func mediaName(name string) string {
	plain, params, err := mime.ParseMediaType(name)
	if err != nil {
		return name
	}
	delete(params, "charset")
	return mime.FormatMediaType(plain, params)
}

// objectAt follows the references of something that is no schema.
func (d *openAPI) objectAt(p place) (map[string]any, place, error) {
	node, err := d.object(p.node)
	if err != nil {
		return nil, p, err
	}
	for isRef := true; isRef; {
		if p, isRef, err = d.follow(p); err != nil {
			return nil, p, err
		}
	}
	return node, p, nil
}

// sameParameter compares two parameters. A change is harmless when all that happened is that it may be
// left out now, or that it takes more values.
func (c *comparison) sameParameter(p, q *parameter) (same, harmless bool, err error) {
	same = p.written == q.written && p.required == q.required && len(p.schemas) == len(q.schemas)
	harmless = p.written == q.written && (p.required || !q.required)
	for name, was := range p.schemas {
		is, there := q.schemas[name]
		if !there {
			return false, false, nil
		}
		equal, err := c.equal(was, is)
		if err != nil {
			return false, false, err
		}
		takes := equal
		if !equal {
			if takes, err = c.takes(was, is); err != nil {
				return false, false, err
			}
		}
		same, harmless = same && equal, harmless && takes
	}
	return same, harmless, nil
}

// parameters gives an operation's parameters by place and name. Those of the path item count too.
func (d *openAPI) parameters(op operation) (map[string]*parameter, error) {
	out := map[string]*parameter{}
	for i, holder := range []map[string]any{op.item, op.object} {
		list, _ := holder["parameters"].([]any)
		for j, p := range list {
			at := place{pointer: op.ID}.child(p, "parameters", strconv.Itoa(i), strconv.Itoa(j))
			node, err := d.object(p)
			if err != nil {
				return nil, err
			}
			in, name := fmt.Sprint(node["in"]), fmt.Sprint(node["name"])
			if in == "header" { // which has no case
				name = http.CanonicalHeaderKey(name)
			}
			if out[in+"/"+name], err = d.parameter(at); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// security lists the ways to sign in that an operation accepts: each is a set of schemes, by what they are and
// not by their names, with their scopes. No way at all means that nothing is asked for.
func (d *openAPI) security(op operation) ([][]string, error) {
	list, own := op.object["security"].([]any)
	if !own {
		list, _ = d.doc["security"].([]any)
	}
	var out [][]string
	for _, alternative := range list {
		way := []string{}
		for name, scopes := range object(alternative) {
			scheme, err := d.object(map[string]any{"$ref": "#/components/securitySchemes/" + oas.Escape(name)})
			if err != nil {
				return nil, err
			}
			data, err := json.Marshal(plainScheme(scheme))
			if err != nil {
				return nil, err
			}
			way = append(way, string(data))
			wanted, _ := scopes.([]any)
			for _, scope := range wanted { // each is asked for, in whatever order
				way = append(way, string(data)+" "+fmt.Sprint(scope))
			}
		}
		slices.Sort(way)
		out = append(out, slices.Compact(way))
	}
	slices.SortFunc(out, slices.Compare[[]string])
	return slices.CompactFunc(out, slices.Equal[[]string]), nil
}

// plainScheme is what a client has to know of a scheme. The scopes that a flow offers are not a part of it:
// what an operation asks for stands in its own requirement, and vendors add scopes often.
func plainScheme(scheme map[string]any) map[string]any {
	out := map[string]any{}
	for key, value := range scheme {
		if flows := object(value); key == "flows" && flows != nil {
			plain := map[string]any{}
			for kind, flow := range flows {
				if own := maps.Clone(object(flow)); own != nil && !isWords(kind) {
					delete(own, "scopes")
					maps.DeleteFunc(own, func(name string, _ any) bool { return isWords(name) })
					plain[kind] = own
				}
			}
			value = plain
		}
		if !isWords(key) {
			out[key] = value
		}
	}
	return out
}

// letsIn tells whether every client that got in by one of some ways gets in by one of others. No way at all is
// the one that asks for nothing.
func letsIn(before, after [][]string) bool {
	if len(before) == 0 {
		before = [][]string{nil}
	}
	return len(after) == 0 || !slices.ContainsFunc(before, func(way []string) bool {
		return !slices.ContainsFunc(after, func(asks []string) bool {
			return !slices.ContainsFunc(asks, func(one string) bool { return !slices.Contains(way, one) })
		})
	})
}
