package codec

import (
	"bytes"
	"encoding/json"
	"net/url"
	"slices"
	"strings"
)

// Namer is a codec that knows the names which a specification declares. A report shows the names of a body's fields and
// not their values, and even a name can be data: an object can have the ids of its members as names.
type Namer interface {
	// Names lists every name that a field in a body of an operation can have, on whatever level: in the answer with a
	// status, or in the request for 0.
	Names(op string, status int) map[string]bool
}

// Undeclared stands for the name of a field that the specification does not declare.
const Undeclared = "*"

// Place shows a JSON pointer without the names that nothing declares. The number of an item goes too: it can be the name of
// a field, such as the id of an account.
func Place(at string, declared map[string]bool) string {
	for _, part := range []string{"body/variables", "body/query"} { // of a GraphQL request
		if below, ok := strings.CutPrefix(at, part+"/"); ok {
			first := ""
			if part == "body/query" { // a line and a column, or a field with its argument
				first, below, ok = strings.Cut(below, "/")
				first = "/" + first
			}
			if !ok {
				return at
			}
			return part + first + Place("/"+below, declared)
		}
	}
	if !strings.HasPrefix(at, "/") {
		return at
	}
	steps := strings.Split(at[1:], "/")
	for i, step := range steps {
		if !declared[unescape.Replace(step)] {
			steps[i] = Undeclared
		}
	}
	return "/" + strings.Join(steps, "/")
}

var escape, unescape = strings.NewReplacer("~", "~0", "/", "~1"), strings.NewReplacer("~1", "/", "~0", "~")

// Fields lists the declared fields of a body, JSON or a form, as JSON pointers without the numbers of items, and counts
// the others. What stands below one of those is not counted.
func Fields(body []byte, declared map[string]bool) (names []string, others int) {
	names = []string{}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil || dec.More() {
		form, err := url.ParseQuery(string(body))
		if err != nil || !bytes.Contains(body, []byte("=")) {
			return names, 0
		}
		object := map[string]any{}
		for name := range form {
			object[name] = nil
		}
		v = object
	}
	seen := map[string]bool{}
	var walk func(v any, at string)
	walk = func(v any, at string) {
		switch v := v.(type) {
		case []any:
			for _, item := range v {
				walk(item, at)
			}
		case map[string]any:
			for name, value := range v {
				if !declared[name] {
					others++
					continue
				}
				seen[at+"/"+escape.Replace(name)] = true
				walk(value, at+"/"+escape.Replace(name))
			}
		}
	}
	walk(v, "")
	for name := range seen {
		names = append(names, name)
	}
	slices.Sort(names)
	return names, others
}
