package specs

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/oas"
)

// openAPI is an OpenAPI document as the vendor wrote it.
type openAPI struct {
	doc        map[string]any
	operations map[string]operation // by id
	others     map[string]operation // those of the kinds that came with OpenAPI 3.2, which can only be compared
	shared     map[string][]string  // the ids that several operations have, with what each of these is called here
	outlines   map[string]*outline  // what was read of the schemas already
}

type operation struct {
	contract.IndexOperation
	key    string         // the path as the document has it
	item   map[string]any // the path item
	object map[string]any // the operation itself
}

func parseOpenAPI(doc map[string]any) (*openAPI, error) {
	d := &openAPI{doc: doc, operations: map[string]operation{}, others: map[string]operation{}, outlines: map[string]*outline{}}
	paths, _ := doc["paths"].(map[string]any)
	var err error
	if d.shared, err = d.sharedIDs(paths); err != nil {
		return nil, err
	}
	for _, path := range slices.Sorted(maps.Keys(paths)) {
		if !strings.HasPrefix(path, "/") {
			continue // an extension
		}
		item, err := d.object(paths[path])
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		for _, m := range d.methods(item) {
			method := m.name
			op, err := d.object(m.operation)
			if err != nil {
				return nil, fmt.Errorf("%s %s: %w", method, path, err)
			}
			id, _ := op["operationId"].(string)
			if id == "" || d.shared[id] != nil {
				id = strings.ToUpper(method) + " " + path
			}
			if other := d.find(id); other.ID != "" {
				return nil, fmt.Errorf("%s %s and %s %s have one id, %s", other.Method, other.key, strings.ToUpper(method), path, id)
			}
			base, err := basePath(op, item, doc)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", id, err)
			}
			multi, err := d.multiSegment(item, op)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", id, err)
			}
			m.into[id] = operation{
				IndexOperation: contract.IndexOperation{ID: id, Method: strings.ToUpper(method), Path: base + path, MultiSegment: multi},
				key:            path, item: item, object: op,
			}
		}
	}
	if len(d.operations)+len(d.others) == 0 {
		return nil, fmt.Errorf("the specification has no operation")
	}
	return d, nil
}

// sharedIDs lists the ids that more than one operation has. OpenAPI does not allow it, and vendors publish such files all the same.
// Nobody can say which of the operations is meant by the id, so each of them goes by its method and path, as one without an id does.
func (d *openAPI) sharedIDs(paths map[string]any) (map[string][]string, error) {
	all := map[string][]string{}
	for _, path := range slices.Sorted(maps.Keys(paths)) {
		if !strings.HasPrefix(path, "/") {
			continue
		}
		item, err := d.object(paths[path])
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		for _, m := range d.methods(item) {
			op, err := d.object(m.operation)
			if err != nil {
				return nil, fmt.Errorf("%s %s: %w", m.name, path, err)
			}
			if id, _ := op["operationId"].(string); id != "" {
				all[id] = append(all[id], strings.ToUpper(m.name)+" "+path)
			}
		}
	}
	maps.DeleteFunc(all, func(_ string, list []string) bool { return len(list) < 2 })
	return all, nil
}

type method struct {
	name      string
	operation any
	into      map[string]operation
}

// methods lists the operations of a path.
func (d *openAPI) methods(item map[string]any) []method {
	var out []method
	for _, name := range oas.Methods() {
		if item[name] != nil {
			out = append(out, method{name, item[name], d.operations})
		}
	}
	if !d.v32() {
		return out
	}
	if item["query"] != nil {
		out = append(out, method{"query", item["query"], d.others})
	}
	more := object(item["additionalOperations"])
	for _, name := range slices.Sorted(maps.Keys(more)) {
		out = append(out, method{name, more[name], d.others})
	}
	return out
}

func (d *openAPI) v32() bool {
	version, _ := d.doc["openapi"].(string)
	return d.v31() && !strings.HasPrefix(version, "3.1")
}

// find gives an operation of any kind, or one without an id.
func (d *openAPI) find(id string) operation {
	if op, ok := d.operations[id]; ok {
		return op
	}
	return d.others[id]
}

var (
	serverVariable = regexp.MustCompile(`\{[^}]*\}`)
	serverHost     = regexp.MustCompile(`^([^/?#]*:)?//[^/?#]*`)
)

// basePath is the path of the first server, which a client sends before the path of the document. The
// servers of an operation stand in the place of those of its path, and those in the place of the
// document's: holders come in this order. Nobody asks for the host, which can be a placeholder that is no host.
func basePath(holders ...map[string]any) (string, error) {
	all := servers(holders...)
	if len(all) == 0 {
		return "", nil
	}
	u, err := url.Parse(serverHost.ReplaceAllLiteralString(serverAddress(all[0]), "//host"))
	if err != nil {
		return "", fmt.Errorf("the path of the first server cannot be read")
	}
	return strings.TrimSuffix(u.EscapedPath(), "/"), nil
}

func servers(holders ...map[string]any) []any {
	for _, h := range holders {
		if list, _ := h["servers"].([]any); len(list) > 0 {
			return list
		}
	}
	return nil
}

// serverAddress puts the defaults of its variables into the address of a server.
func serverAddress(v any) string {
	server := object(v)
	address, _ := server["url"].(string)
	variables, _ := server["variables"].(map[string]any)
	return serverVariable.ReplaceAllStringFunc(address, func(name string) string {
		v, _ := variables[strings.Trim(name, "{}")].(map[string]any)
		value, _ := v["default"].(string)
		return value
	})
}

// multiSegment lists the path parameters that can hold a slash.
func (d *openAPI) multiSegment(item, op map[string]any) ([]string, error) {
	var out []string
	for _, holder := range []map[string]any{item, op} {
		list, _ := holder["parameters"].([]any)
		for _, p := range list {
			param, err := d.object(p)
			if err != nil {
				return nil, err
			}
			name, _ := param["name"].(string)
			if param["in"] == "path" && param["x-multi-segment"] == true && !slices.Contains(out, name) {
				out = append(out, name)
			}
		}
	}
	slices.Sort(out)
	return out, nil
}

// object follows the references of a value until it is an object without one.
func (d *openAPI) object(v any) (map[string]any, error) {
	for seen := map[string]bool{}; ; {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("is not an object")
		}
		ref, ok := m["$ref"].(string)
		if !ok {
			return m, nil
		}
		if seen[ref] {
			return nil, fmt.Errorf("the reference %q leads back to itself", ref)
		}
		seen[ref] = true
		var err error
		if v, err = d.target(ref); err != nil {
			return nil, err
		}
	}
}

// target is what a reference names: a component, or a part of one.
func (d *openAPI) target(ref string) (any, error) {
	steps, err := pointer(ref)
	if err != nil {
		return nil, err
	}
	var at any = d.doc
	for _, step := range steps {
		switch node := at.(type) {
		case map[string]any:
			at = node[step]
		case []any:
			i, err := strconv.Atoi(step)
			if err != nil || i < 0 || i >= len(node) {
				return nil, fmt.Errorf("%s does not exist", ref)
			}
			at = node[i]
		default:
			at = nil
		}
		if at == nil {
			return nil, fmt.Errorf("%s does not exist", ref)
		}
	}
	return at, nil
}

// pointer splits a reference into its steps, the first of which is components.
func pointer(ref string) ([]string, error) {
	path, inside := strings.CutPrefix(ref, "#")
	if !inside {
		return nil, fmt.Errorf("the reference %q leaves the document, and harness reads one file: bundle the specification into one, keep it in the repo of the plan, and name that file in the plan", ref)
	}
	path, err := url.PathUnescape(path)
	if err != nil {
		return nil, fmt.Errorf("the reference %q cannot be read", ref)
	}
	steps := strings.Split(path, "/")
	if len(steps) < 4 || steps[0] != "" || steps[1] != "components" {
		return nil, fmt.Errorf("the reference %q is to something that is not a component, which harness cannot follow yet", ref)
	}
	for i := range steps {
		steps[i] = oas.Unescape(steps[i])
	}
	return steps[1:], nil
}

// index writes one operation to a line, so that a newer specification is a diff that can be read.
func (d *openAPI) index() ([]byte, error) {
	var b bytes.Buffer
	b.WriteString(`{ "format": "openapi", "operations": [`)
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	for i, id := range slices.Sorted(maps.Keys(d.operations)) {
		b.WriteString([]string{"\n  ", "  ,"}[min(i, 1)])
		if err := enc.Encode(d.operations[id].IndexOperation); err != nil {
			return nil, err
		}
	}
	b.WriteString("] }\n")
	return b.Bytes(), nil
}

// subset keeps the operations of the scope, and copies every component that they reach as it is.
// envelope is the reference of the schema of the vendor's errors.
func (d *openAPI) subset(scope []contract.ScopeOperation, envelope string) (map[string]any, error) {
	out := map[string]any{}
	for _, key := range []string{"openapi", "info", "servers", "security", "jsonSchemaDialect"} {
		if v, ok := d.doc[key]; ok {
			out[key] = v
		}
	}
	paths := map[string]any{}
	out["paths"] = paths
	for _, s := range scope {
		op, ok := d.operations[s.ID]
		if !ok {
			return nil, &UnknownOperationError{ID: s.ID, Near: d.near(s.ID)}
		}
		item, ok := paths[op.key].(map[string]any)
		if !ok {
			item = map[string]any{}
			for key, v := range op.item {
				if !slices.Contains(oas.Methods(), key) {
					item[key] = v
				}
			}
			paths[op.key] = item
		}
		object := op.object
		if id, _ := object["operationId"].(string); d.shared[id] != nil {
			object = maps.Clone(object) // who reads the subset has to find it by the same name
			delete(object, "operationId")
		}
		item[strings.ToLower(op.Method)] = object
	}
	c := collector{from: d, components: map[string]any{}}
	if envelope != "" {
		if err := c.follow(envelope); err != nil {
			return nil, fmt.Errorf("the schema of the error envelope: %w", err)
		}
	}
	if err := c.collect(out); err != nil {
		return nil, err
	}
	out["components"] = c.components
	return out, nil
}

// UnknownOperationError is an operation that a specification does not have.
type UnknownOperationError struct {
	ID   string
	Near []string // the ids that are most like it
}

func (e *UnknownOperationError) Error() string {
	return e.ID + " is not in the specification" + likely(e.Near)
}

func likely(near []string) string {
	if len(near) == 0 {
		return ""
	}
	return ". Like it are " + strings.Join(near, ", ")
}

// near finds the ids that somebody can have meant by one that is not there: with the same words, or nearly the same
// letters.
func (d *openAPI) near(id string) []string {
	if several := d.shared[id]; several != nil {
		return several
	}
	const most = 3
	plain := func(s string) string {
		return strings.Map(func(r rune) rune {
			if r = unicode.ToLower(r); unicode.IsLetter(r) || unicode.IsDigit(r) {
				return r
			}
			return -1
		}, s)
	}
	wanted := plain(id)
	distance := map[string]int{}
	for have := range d.operations {
		other := plain(have)
		switch {
		case wanted == other:
			distance[have] = 0
		case len(wanted) > 3 && (strings.Contains(other, wanted) || strings.Contains(wanted, other) && len(other) > 3):
			distance[have] = 1
		case abs(len(other)-len(wanted)) <= most:
			if n := edits(wanted, other); n <= most && n < len(wanted)/2 {
				distance[have] = n + 1
			}
		}
	}
	out := slices.SortedFunc(maps.Keys(distance), func(a, b string) int { return cmp.Or(distance[a]-distance[b], len(a)-len(b), strings.Compare(a, b)) })
	return out[:min(len(out), most)]
}

func abs(n int) int { return max(n, -n) }

// edits counts the letters to put in, take out or change that make one text of another.
func edits(a, b string) int {
	row := make([]int, len(b)+1)
	for j := range row {
		row[j] = j
	}
	for i := range len(a) {
		before := row[0]
		row[0] = i + 1
		for j := range len(b) {
			change := before
			if a[i] != b[j] {
				change++
			}
			before = row[j+1]
			row[j+1] = min(row[j+1]+1, row[j]+1, change)
		}
	}
	return row[len(b)]
}

type collector struct {
	from       *openAPI
	components map[string]any // by kind, then by name
}

func (c *collector) collect(node any) error {
	return oas.Walk(node, "", func(_ string, object map[string]any) error {
		if ref, ok := object["$ref"].(string); ok {
			if err := c.follow(ref); err != nil {
				return err
			}
		}
		if discriminator, ok := object["discriminator"].(map[string]any); ok {
			mapping, _ := discriminator["mapping"].(map[string]any)
			for _, value := range slices.Sorted(maps.Keys(mapping)) {
				target, _ := mapping[value].(string)
				if !strings.Contains(target, "#") { // the name of a schema is allowed too
					target = "#/components/schemas/" + oas.Escape(target)
				}
				if err := c.follow(target); err != nil {
					return err
				}
			}
		}
		if requirements, ok := object["security"].([]any); ok {
			for _, r := range requirements {
				names, _ := r.(map[string]any)
				for name := range names {
					if err := c.follow("#/components/securitySchemes/" + oas.Escape(name)); err != nil {
						return err
					}
				}
			}
		}
		return nil
	})
}

// follow copies the component that a reference is in, the whole one also when it names a part.
func (c *collector) follow(ref string) error {
	if _, err := c.from.target(ref); err != nil {
		return err
	}
	steps, err := pointer(ref)
	if err != nil {
		return err
	}
	kind, name := steps[1], steps[2]
	group, ok := c.components[kind].(map[string]any)
	if !ok {
		group = map[string]any{}
		c.components[kind] = group
	}
	if _, done := group[name]; done {
		return nil
	}
	v, err := c.from.target("#/components/" + oas.Escape(kind) + "/" + url.PathEscape(oas.Escape(name)))
	if err != nil {
		return err
	}
	group[name] = v
	return c.collect(v)
}
