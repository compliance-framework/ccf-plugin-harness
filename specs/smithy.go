package specs

import (
	"errors"
	"fmt"
	"html"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

const (
	formatSmithy = contract.FormatSmithy // also the key that a model begins with
	core         = "smithy.api#"         // the namespace of the language itself
)

// smithy is a Smithy 2 model in its JSON form, as AWS publishes one for each version of a service. AWS's own
// traits are read too.
type smithy struct {
	raw        map[string]any            // the shapes as the document has them
	flat       map[string]map[string]any // and with what their mixins and the apply statements say of them
	shapes     map[string]*smithyShape
	open       map[string]bool // the shapes that are being flattened
	mixed      int             // how much the mixins have added
	service    *smithyShape
	operations map[string]*smithyShape // of the service, by name
}

type smithyShape struct {
	name    string // without the namespace
	kind    string // an enum is a string with values here, an intEnum an integer, and a set a list
	traits  map[string]any
	members map[string]smithyMember
	values  map[string]smithyMember // of an enum, by what is sent; nil when it is none
	flat    map[string]any
}

// smithyMember refers to a shape. What stands in a list or a map has no name in a value, and is called as in the
// other formats.
type smithyMember struct {
	target string
	traits map[string]any
}

const (
	listItem = "[]"
	mapKey   = "{key}"
	mapValue = "{}"
)

// prelude has the shapes that are in every model without a word.
var prelude = map[string]string{
	"String": "string", "Blob": "blob", "Timestamp": "timestamp", "Document": "document", "BigInteger": "bigInteger", "BigDecimal": "bigDecimal",
	"Boolean": "boolean", "Byte": "byte", "Short": "short", "Integer": "integer", "Long": "long", "Float": "float", "Double": "double",
	"PrimitiveBoolean": "boolean", "PrimitiveByte": "byte", "PrimitiveShort": "short", "PrimitiveInteger": "integer", "PrimitiveLong": "long",
	"PrimitiveFloat": "float", "PrimitiveDouble": "double", "Unit": "structure",
}

// smithyKinds are the types of a shape, with what one says beside its type, its traits and its mixins.
var smithyKinds = map[string][]string{
	"string": nil, "blob": nil, "timestamp": nil, "document": nil, "bigInteger": nil, "bigDecimal": nil, "boolean": nil,
	"byte": nil, "short": nil, "integer": nil, "long": nil, "float": nil, "double": nil,
	"enum": {"members"}, "intEnum": {"members"}, "structure": {"members"}, "union": {"members"},
	"list": {"member"}, "set": {"member"}, "map": {"key", "value"},
	"operation": {"input", "output", "errors"},
	"resource":  {"identifiers", "properties", "create", "put", "read", "update", "delete", "list", "operations", "collectionOperations", "resources"},
	"service":   {"version", "operations", "resources", "errors", "rename"},
}

// boundBy are the keys under which a service or a resource names its operations.
var boundBy = []string{"create", "put", "read", "update", "delete", "list", "operations", "collectionOperations"}

func parseSmithy(doc map[string]any) (*smithy, error) {
	version, ok := doc[formatSmithy].(string)
	if !ok {
		return nil, errors.New("the specification is a Smithy model with a version of the wrong form")
	}
	if version != "2" && !strings.HasPrefix(version, "2.") {
		return nil, fmt.Errorf("the specification is a Smithy model of version %s, and harness reads version 2", short(version))
	}
	if doc["shapes"] != nil && object(doc["shapes"]) == nil {
		return nil, errors.New("the shapes have the wrong form")
	}
	m := &smithy{raw: object(doc["shapes"]), flat: map[string]map[string]any{}, open: map[string]bool{}, shapes: map[string]*smithyShape{}, operations: map[string]*smithyShape{}}
	ids := slices.Sorted(maps.Keys(m.raw))
	for _, id := range ids {
		if err := checkForm(id, m.raw[id]); err != nil {
			return nil, err
		}
	}
	var applied []string
	for _, id := range ids {
		if object(m.raw[id])["type"] == "apply" {
			applied = append(applied, id)
			continue
		}
		flat, err := m.flatten(id)
		if err != nil {
			return nil, err
		}
		if m.shapes[id], err = readShape(id, flat); err != nil {
			return nil, err
		}
		if flat["type"] == "service" {
			if m.service != nil {
				return nil, errors.New("the model has more than one service, and harness reads one")
			}
			m.service = m.shapes[id]
		}
	}
	for _, id := range applied {
		if owner, member, _ := strings.Cut(id, "$"); parts(m.flat[owner])[member] == nil {
			return nil, fmt.Errorf("%s is given traits, and is not in the model", id)
		}
	}
	if m.service == nil {
		return nil, errors.New("the model has no service")
	}
	if err := m.resolve(); err != nil {
		return nil, err
	}
	if err := m.bind(m.service, map[*smithyShape]bool{}); err != nil {
		return nil, err
	}
	if len(m.operations) == 0 {
		return nil, errors.New("the specification has no operation")
	}
	return m, nil
}

// flatten gives a shape with everything that its mixins and the apply statements say of it. What it says itself
// goes before what a mixin says, and a later mixin before an earlier one.
func (m *smithy) flatten(id string) (map[string]any, error) {
	if done := m.flat[id]; done != nil {
		return done, nil
	}
	if m.open[id] {
		return nil, fmt.Errorf("%s is a mixin of itself", id)
	}
	own := object(m.raw[id])
	if own == nil {
		return nil, fmt.Errorf("%s is not in the model", id)
	}
	m.open[id] = true
	defer delete(m.open, id)
	out := map[string]any{}
	for _, mixin := range targets(own["mixins"]) {
		from, err := m.flatten(mixin)
		if err != nil {
			return nil, err
		}
		if m.mixed += sizeOf(from); m.mixed > maxMixed {
			return nil, errMixed
		}
		from = maps.Clone(from)
		traits := maps.Clone(object(from["traits"]))
		local, _ := object(traits[core+"mixin"])["localTraits"].([]any) // these it keeps for itself
		for _, trait := range append(local, core+"mixin") {
			delete(traits, fmt.Sprint(trait))
		}
		from["traits"] = traits
		mix(out, from)
	}
	mix(out, own)
	delete(out, "mixins")
	for name, member := range parts(out) { // also one that a mixin has
		if traits := object(object(m.raw[id+"$"+name])["traits"]); traits != nil {
			mixMember(member, map[string]any{"traits": traits})
		}
	}
	m.flat[id] = out
	return out, nil
}

// parts gives the members of a shape by the names that they have in an id, such as Thing$name or List$member.
func parts(flat map[string]any) map[string]map[string]any {
	of := object(flat["members"])
	if of == nil {
		of = map[string]any{"member": flat["member"], "key": flat["key"], "value": flat["value"]}
	}
	out := map[string]map[string]any{}
	for name, member := range of {
		if m := object(member); m != nil {
			out[name] = m
		}
	}
	return out
}

// mix puts what one shape says over what another one said. The lists of both, such as the errors of an operation,
// are put together, and what is in both is there once. Nothing of over is in out afterwards, so out can be changed.
func mix(out, over map[string]any) {
	for key, value := range over {
		switch value := value.(type) {
		case map[string]any:
			inner := map[string]any{}
			maps.Copy(inner, object(out[key]))
			switch key {
			case "members":
				for name, member := range value {
					one := map[string]any{}
					mixMember(one, object(inner[name]))
					mixMember(one, object(member))
					inner[name] = one
				}
			case "member", "key", "value":
				mixMember(inner, value)
			default:
				maps.Copy(inner, value)
			}
			out[key] = inner
		case []any:
			before, _ := out[key].([]any)
			if before == nil {
				out[key] = slices.Clone(value)
				continue
			}
			there := map[string]bool{}
			for _, one := range before {
				there[written(one)] = true
			}
			out[key] = slices.Concat(before, slices.DeleteFunc(slices.Clone(value), func(one any) bool { return there[written(one)] }))
		default:
			out[key] = value
		}
	}
}

func mixMember(out, over map[string]any) {
	traits := map[string]any{}
	maps.Copy(traits, object(out["traits"]))
	maps.Copy(traits, object(over["traits"]))
	maps.Copy(out, over)
	out["traits"] = traits
}

// readShape reads a shape that was flattened. What it says that nobody here knows is kept as a trait whose name has no #.
func readShape(id string, flat map[string]any) (*smithyShape, error) {
	kind, _ := flat["type"].(string)
	keys, known := smithyKinds[kind]
	if !known {
		return nil, fmt.Errorf("%s has the type %q, which harness does not know", id, short(kind))
	}
	if err := checkKeys(id, kind, flat); err != nil {
		return nil, err
	}
	s := &smithyShape{name: local(id), kind: kind, traits: sayings(flat, append(keys, "type")...), members: map[string]smithyMember{}, flat: flat}
	for name, part := range parts(flat) {
		member := smithyMember{traits: sayings(part, "target")}
		member.target, _ = part["target"].(string)
		switch kind {
		case "list", "set":
			name = listItem
		case "map":
			name = map[string]string{"key": mapKey, "value": mapValue}[name]
		case "enum", "intEnum":
			if value, ok := member.traits[core+"enumValue"]; ok {
				name = fmt.Sprint(value)
				delete(member.traits, core+"enumValue")
			}
		}
		s.members[name] = member
	}
	switch kind {
	case "enum":
		s.kind, s.values, s.members = "string", s.members, nil
	case "intEnum":
		s.kind, s.values, s.members = "integer", s.members, nil
	case "set":
		s.kind, s.traits[core+"uniqueItems"] = "list", map[string]any{}
	case "string": // the older way to write an enum
		if list, ok := s.traits[core+"enum"].([]any); ok {
			delete(s.traits, core+"enum")
			s.values = map[string]smithyMember{}
			for _, value := range list {
				s.values[fmt.Sprint(object(value)["value"])] = smithyMember{}
			}
		}
	}
	return s, nil
}

// sayings are the traits of a shape or a member, and what else it says but for the keys that are known.
func sayings(of map[string]any, known ...string) map[string]any {
	out := map[string]any{}
	for key, value := range of {
		if key != "traits" && !slices.Contains(known, key) {
			out[key] = value
		}
	}
	maps.Copy(out, object(of["traits"]))
	return out
}

// resolve checks that everything a shape refers to is there. A model with a hole says less than it means.
func (m *smithy) resolve() error {
	for _, id := range slices.Sorted(maps.Keys(m.shapes)) {
		s := m.shapes[id]
		var all []string
		for _, member := range s.members {
			all = append(all, member.target)
		}
		for _, key := range append(boundBy, "input", "output", "errors", "resources") {
			all = append(all, targets(s.flat[key])...)
		}
		for _, target := range all {
			if m.shape(target) == nil {
				return fmt.Errorf("%s refers to %q, which is not in the model", id, target)
			}
		}
	}
	return nil
}

// shape gives a shape of the model or of the language; nil when there is none.
func (m *smithy) shape(id string) *smithyShape {
	if s := m.shapes[id]; s != nil {
		return s
	}
	name, ok := strings.CutPrefix(id, core)
	if !ok || prelude[name] == "" {
		return nil
	}
	return &smithyShape{name: name, kind: prelude[name]}
}

// bind finds the operations of a service or a resource, those of the resources in it included. Others that the model
// has belong to no API.
func (m *smithy) bind(holder *smithyShape, done map[*smithyShape]bool) error {
	if done[holder] {
		return nil
	}
	done[holder] = true
	for _, key := range boundBy {
		for _, id := range targets(holder.flat[key]) {
			op := m.shapes[id]
			if op == nil || op.kind != "operation" {
				return fmt.Errorf("%s is no operation", id)
			}
			if other := m.operations[op.name]; other != nil && other != op {
				return fmt.Errorf("the service has two operations with the name %s", op.name)
			}
			m.operations[op.name] = op
		}
	}
	for _, id := range targets(holder.flat["resources"]) {
		if r := m.shapes[id]; r != nil {
			if err := m.bind(r, done); err != nil {
				return err
			}
		}
	}
	return nil
}

// targets reads a reference, or a list of them.
func targets(v any) []string {
	switch v := v.(type) {
	case map[string]any:
		target, _ := v["target"].(string)
		return []string{target}
	case []any:
		var out []string
		for _, one := range v {
			out = append(out, targets(one)...)
		}
		return out
	}
	return nil
}

// local is the name of a shape without its namespace.
func local(id string) string {
	_, name, _ := strings.Cut(id, "#")
	return name
}

func (m *smithy) format() string { return formatSmithy }

func (m *smithy) version(name string) string {
	if name == "" {
		name, _ = m.service.flat["version"].(string)
	}
	return name
}

// address is empty for an operation of a protocol that has one address for all.
func (s *smithyShape) address() (method, path string) {
	http := object(s.traits[core+"http"])
	method, _ = http["method"].(string)
	path, _ = http["uri"].(string)
	return method, path
}

var markup = regexp.MustCompile(`<[^>]*>`) // AWS writes its documentation in HTML

func (m *smithy) list() map[string]contract.SpecOperation {
	out := map[string]contract.SpecOperation{}
	for name, op := range m.operations {
		text, _ := op.traits[core+"documentation"].(string)
		method, path := op.address()
		out[name] = contract.SpecOperation{ID: name, Method: method, Path: path, Summary: html.UnescapeString(markup.ReplaceAllString(text, " "))}
	}
	return out
}

// written gives a value in one form, whatever the order of its keys is.
func written(v any) string {
	switch v := v.(type) {
	case nil:
		return ""
	case map[string]any:
		var out strings.Builder
		for _, key := range slices.Sorted(maps.Keys(v)) {
			fmt.Fprintf(&out, "%q:%s,", key, written(v[key]))
		}
		return "{" + out.String() + "}"
	case []any:
		out := make([]string, len(v))
		for i := range v {
			out[i] = written(v[i])
		}
		return "[" + strings.Join(out, ",") + "]"
	}
	return scalar(v)
}
