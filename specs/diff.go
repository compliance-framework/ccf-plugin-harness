package specs

import (
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// Version is one version of a specification to compare.
type Version struct {
	Name string // as the lock has it; empty: worked out from the address or the document
	Data []byte
}

// UnreadableError is a version that cannot be read, or that has a reference which cannot be followed.
// Nothing is said of it then, because "unchanged" would be a guess.
type UnreadableError struct {
	Which string
	Err   error
}

func (e *UnreadableError) Error() string { return e.Which + ": " + e.Err.Error() }

func (e *UnreadableError) Unwrap() error { return e.Err }

// Diff compares two versions of a specification by their operations and shapes. Descriptions and
// examples do not count. The operations of the scope are compared in detail; of all others, only those
// that came and went are listed, and one that has another method or path now did both.
func Diff(from, to Version, scope []contract.ScopeOperation) (*contract.SpecDiff, error) {
	a, err := document(from.Data)
	if err != nil {
		return nil, &UnreadableError{"the older version", err}
	}
	b, err := document(to.Data)
	if err != nil {
		return nil, &UnreadableError{"the newer version", err}
	}
	out := &contract.SpecDiff{
		From:   contract.SpecVersion{Version: a.version(from.Name), SHA256: contract.Sum(from.Data)},
		To:     contract.SpecVersion{Version: b.version(to.Name), SHA256: contract.Sum(to.Data)},
		Scoped: []contract.SpecChange{}, Added: b.without(a), Removed: a.without(b),
	}
	for _, s := range scope {
		before, was := a.operations[s.ID]
		after, is := b.operations[s.ID]
		if !was && !is {
			return nil, &UnknownOperationError{ID: s.ID}
		}
		if !was {
			continue // it is under added
		}
		d := differ{comparison: newComparison(a, b), op: s.ID, done: map[visit]bool{}}
		if !is {
			d.add(contract.OperationRemoved, "", true)
		} else if err := d.operation(before, after); err != nil {
			return nil, &UnreadableError{s.ID, err}
		}
		out.Scoped = append(out.Scoped, d.changes...)
	}
	out.Changed = len(out.Scoped)+len(out.Added)+len(out.Removed) > 0
	return out, nil
}

func (d *openAPI) version(name string) string {
	if name == "" {
		info, _ := d.doc["info"].(map[string]any)
		name = fmt.Sprint(info["version"])
	}
	return name
}

// without lists the operations that other does not have, or has under another method or path.
func (d *openAPI) without(other *openAPI) []contract.SpecOperation {
	out := []contract.SpecOperation{}
	for _, id := range slices.Sorted(maps.Keys(d.operations)) {
		op := d.operations[id]
		if o, there := other.operations[id]; !there || o.Method != op.Method || o.Path != op.Path {
			summary, _ := op.object["summary"].(string)
			summary = strings.Join(strings.Fields(summary), " ")
			if r := []rune(summary); len(r) > 200 {
				summary = string(r[:200])
			}
			out = append(out, contract.SpecOperation{ID: id, Method: op.Method, Path: op.Path, Summary: summary})
		}
	}
	return out
}

// differ compares one operation.
type differ struct {
	*comparison
	op      string
	changes []contract.SpecChange
	found   int            // how many changes were seen, those that were listed already included
	done    map[visit]bool // what was walked
	todo    []walk
}

// visit is a pair of schemas in one body or answer. There a change of a component is listed once, at the
// first place that uses it: components that refer to each other have more ways through them than can be listed.
type visit struct {
	content string
	pair
}

// walk is a pair of schemas whose fields are to be compared.
type walk struct {
	at            string
	before, after conj
}

func (d *differ) add(change, at string, breaking bool) {
	d.found++
	c := contract.SpecChange{Op: d.op, Change: change, At: at, Breaking: breaking}
	if !slices.Contains(d.changes, c) { // two branches of a oneOf can say the same
		d.changes = append(d.changes, c)
	}
}

func (d *differ) operation(before, after operation) error {
	if before.Method != after.Method || before.Path != after.Path {
		d.add(contract.OperationRemoved, "is now "+after.Method+" "+after.Path, true)
	}
	if err := d.parameters(before, after); err != nil {
		return err
	}
	if err := d.security(before, after); err != nil {
		return err
	}
	at := place{pointer: d.op}
	if err := d.body(at.child(before.object["requestBody"], "requestBody"), at.child(after.object["requestBody"], "requestBody")); err != nil {
		return err
	}
	was, is := object(before.object["responses"]), object(after.object["responses"])
	for _, status := range keys(was, is) {
		var err error
		switch {
		case strings.HasPrefix(status, "x-"): // an extension
		case is[status] == nil: // an emulator that still gives it is wrong now
			d.add(contract.StatusRemoved, status, true)
		case was[status] == nil:
			d.add(contract.StatusAdded, status, false)
		default:
			err = d.response(status, at.child(was[status], "responses", status), at.child(is[status], "responses", status))
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (d *differ) parameters(before, after operation) error {
	was, err := d.a.parameters(before)
	if err != nil {
		return err
	}
	is, err := d.b.parameters(after)
	if err != nil {
		return err
	}
	for _, at := range keys(was, is) {
		p, q := was[at], is[at]
		switch {
		case q == nil:
			d.add(contract.ParamRemoved, at, true)
		case p == nil:
			d.add(contract.ParamAdded, at, q.required)
		default:
			same, harmless, err := d.sameParameter(p, q)
			if err != nil {
				return err
			}
			if !same {
				d.add(contract.ParamChanged, at, !harmless)
			}
		}
	}
	return nil
}

func (d *differ) security(before, after operation) error {
	was, err := d.a.security(before)
	if err != nil {
		return err
	}
	is, err := d.b.security(after)
	if err != nil {
		return err
	}
	if !slices.EqualFunc(was, is, slices.Equal[[]string]) { // one more way to sign in harms nobody
		d.add(contract.SecurityChanged, "security", !letsIn(was, is))
	}
	return nil
}

func (d *differ) body(before, after place) error {
	if before.node == nil && after.node == nil {
		return nil
	}
	if before.node == nil {
		q, _, err := d.b.objectAt(after)
		d.add(contract.BodyChanged, "body", q["required"] == true)
		return err
	}
	if after.node == nil {
		d.add(contract.BodyChanged, "body", true)
		return nil
	}
	p, was, err := d.a.objectAt(before)
	if err != nil {
		return err
	}
	q, is, err := d.b.objectAt(after)
	if err != nil {
		return err
	}
	if (p["required"] == true) != (q["required"] == true) {
		d.add(contract.BodyChanged, "body", q["required"] == true)
	}
	return d.content("body", was.child(p["content"], "content"), is.child(q["content"], "content"), request)
}

func (d *differ) response(status string, before, after place) error {
	p, wasAt, err := d.a.objectAt(before)
	if err != nil {
		return err
	}
	q, isAt, err := d.b.objectAt(after)
	if err != nil {
		return err
	}
	was, is := headers(p), headers(q)
	for _, name := range keys(was, is) {
		at := status + "/header/" + name
		switch {
		case is[name] == nil:
			d.add(contract.ResponseFieldRemoved, at, true)
			continue
		case was[name] == nil:
			header, err := d.b.parameter(isAt.child(is[name], "headers", name))
			if err != nil {
				return err
			}
			d.add(contract.ResponseFieldAdded, at, header.required)
			continue
		}
		x, err := d.a.parameter(wasAt.child(was[name], "headers", name))
		if err != nil {
			return err
		}
		y, err := d.b.parameter(isAt.child(is[name], "headers", name))
		if err != nil {
			return err
		}
		if same, _, err := d.sameParameter(x, y); err != nil {
			return err
		} else if !same {
			d.add(contract.ResponseFieldChanged, at, true)
		}
	}
	return d.content(status, wasAt.child(p["content"], "content"), isAt.child(q["content"], "content"), response)
}

func (d *differ) content(at string, before, after place, s side) error {
	was, is := mediaTypes(before), mediaTypes(after)
	for _, media := range keys(was, is) {
		at := at
		if media != "application/json" {
			at += " (" + media + ")"
		}
		switch {
		case is[media] == nil:
			d.add(s.removed, at, true)
		case was[media] == nil:
			d.add(s.added, at, false)
		default:
			found := d.found
			if err := d.schemas(at, was[media], is[media], s); err != nil {
				return err
			}
			// What differs and was not found at any field is still a difference.
			if same, err := d.equal(was[media], is[media]); err != nil {
				return err
			} else if !same && d.found == found {
				d.add(s.changed, at, true)
			}
		}
	}
	return nil
}

// side is what a change of a schema means: what a client sends has other rules than what it reads.
type side struct {
	added, removed, changed string
	sent                    bool
}

var (
	request  = side{contract.BodyChanged, contract.BodyChanged, contract.BodyChanged, true}
	response = side{contract.ResponseFieldAdded, contract.ResponseFieldRemoved, contract.ResponseFieldChanged, false}
)

// schemas walks two schemas side by side, those that are nearest first, and adds a change for every field that
// differs.
//
// What a client sends may only be asked less. For what it reads there are two readers of the older
// version, a client and an emulator, so everything but a new field that may be missing breaks one.
func (d *differ) schemas(content string, before, after conj, s side) error {
	d.todo = []walk{{content, before, after}}
	for len(d.todo) > 0 {
		next := d.todo[0]
		d.todo = d.todo[1:]
		if err := d.schema(content, next, s); err != nil {
			return err
		}
	}
	return nil
}

func (d *differ) schema(content string, w walk, s side) error {
	if same, err := d.equal(w.before, w.after); same || err != nil {
		return err
	}
	p, err := d.a.expand(w.before)
	if err != nil {
		return err
	}
	q, err := d.b.expand(w.after)
	if err != nil {
		return err
	}
	this := visit{content, pair{p.id, q.id}}
	if d.done[this] {
		return nil
	}
	d.done[this] = true
	if s.sent && q.id == "" {
		d.add(s.changed, w.at, false) // it takes everything now
		return nil
	}
	if err := d.value(w, p, q, s); err != nil {
		return err
	}
	for _, name := range keys(p.fields, q.fields) {
		at := w.at + "/" + name
		was, is := p.fields[name], q.fields[name]
		switch {
		case is == nil:
			d.add(s.removed, at, true)
		case was == nil:
			breaking, err := d.newField(p, is, s)
			if err != nil {
				return err
			}
			d.add(s.added, at, q.required[name] || breaking)
		default:
			if q.required[name] != p.required[name] {
				d.add(s.changed, at, q.required[name] || !s.sent)
			}
			d.todo = append(d.todo, walk{at, was, is})
		}
	}
	for _, inner := range []walk{{w.at + "/[]", p.items, q.items}, {w.at + "/{}", p.values, q.values}} {
		if inner.before != nil && inner.after != nil {
			d.todo = append(d.todo, inner)
		}
	}
	if !sameForm(p.choices, q.choices) {
		return nil // reported by value
	}
	for i := range p.choices {
		was, is, err := d.unmatched(p.choices[i].branches, q.choices[i].branches)
		if err != nil {
			return err
		}
		for j := range was {
			d.todo = append(d.todo, walk{w.at, was[j], is[j]})
		}
		if len(was) == 0 || !s.sent {
			continue
		}
		// A branch that takes more can take what another one takes, and then a oneOf takes neither.
		if apart, err := d.inclusion().apart(q.choices[i]); err != nil {
			return err
		} else if !apart {
			d.add(s.changed, w.at, true)
		}
	}
	return nil
}

// newField tells whether a field that was not named before says something else than what was said of every
// other field.
func (d *differ) newField(p *outline, field conj, s side) (bool, error) {
	if _, err := d.b.expand(field); err != nil || p.values == nil {
		return false, err
	}
	if s.sent {
		takes, err := d.takes(p.values, field)
		return !takes, err
	}
	same, err := d.equal(p.values, field)
	return !same, err
}

// value adds a change when two schemas differ in what they say of the value itself.
func (d *differ) value(w walk, p, q *outline, s side) error {
	x, y, err := d.both(w.before, w.after)
	if err != nil {
		return err
	}
	plain := func(o *outline) *outline { // the fields say themselves whether they are required
		c := *o
		c.required = map[string]bool{}
		for name := range o.required {
			c.required[name] = p.fields[name] == nil && q.fields[name] == nil
		}
		maps.DeleteFunc(c.required, func(_ string, own bool) bool { return !own })
		return &c
	}
	p, q = plain(p), plain(q)
	if maps.Equal(x.limits, y.limits) && sameEdges(x, y, "limit/", "part/", "name/") && p.closed == q.closed && maps.Equal(p.required, q.required) &&
		(p.items == nil) == (q.items == nil) && (p.values == nil) == (q.values == nil) && sameForm(p.choices, q.choices) {
		return nil
	}
	harmless := false
	if s.sent && (q.items == nil || p.items != nil) && (q.values == nil || p.values != nil || p.closed) && p.ownTakes(q, x, y) {
		harmless = true
		if !sameForm(p.choices, q.choices) {
			i := d.inclusion()
			if harmless, err = i.settle(func() (bool, error) { return i.choices(w.before, p, q) }); err != nil {
				return err
			}
		}
	}
	d.add(s.changed, w.at, !harmless)
	return nil
}

// sameForm tells whether two schemas have the same choices, with as many branches.
func sameForm(x, y []choice) bool {
	return slices.EqualFunc(x, y, func(a, b choice) bool { return a.keyword == b.keyword && len(a.branches) == len(b.branches) })
}

// headers gives the headers of an answer by their names, which have no case.
func headers(answer map[string]any) map[string]any {
	out := map[string]any{}
	for name, header := range object(answer["headers"]) {
		out[http.CanonicalHeaderKey(name)] = header
	}
	return out
}

// keys lists the names in two maps.
func keys[V any](a, b map[string]V) []string {
	all := map[string]bool{}
	for _, m := range []map[string]V{a, b} {
		for k := range m {
			all[k] = true
		}
	}
	return slices.Sorted(maps.Keys(all))
}
