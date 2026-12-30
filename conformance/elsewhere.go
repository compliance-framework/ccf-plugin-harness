package conformance

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// A client can list, and then read each item by itself, because a list often has fewer fields. What it makes of both is
// compared with the list, and a field that the list does not have with the other answers of the case. An answer is about the
// same object when it has its key, or when it was asked for with it. Only the cases say which resource an operation answers
// with, so many an answer cannot be tied to an object, and a value of such a one is told and not refused.

// reading compares what a client made of an answer with the answer.
type reading struct {
	lacks, empty []string // see same
	unread       bool     // the difference is a field that no answer has with that value for that object
	apart        []apart

	answers *answers
	way     []spot // to the object that is compared, from the answer itself
}

// apart is a field that only an answer has that nothing ties to the object.
type apart struct{ at, op string }

// spot is an object on the way. beside is the list that it stands in, and field the one that leads on.
type spot struct {
	object map[string]any
	beside []any
	field  string
}

// answers are those of a case beside the one that is compared.
type answers struct {
	others []another
	kinds  map[uintptr][]string // the resources that an object is known to be one of
	held   state
	parent string // of the objects that the case expects
	graph  bool   // the one that is compared is of GraphQL, where an id is that of one object in all

	resource func(name string) *contract.Resource
}

type another struct {
	op      string
	graph   bool
	root    any
	objects []found
	about   []string // the resources that its operation answers with
	request []string // the values that it was asked with
}

// found is an object of an answer, behind all that it stands in. listed: one of them is a list.
type found struct {
	in     []map[string]any
	listed bool
}

func (f found) object() map[string]any { return f.in[len(f.in)-1] }

func pointerOf(object map[string]any) uintptr { return reflect.ValueOf(object).Pointer() }

// answers gathers what else was answered in the case of a page. root is what the page has.
func (d *driver[C]) answers(op contract.ScopeOperation, o *outcome, page exchange, root any, expect *contract.CaseExpect) *answers {
	out := &answers{kinds: map[uintptr][]string{}, held: o.state, graph: d.graphs[op.Spec] != nil, resource: d.resource}
	if expect != nil {
		out.parent = expect.Parent
	}
	d.mark(out.kinds, op, page.status, root)
	for _, call := range o.calls {
		if call.seq == page.seq || call.failed() || call.status/100 != 2 {
			continue
		}
		answer := call.data
		if answer == nil {
			var err error
			if answer, err = decoded(call.body); err != nil {
				continue
			}
		}
		scoped, _ := d.folder.Scope.Operation(call.op)
		one := another{op: call.op, graph: d.graphs[scoped.Spec] != nil, root: answer, request: call.values(), about: d.mark(out.kinds, scoped, call.status, answer)}
		one.collect(answer, nil, false)
		out.others = append(out.others, one)
	}
	return out
}

// mark notes which objects of an answer the cases say the resource of, and gives those resources.
func (d *driver[C]) mark(kinds map[uintptr][]string, op contract.ScopeOperation, status int, answer any) (about []string) {
	for _, f := range d.files {
		expect := f.Operations[op.ID].Expect
		if expect == nil || expect.Empty {
			continue
		}
		about = append(about, expect.Resource)
		if d.graphs[op.Spec] != nil { // whose answer has the client's own names
			continue
		}
		expect = d.placed(op, status, expect)
		items, _, err := itemsOf(answer, expect, d.instead(op, expect)...)
		if err != nil {
			continue
		}
		for _, item := range items {
			if object, ok := item.(map[string]any); ok && !slices.Contains(kinds[pointerOf(object)], expect.Resource) {
				kinds[pointerOf(object)] = append(kinds[pointerOf(object)], expect.Resource)
			}
		}
	}
	return about
}

func (a *another) collect(v any, in []map[string]any, listed bool) {
	switch v := v.(type) {
	case []any:
		for _, item := range v {
			a.collect(item, in, true)
		}
	case map[string]any:
		in = append(slices.Clone(in), v)
		a.objects = append(a.objects, found{in, listed})
		for _, name := range slices.Sorted(maps.Keys(v)) {
			a.collect(v[name], in, listed)
		}
	}
}

// values are what a request says of the things that it is about: its path, and the texts and numbers of its query and body.
func (e exchange) values() []string {
	var out []string
	if e.sent != nil && e.sent.URL != nil {
		out = append(out, e.sent.URL.Path)
		for _, list := range e.sent.URL.Query() {
			out = append(out, list...)
		}
	}
	var add func(any)
	add = func(v any) {
		switch v := v.(type) {
		case []any:
			for _, item := range v {
				add(item)
			}
		case map[string]any:
			for _, item := range v {
				add(item)
			}
		case string, json.Number:
			out = append(out, fmt.Sprint(v))
		}
	}
	if e.asks != nil {
		if body, err := decoded(e.asks); err == nil {
			add(body)
		}
	}
	return out
}

// elsewhere tells whether another answer of the case has a field of the object at the end of the way, with the value that the
// client gives. at is the place of the field.
func (r *reading) elsewhere(at, name string, value any) bool {
	if r.answers == nil {
		return false
	}
	if known, right := r.tied(at, name, value); known {
		return right
	}
	for _, other := range r.answers.others {
		for _, one := range other.objects {
			if r.answers.graph && len(r.way) == 1 && len(one.in) > 1 { // only a root field stands beside a root field
				continue
			}
			if got, _ := fieldIn(one.object(), name); got != nil && !r.ofAnother(one, other) && r.matches(at, value, got) {
				r.apart = append(r.apart, apart{at, other.op})
				return true
			}
		}
	}
	return false
}

func (r *reading) matches(at string, value, got any) bool {
	inner := reading{answers: r.answers}
	if inner.same(at, value, got, nil) != "" {
		return false
	}
	r.apart = append(r.apart, inner.apart...)
	return true
}

// tied looks into the answers that are about the same object. known: one of them has the field.
func (r *reading) tied(at, name string, value any) (known, right bool) {
	if r.answers == nil {
		return false, false
	}
	for i := range r.way {
		for _, other := range r.answers.others {
			for _, object := range r.answers.same(r.way[i], other) {
				there := follow(object, r.way[i:])
				if got, _ := fieldIn(object, name); len(there) == 0 && got != nil {
					there = []map[string]any{object} // what was asked for by itself has no way to it
				}
				if len(there) != 1 {
					continue
				}
				if got, _ := fieldIn(there[0], name); got != nil {
					if known = true; r.matches(at, value, got) {
						return true, true
					}
				}
			}
		}
	}
	return known, false
}

// follow goes the same way from another object. In a list it takes the items that say nothing else than the one on the way.
func follow(from map[string]any, way []spot) []map[string]any {
	now := []map[string]any{from}
	for i, step := range way[:len(way)-1] {
		var next []map[string]any
		for _, object := range now {
			value, _ := fieldIn(object, step.field)
			if inside, ok := value.(map[string]any); ok && way[i+1].beside == nil {
				next = append(next, inside)
			}
			if list, ok := value.([]any); ok && way[i+1].beside != nil {
				for _, item := range list {
					if one, ok := item.(map[string]any); ok && alike(way[i+1].object, one) {
						next = append(next, one)
					}
				}
			}
		}
		now = next
	}
	return now
}

// same gives the objects of another answer that are the one at a spot.
func (a *answers) same(s spot, other another) []map[string]any {
	var out []map[string]any
	for _, one := range other.objects {
		if a.isSame(s.object, one.object(), other) {
			out = append(out, one.object())
		}
	}
	if len(out) > 0 || !a.names(other, s.object) || slices.ContainsFunc(s.besides(), func(item map[string]any) bool { return a.names(other, item) }) {
		return out
	}
	// It has no key, and was asked for with that of the object.
	for object, ok := other.root.(map[string]any); ok; {
		if a.isOther(s.object, object) {
			return nil
		}
		out = append(out, object)
		if len(object) != 1 {
			break
		}
		for _, inside := range object { // such as data
			object, ok = inside.(map[string]any)
		}
	}
	return out
}

// besides are the other items of the list.
func (s spot) besides() []map[string]any {
	var out []map[string]any
	for _, v := range s.beside {
		if item, ok := v.(map[string]any); ok && !equalValue(item, s.object) {
			out = append(out, item)
		}
	}
	return out
}

// ofAnother tells whether an object belongs to another item of a list on the way.
func (r *reading) ofAnother(one found, other another) bool {
	for _, s := range r.way {
		for _, item := range s.besides() {
			if !one.listed && r.answers.names(other, item) || slices.ContainsFunc(one.in, func(in map[string]any) bool { return r.answers.isSame(item, in, other) }) {
				return true
			}
		}
	}
	return false
}

// keysOf gives the values that name an object of a resource, in each of the ways that it has them.
func keysOf(object map[string]any, r *contract.Resource) [][]any {
	var out [][]any
	names := [][]string{r.Key}
	if len(r.Key) != 1 || r.Key[0] != "id" {
		names = append(names, []string{"id"})
	}
	for _, key := range names {
		var values []any
		for _, name := range key {
			if value, _ := field(object, name); telling(value) {
				values = append(values, value)
			}
		}
		if len(values) != len(key) {
			values = nil
		}
		out = append(out, values)
	}
	return out
}

// isSame tells whether two objects have one key.
func (a *answers) isSame(x, y map[string]any, other another) bool {
	if a.graph && other.graph && telling(x["id"]) && equalValue(x["id"], y["id"]) {
		return true
	}
	for _, kind := range a.kinds[pointerOf(x)] {
		r := a.resource(kind)
		if r == nil || !slices.Contains(a.kinds[pointerOf(y)], kind) {
			continue
		}
		of := keysOf(y, r)
		for i, key := range keysOf(x, r) {
			if key != nil && equalValue(key, of[i]) && (i > 0 || a.alone(r, key, other)) {
				return true
			}
		}
	}
	return false
}

// isOther tells whether two objects of one resource have two keys.
func (a *answers) isOther(x, y map[string]any) bool {
	return slices.ContainsFunc(a.kinds[pointerOf(x)], func(kind string) bool {
		r := a.resource(kind)
		if r == nil || !slices.Contains(a.kinds[pointerOf(y)], kind) {
			return false
		}
		p, q := keysOf(x, r)[0], keysOf(y, r)[0]
		return p != nil && q != nil && !equalValue(p, q)
	})
}

// names tells whether an answer was asked for with the key of an object. Its operation has to be about the resource, or about
// one that belongs to it: the id 1 can be that of a person and that of a team.
func (a *answers) names(other another, object map[string]any) bool {
	if a.graph && other.graph && telling(object["id"]) && other.says(object["id"]) {
		return true
	}
	for _, kind := range a.kinds[pointerOf(object)] {
		r := a.resource(kind)
		if r == nil || !slices.ContainsFunc(other.about, func(of string) bool { return a.isBelow(of, kind) }) {
			continue
		}
		for i, key := range keysOf(object, r) {
			if key != nil && !slices.ContainsFunc(key, func(value any) bool { return !other.says(value) }) && (i > 0 || a.alone(r, key, other)) {
				return true
			}
		}
	}
	return false
}

// isBelow tells whether a resource is another one, or belongs to it.
func (a *answers) isBelow(name, above string) bool {
	for range 10 { // more than any API has
		if name == above {
			return true
		}
		r := a.resource(name)
		if r == nil {
			return false
		}
		name = r.Parent
	}
	return false
}

// alone tells whether a key names one object for another answer: two parents can have a child each with the same one, and then
// the request has to say the parent too.
func (a *answers) alone(r *contract.Resource, key []any, other another) bool {
	if r.Parent == "" {
		return true
	}
	texts := make([]string, len(key))
	for i, value := range key {
		texts[i] = fmt.Sprint(value)
	}
	own, n := strings.Join(texts, "/"), 0
	for stored := range a.held[r.Name] {
		if stored == own { // it has its parent's in it
			return true
		}
		if strings.HasSuffix(stored, "/"+own) {
			n++
		}
	}
	return n == 1 || a.parent != "" && other.says(a.parent)
}

// says tells whether a value stands in the request.
func (a another) says(value any) bool {
	text := "/" + fmt.Sprint(value) + "/"
	return slices.ContainsFunc(a.request, func(asked string) bool { return strings.Contains("/"+asked+"/", text) })
}

// notesOfApart say which fields were found in an answer that nothing ties to the object.
func (r *reading) notesOfApart(show func(op, at string) string) []string {
	fields := map[string][]string{}
	for _, one := range r.apart {
		if at := show(one.op, one.at); !slices.Contains(fields[one.op], at) {
			fields[one.op] = append(fields[one.op], at)
		}
	}
	var out []string
	for _, op := range slices.Sorted(maps.Keys(fields)) {
		slices.Sort(fields[op])
		out = append(out, strings.Join(fields[op], ", ")+": the answer has no such field. The client's value stands in an answer of "+op+", and nothing says that this one is about the same object")
	}
	return out
}

// fieldIn finds a field also in other letters: a type of a GraphQL library has no names of JSON.
func fieldIn(object map[string]any, name string) (any, bool) {
	if v, there := object[name]; there {
		return v, true
	}
	for _, key := range slices.Sorted(maps.Keys(object)) {
		if strings.EqualFold(key, name) {
			return object[key], true
		}
	}
	return nil, false
}

// alike tells whether nothing that two objects both say differs.
func alike(a, b map[string]any) bool {
	for name, x := range a {
		y, there := b[name]
		if !there || x == nil || y == nil {
			continue
		}
		p, isObject := x.(map[string]any)
		q, isObject2 := y.(map[string]any)
		if isObject && isObject2 {
			if !alike(p, q) {
				return false
			}
		} else if isScalar(x) && isScalar(y) && !equalValue(x, y) && !sameTime(x, y) {
			return false
		}
	}
	return true
}

func isScalar(v any) bool {
	switch v.(type) {
	case string, json.Number, bool:
		return true
	}
	return false
}

// telling is a value that can name an object.
func telling(v any) bool {
	_, isBool := v.(bool)
	return isScalar(v) && !isBool && !nothing(v)
}

// refusedAtOnce tells whether an error of NewClient is what a case is for: a client can sign in, or call the operation,
// before it is there.
func refusedAtOnce(c testCase, calls []exchange) bool {
	if !c.refuses || len(calls) == 0 {
		return false
	}
	return slices.ContainsFunc(calls, func(e exchange) bool { return e.op == c.op && e.failed() }) || c.bad && calls[len(calls)-1].status == http.StatusUnauthorized
}

const failsAtOnce = "NewClient has the error already, so the binding was not asked, and nothing shows what it makes of such an answer"
