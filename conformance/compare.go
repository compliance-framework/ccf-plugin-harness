package conformance

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/oas"
	"github.com/compliance-framework/ccf-plugin-harness/internal/said"
)

// state is what an emulator holds: objects by resource and key.
type state map[string]map[string]map[string]any

// compare compares the answers of a case, one for each page, with what the emulator holds and with what
// the client library made of them. What it cannot compare becomes a note of the outcome.
func (d *driver[C]) compare(op contract.ScopeOperation, expect *contract.CaseExpect, o *outcome, pages []exchange, outputs []Output) string {
	var items []any
	beside, taken, later := level{}, map[string]any(nil), map[string]bool{} // later: the fields that a page behind the first has otherwise
	if expect != nil && len(pages) > 0 {
		expect = d.placed(op, pages[0].status, expect)
	}
	for i, page := range pages {
		body, err := decoded(page.body)
		if err != nil {
			return errNoJSON.Error()
		}
		known := d.known(op, page.status)
		o.known = known
		if i == 0 && len(page.apart) > 0 {
			o.wary = append(o.wary, strings.Join(page.apart, ", ")+": the query asks for it in edges alone, and what stands there is held against the nodes only, so it was not compared")
		}
		if i < len(outputs) && outputs[i].Value != nil {
			typed, err := plain(outputs[i].Value)
			compared := body
			if d.graphs[op.Spec] != nil {
				typed, err = typedAnswer(outputs[i].Value, page.data)
				compared = page.data
			} else if d.aws[op.Spec] != nil {
				typed, err = typedAnswer(outputs[i].Value, body)
			} else if c := d.protos[op.Spec]; c != nil {
				compared = received(c, op.ID, typed, page.data)
			}
			if err != nil {
				if own, isOwn := errors.AsType[ownError](err); isOwn {
					return "the value of the binding has no JSON form: " + string(own)
				}
				return "the value of the binding has no JSON form"
			}
			both := known.of(outputs[i].Value)
			root := body
			if d.graphs[op.Spec] != nil || d.protos[op.Spec] != nil {
				root = page.data
			}
			read := reading{answers: d.answers(op, o, page, root, expect)}
			if reason := read.same("", typed, compared, nil); reason != "" {
				why := d.withoutRoot(op, outputs[i].Value, page.data)
				if why == "" && read.unread {
					why = ". The answer has no such field there, and no other answer of the case has it with that value for the same object"
				}
				return "the client reads something else than the answer has: " + both.pointer(reason) + why
			}
			o.wary = append(o.wary, read.notesOfApart(func(from, at string) string {
				scoped, _ := d.folder.Scope.Operation(from)
				both := maps.Clone(both)
				maps.Copy(both, d.known(scoped, http.StatusOK))
				return both.pointer(at)
			})...)
			lacks, empty := known.pointers(read.lacks), read.empty
			note(d.unmapped, op.ID, lacks)
			if c := d.codecs[op.Spec]; c != nil {
				undeclared := both.pointers(slices.DeleteFunc(empty, func(at string) bool {
					return c.DeclaresField(op.ID, page.status, at) || d.aws[op.Spec] != nil && c.DeclaresField(op.ID, page.status, known.inOtherLetters(at))
				}))
				note(d.undeclared, op.ID, undeclared)
				o.wary = append(o.wary, misnamed(undeclared, lacks)...)
			}
		} else {
			o.notes = append(o.notes, "the binding gives no value, so what the client library reads was not compared")
		}
		if expect == nil {
			continue
		}
		instead := d.instead(op, expect)
		list, others, err := itemsOf(body, expect, instead...)
		if err != nil && d.protos[op.Spec] == nil {
			return ofList(err.Error())
		} else if err != nil {
			return err.Error()
		}
		if note := otherKinds(body, expect.At, instead); note != "" {
			o.notes = append(o.notes, note)
		}
		items = append(items, list...)
		if next := d.pagingOf(op, expect).Next; (d.protos[op.Spec] != nil || d.aws[op.Spec] != nil) && next != "" {
			take(others, strings.ReplaceAll(strings.Trim(next, "/"), "/", ".")) // the paginated case looks at it
		}
		if of := others.takeAll(expect.Fields); i == 0 {
			taken = of
		} else {
			for _, name := range changed(taken, of) {
				later[name] = true
			}
		}
		if changed := beside.merge(others, ""); changed != "" {
			return "/" + known.path(changed) + " changes from page to page"
		}
	}
	if expect == nil {
		return ""
	}
	keys, want, err := d.expected(expect, o.state)
	if err != nil {
		return err.Error()
	}
	if d.graphs[op.Spec] == nil && len(expect.As) > 0 {
		return "as in expect is for an operation of GraphQL: the fields of any other have the names that the specification gives them"
	}
	if d.graphs[op.Spec] != nil {
		var missing []string
		if want, items, missing = restrict(want, items, expect.As); len(want) > 0 && len(items) > 0 && len(fieldsOf(items)) == 0 {
			return "nothing that the answer has of the " + expect.Resource + " is stored under the same name, so nothing was compared: as in expect says which stored field each one is"
		}
		for _, at := range o.known.pointers(missing) {
			o.wary = append(o.wary, at+": the emulator stores no such field of the "+expect.Resource+", so it was not compared; as in expect can say which one it is")
		}
	}
	stored := slices.Clone(want)
	for i := range want {
		want[i] = d.shown(op, pages[0], want[i], expect)
	}
	if n := len(pages); n > 1 && len(items) != len(want) {
		return fmt.Sprintf("the %d pages that the client followed have %d objects together, and the emulator holds %d", n, len(items), len(want))
	} else if n == 1 && len(items) < len(want) && op.Pagination != contract.PaginationNone && expect.Key == "" {
		return sameObjects(want, items, d.resource(expect.Resource).Key, o.known) + ", and nothing in the answer leads to a next page"
	}
	if apart, isStream := beside["*"].(each); isStream {
		reason := o.compareEach(want, keys, items, apart, expect.Fields, d.resource(expect.Resource).Key, d.protos[op.Spec] != nil)
		if d.protos[op.Spec] == nil {
			reason = ofList(reason)
		}
		return reason
	}
	if reason := sameObjects(want, items, d.resource(expect.Resource).Key, o.known); reason != "" {
		if at := inside(want, items); expect.Key != "" && expect.At == "" && at != "" {
			reason += ". The answer has an object like it at " + o.known.pointer(at) + ": at: " + o.known.pointer(at) + " in expect says that this is the one"
		}
		if at := insideEach(stored, items); expect.Key == "" && expect.At == "" && at != "" {
			at = o.known.pointer(at)
			reason += ". Each item of the answer has an object like it at " + at + ": at: " + at + " in expect says that these are the ones, and fields can have what stands beside each"
		}
		return reason
	}
	for _, name := range slices.Sorted(maps.Keys(later)) {
		if isCount(name) && equalValue(taken[name], json.Number(strconv.Itoa(len(want)))) { // it counts all, and so on every page
			return "/" + name + " changes from page to page"
		}
		o.wary = append(o.wary, "/"+name+": fields of expect is held against page 1, and a later page has another value")
	}
	return o.compareBeside(beside, taken, expect.Fields, len(want))
}

// placed says in an expect where the one object is, when the answer has it inside another and only one place fits.
func (d *driver[C]) placed(op contract.ScopeOperation, status int, expect *contract.CaseExpect) *contract.CaseExpect {
	if g := d.graphs[op.Spec]; g != nil {
		found := *expect
		found.At = d.graphPlace(g, op.ID, expect)
		return &found
	}
	if c := d.protos[op.Spec]; c != nil {
		found := *expect
		found.At = d.protoPlace(c, op.ID, expect)
		return &found
	}
	c, r := d.codecs[op.Spec], d.resource(expect.Resource)
	if c == nil || r == nil || expect.Key == "" || expect.At != "" {
		return expect
	}
	found := *expect
	if aws := d.aws[op.Spec]; aws != nil {
		found.At = aws.PlaceOf(op.ID, status, r.Schema)
		return &found
	}
	found.At = c.PlaceOf(op.ID, status, r.Schema)
	return &found
}

// names are those that the specification has for the fields of an answer.
type names map[string]bool

func (d *driver[C]) known(op contract.ScopeOperation, status int) names {
	if c := d.spec(op); c != nil {
		return c.Names(op.ID, status)
	}
	return nil
}

func (n names) step(name string) string {
	if n[strings.NewReplacer("~1", "/", "~0", "~").Replace(name)] {
		return name
	}
	return said.Name(name)
}

// pointer shows where something is in an answer. What does not begin with a slash is a text.
func (n names) pointer(at string) string {
	if !strings.HasPrefix(at, "/") {
		return at
	}
	steps := strings.Split(at[1:], "/")
	for i, step := range steps {
		steps[i] = n.step(step)
	}
	return "/" + strings.Join(steps, "/")
}

// inOtherLetters gives a place with the names of the specification: AWS's library has Status for status.
func (n names) inOtherLetters(at string) string {
	steps := strings.Split(at, "/")
	for i, step := range steps {
		for name := range n {
			if !n[step] && strings.EqualFold(name, step) {
				steps[i] = name
			}
		}
	}
	return strings.Join(steps, "/")
}

func (n names) pointers(list []string) []string {
	out := make([]string, len(list))
	for i, at := range list {
		out[i] = n.pointer(at)
	}
	return out
}

// of adds the names that the type of a value has for its fields. The keys of a map are none of them: they are data.
func (n names) of(v any) names {
	out := maps.Clone(n)
	if out == nil {
		out = names{}
	}
	out.add(reflect.ValueOf(v), reflect.TypeOf(v), map[reflect.Type]bool{})
	return out
}

// add goes by the type, and by the value where the type is an interface or a value can have one inside.
func (n names) add(v reflect.Value, t reflect.Type, seen map[reflect.Type]bool) {
	if v.IsValid() && v.Kind() == reflect.Interface {
		if v = v.Elem(); v.IsValid() {
			t = v.Type()
		}
	}
	if t == nil || seen[t] && !v.IsValid() {
		return
	}
	seen[t] = true
	switch t.Kind() {
	case reflect.Pointer, reflect.Slice, reflect.Array, reflect.Map:
		n.add(reflect.Value{}, t.Elem(), seen)
		switch {
		case !v.IsValid():
		case t.Kind() == reflect.Pointer:
			n.add(v.Elem(), t.Elem(), seen)
		case t.Kind() == reflect.Map:
			for _, key := range v.MapKeys() {
				n.add(v.MapIndex(key), t.Elem(), seen)
			}
		default:
			for i := range v.Len() {
				n.add(v.Index(i), t.Elem(), seen)
			}
		}
	case reflect.Struct:
		for i := range t.NumField() {
			f := t.Field(i)
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if f.PkgPath != "" && !f.Anonymous || name == "-" {
				continue // it has no part in the JSON
			}
			n[cmp.Or(name, f.Name)] = true
			inside := reflect.Value{}
			if v.IsValid() {
				inside = v.Field(i)
			}
			n.add(inside, f.Type, seen)
		}
	}
}

// path does the same for names with a dot between them.
func (n names) path(at string) string {
	return strings.ReplaceAll(strings.TrimPrefix(n.pointer("/"+strings.ReplaceAll(at, ".", "/")), "/"), "/", ".")
}

// note keeps what is new of an operation.
func note(of map[string][]string, op string, fields []string) {
	for _, f := range fields {
		if !slices.Contains(of[op], f) {
			of[op] = append(of[op], f)
		}
	}
}

// misnamed puts the fields that only the client's type has beside those of the same object that it lacks: a wrong name is
// one of each. A library can have fields that a specification forgets, so this fails nothing.
func misnamed(undeclared, lacks []string) []string {
	in := func(list []string, object string) string {
		var out []string
		for _, at := range slices.Compact(slices.Sorted(slices.Values(list))) {
			if at[:strings.LastIndex(at, "/")] == object {
				out = append(out, at)
			}
		}
		return strings.Join(out, ", ")
	}
	var out []string
	for _, at := range undeclared {
		object := at[:strings.LastIndex(at, "/")]
		note := "the client's type has " + in(undeclared, object) + ", which the specification does not declare"
		if gone := in(lacks, object); gone != "" {
			note += ", and it lacks " + gone + ": when that is one field, the client reads it by a wrong name"
		}
		if !slices.Contains(out, note) {
			out = append(out, note)
		}
	}
	return out
}

func plain(v any) (any, error) {
	if out, ok, err := messagesIn(v); ok {
		return out, err
	}
	return written(v)
}

// decoded keeps numbers as they are written: neighbours above 2^53 are one float64.
func decoded(data []byte) (v any, err error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	err = dec.Decode(&v)
	return v, err
}

var errNoJSON = ownError("the answer is not JSON")

func itemsIn(body []byte, expect *contract.CaseExpect) (items []any, beside level, err error) {
	v, err := decoded(body)
	if err != nil {
		return nil, nil, errNoJSON
	}
	return itemsOf(v, expect)
}

// itemsOf gives the objects of an answer, itself or the list that it is or has, and what stands beside such a
// list. instead has the places where a message of a stream that is of another kind has something.
func itemsOf(body any, expect *contract.CaseExpect, instead ...string) (items []any, beside level, err error) {
	if expect.At != "" {
		inside := at(body, expect.At)
		if messages, isStream := body.([]any); isStream && inside == nil {
			items, beside, reason := eachOf(messages, expect.At, instead...)
			if reason != "" {
				return nil, nil, ownError(reason)
			}
			return items, level{"*": beside}, nil
		}
		if list, ok := inside.([]any); ok && expect.Key == "" {
			return list, without(body, expect.At), nil
		}
		if _, ok := inside.(map[string]any); ok && expect.Key != "" {
			return []any{inside}, without(body, expect.At), nil
		}
		return nil, nil, fmt.Errorf("the answer has no %s at %s", map[bool]string{true: "list", false: "object"}[expect.Key == ""], expect.At)
	}
	if list, ok := body.([]any); ok {
		return list, nil, nil
	}
	if expect.Key != "" {
		return []any{body}, nil, nil
	}
	object, _ := body.(map[string]any)
	beside = level{}
	n := 0
	for name, value := range object {
		if list, ok := value.([]any); ok {
			items, n = list, n+1
		} else {
			beside[name] = value
		}
	}
	if n != 1 {
		return nil, nil, fmt.Errorf("the answer is no list and has %d lists: at in expect says where the one is that counts", n)
	}
	return items, beside, nil
}

func (d *driver[C]) resource(name string) *contract.Resource {
	for i, r := range d.folder.Config.Resources {
		if r.Name == name {
			return &d.folder.Config.Resources[i]
		}
	}
	return nil
}

// field finds a field of an object by its name, or by its path, such as attributes.status.
func field(object map[string]any, name string) (value any, there bool) {
	if value, there = object[name]; there {
		return value, true
	}
	for step := range strings.SplitSeq(name, ".") {
		if value, there = object[step]; !there {
			return nil, false
		}
		object, _ = value.(map[string]any)
	}
	return value, there
}

// fits tells whether an object has the values of where.
func fits(object, where map[string]any) bool {
	for name, want := range where {
		if have, there := field(object, name); !there && want != nil || !equalValue(have, want) {
			return false
		}
	}
	return true
}

// expected gives the objects that the emulator holds and that an answer has to have, without the fields
// that are the emulator's own, and their keys.
func (d *driver[C]) expected(expect *contract.CaseExpect, held state) (keys []string, out []any, err error) {
	resource := d.resource(expect.Resource)
	if resource == nil {
		return nil, nil, fmt.Errorf("expect: %s has no resource %s", contract.ConfigFile, expect.Resource)
	}
	if expect.Empty { // nothing that is stored says why, such as what a filter of the vendor's looks for
		return nil, nil, nil
	}
	objects := held[expect.Resource]
	for _, name := range slices.Sorted(maps.Keys(expect.Where)) {
		if known := slices.ContainsFunc(slices.Collect(maps.Values(objects)), func(object map[string]any) bool { _, there := field(object, name); return there }); !known && len(objects) > 0 {
			return nil, nil, fmt.Errorf("expect: no %s that the emulator holds has the field %s, so where fits none: a field in an object has a path, such as attributes.status", expect.Resource, name)
		}
	}
	for _, key := range slices.Sorted(maps.Keys(objects)) {
		object := objects[key]
		switch {
		case expect.Key != "" && key != expect.Key, expect.Parent != "" && !strings.HasPrefix(key, expect.Parent+"/"):
			continue
		}
		if !fits(object, expect.Where) {
			continue
		}
		object = maps.Clone(object)
		for _, own := range resource.Own {
			delete(object, own)
		}
		keys, out = append(keys, key), append(out, object)
	}
	if len(out) == 0 {
		if behind := func(key string) bool { return strings.HasSuffix(key, "/"+expect.Key) }; resource.Parent != "" && expect.Key != "" && slices.ContainsFunc(slices.Collect(maps.Keys(objects)), behind) {
			return nil, nil, fmt.Errorf("expect: the emulator holds no such %s: the key of a %s has that of its %s before it: key: %s-KEY/ITS-OWN", expect.Resource, expect.Resource, resource.Parent, strings.ToUpper(resource.Parent))
		}
		return nil, nil, fmt.Errorf("expect: the emulator holds no such %s", expect.Resource)
	}
	return keys, out, nil
}

// shown is a stored object as the operation's answer can have it: an answer declares fewer fields than
// the resource, sometimes.
func (d *driver[C]) shown(op contract.ScopeOperation, page exchange, object any, expect *contract.CaseExpect) any {
	if c := d.protos[op.Spec]; c != nil {
		if stored, ok := object.(map[string]any); ok {
			return c.Stored(op.ID, expect.At, stored, page.request)
		}
	}
	if aws, r := d.aws[op.Spec], d.resource(expect.Resource); aws != nil && r != nil && r.Schema != "" {
		object = aws.Stored(r.Schema, object)
	}
	c, status := d.codecs[op.Spec], page.status
	if c == nil {
		return object
	}
	if body, _ := decoded(page.body); expect.At != "" && expect.Key == "" && at(body, expect.At) == nil {
		if _, isList := body.([]any); isList { // each item has one there
			if list, _ := c.OnlyDeclared(op.ID, status, []any{nested(object, expect.At, false)}).([]any); len(list) == 1 {
				if shown, ok := at(list[0], expect.At).(map[string]any); ok {
					return shown
				}
			}
			return object
		}
	}
	if expect.At != "" {
		if shown := at(c.OnlyDeclared(op.ID, status, nested(object, expect.At, expect.Key == "")), expect.At); shown != nil {
			if list, isList := shown.([]any); isList && len(list) == 1 {
				return list[0]
			} else if !isList {
				return shown
			}
		}
		return object
	}
	if expect.Key != "" {
		if shown, ok := c.OnlyDeclared(op.ID, status, object).(map[string]any); ok && len(shown) > 0 {
			return shown
		}
	}
	return c.OnlyDeclaredItem(op.ID, status, object)
}

// nested puts an object where an answer has it, in a list or not.
func nested(object any, pointer string, inList bool) any {
	if inList {
		object = []any{object}
	}
	steps := strings.Split(strings.TrimPrefix(pointer, "/"), "/")
	for _, step := range slices.Backward(steps) {
		object = map[string]any{oas.Unescape(step): object}
	}
	return object
}

// sameObjects wants every object once, in whatever order. key names the fields of an object that tell it from any other.
func sameObjects(want, got []any, key []string, known names) string {
	if len(want) == 0 && len(got) > 0 {
		return fmt.Sprintf("the answer has %d objects, and expect says that it is empty", len(got))
	}
	if len(want) != len(got) {
		return fmt.Sprintf("the answer has %d objects, and the emulator holds %d", len(got), len(want))
	}
	left := slices.Clone(got)
	for _, w := range want {
		i := slices.IndexFunc(left, func(g any) bool { return equalValue(w, g) })
		if i < 0 {
			return "what is stored is not what is read back: " + strings.Join(known.pointers(nearest(w, left, key)), ", ")
		}
		left = slices.Delete(left, i, i+1)
	}
	return ""
}

// ofList says of a list what is said of the messages of a stream: its items can have the objects inside too.
func ofList(reason string) string {
	return strings.NewReplacer("in its message", "in its item", "of the stream", "of the list", "every message", "every item", "message ", "item ").Replace(reason)
}

// insideEach looks for the field that has the stored objects in every item of a list. It is empty when they do not agree on one.
func insideEach(want, got []any) (at string) {
	for i, item := range got {
		// Whichever of the objects it is, all of a resource have about the same fields.
		one := inside(want[:min(1, len(want))], []any{item})
		if one == "" || i > 0 && one != at {
			return ""
		}
		at = one
	}
	return at
}

// inside looks for the field of an answer that is more like the object than the answer itself is.
func inside(want, got []any) string {
	if len(want) != 1 || len(got) != 1 {
		return ""
	}
	object, _ := want[0].(map[string]any)
	answer, _ := got[0].(map[string]any)
	common := func(of any) (n int) {
		fields, _ := of.(map[string]any)
		for name := range object {
			if _, there := fields[name]; there {
				n++
			}
		}
		return n
	}
	best, most := "", common(answer)
	for _, name := range slices.Sorted(maps.Keys(answer)) {
		if n := common(answer[name]); n > most {
			best, most = "/"+oas.Escape(name), n
		}
	}
	return best
}

// nearest names the fields in which the object with the same key differs, or else the most alike one. Values are the
// emulator's own, and still stay out, as everywhere.
func nearest(want any, got []any, key []string) []string {
	var best []string
	for i, g := range got {
		differ := places("", want, g)
		if haveOneKey(want, g, key) {
			return differ
		}
		if i == 0 || len(differ) < len(best) {
			best = differ
		}
	}
	return best
}

// haveOneKey tells whether two values are the same object, whatever else they have.
func haveOneKey(a, b any, key []string) bool {
	x, _ := a.(map[string]any)
	y, _ := b.(map[string]any)
	return len(key) > 0 && !slices.ContainsFunc(key, func(name string) bool {
		p, inX := field(x, name)
		q, inY := field(y, name)
		return !inX || !inY || !equalValue(p, q)
	})
}

// places are where two values differ, as deep as both are objects. A field that only one of them has differs, also from null.
func places(at string, a, b any) []string {
	x, isObject := a.(map[string]any)
	y, isObject2 := b.(map[string]any)
	if !isObject || !isObject2 {
		if equalValue(a, b) {
			return nil
		}
		return []string{place(at)}
	}
	var out []string
	for _, name := range slices.Sorted(maps.Keys(merged(x, y))) {
		value, there := x[name]
		if is, too := y[name]; there == too {
			out = append(out, places(at+"/"+name, value, is)...)
		} else {
			out = append(out, at+"/"+name)
		}
	}
	return out
}

// same compares what a client library made of an answer with the answer, on every field that it has. lacks
// gets the fields that it does not have, and empty those that it has with nothing in them and the answer does not have.
// beside is the list that the value stands in.
func (r *reading) same(at string, typed, raw any, beside []any) string {
	// A library leaves out what is empty, and gives what is missing as the empty value of the field's type.
	if typed == nil && nothing(raw) || raw == nil && hollow(typed) {
		return ""
	}
	switch t := typed.(type) {
	case map[string]any:
		object, ok := raw.(map[string]any)
		if !ok {
			return place(at)
		}
		r.way = append(r.way, spot{object: object, beside: beside})
		defer func() { r.way = r.way[:len(r.way)-1] }()
		for _, name := range slices.Sorted(maps.Keys(t)) {
			r.way[len(r.way)-1].field = name
			value, there := object[name]
			switch {
			case !there && hollow(t[name]):
				if _, right := r.tied(at+"/"+name, name, t[name]); !right { // or else it is empty there
					r.empty = append(r.empty, at+"/"+name)
				}
				continue
			case !there && r.elsewhere(at+"/"+name, name, t[name]):
				continue
			case !there:
				r.unread = true
			}
			if reason := r.same(at+"/"+name, t[name], value, nil); reason != "" {
				return reason
			}
		}
		for _, name := range slices.Sorted(maps.Keys(object)) {
			if _, there := t[name]; !there && !nothing(object[name]) {
				r.lacks = append(r.lacks, at+"/"+name)
			}
		}
		return ""
	case []any:
		list, ok := raw.([]any)
		if !ok || len(list) != len(t) {
			return place(at)
		}
		for i := range t {
			if reason := r.same(at, t[i], list[i], list); reason == place("") {
				return fmt.Sprintf("item %d of the list", i+1)
			} else if reason != "" {
				return reason
			}
		}
		return ""
	}
	if equalValue(typed, raw) || sameTime(typed, raw) {
		return ""
	}
	return place(at)
}

func place(at string) string {
	if at == "" {
		return "the whole answer"
	}
	return at
}

// nothing is a value that a client library may leave out.
func nothing(v any) bool {
	switch v := v.(type) {
	case nil:
		return true
	case []any:
		return len(v) == 0
	case map[string]any:
		return len(v) == 0
	case bool:
		return !v
	case json.Number:
		return equalValue(v, 0.0)
	case string:
		return v == ""
	}
	return false
}

// hollow is what a client library makes of an object that is not there, when the field's type is no pointer: all its fields
// have the empty value. A time is no pointer either.
func hollow(v any) bool {
	object, ok := v.(map[string]any)
	if !ok {
		return nothing(v) || v == "0001-01-01T00:00:00Z" // the empty time.Time
	}
	for _, value := range object {
		if !hollow(value) {
			return false
		}
	}
	return true
}

// equalValue compares two values of JSON. 1 and 1.0 are one number, and cases.yaml has numbers of its own
// kind.
func equalValue(a, b any) bool {
	switch x := a.(type) {
	case map[string]any:
		y, ok := b.(map[string]any)
		return ok && maps.EqualFunc(x, y, equalValue)
	case []any:
		y, ok := b.([]any)
		return ok && slices.EqualFunc(x, y, equalValue)
	}
	p, isNumber := number(a)
	q, isNumber2 := number(b)
	if isNumber && isNumber2 {
		return p.Cmp(q) == 0
	}
	return isNumber == isNumber2 && a == b
}

func number(v any) (*big.Float, bool) {
	var text string
	switch v := v.(type) {
	case json.Number:
		text = v.String()
	case float64:
		text = strconv.FormatFloat(v, 'g', -1, 64)
	case int64, int, uint64:
		text = fmt.Sprint(v)
	default:
		return nil, false
	}
	f, _, err := big.ParseFloat(text, 10, 256, big.ToNearestEven) // more than any number of an API has
	return f, err == nil
}

func sameTime(a, b any) bool {
	x, ok := a.(string)
	y, ok2 := b.(string)
	if !ok || !ok2 {
		return false
	}
	p, err := time.Parse(time.RFC3339, x)
	q, err2 := time.Parse(time.RFC3339, y)
	return err == nil && err2 == nil && p.Equal(q)
}
