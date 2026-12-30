package conformance

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"math/big"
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
	beside := level{}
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
		if i < len(outputs) && outputs[i].Value != nil {
			typed, err := plain(outputs[i].Value)
			if err != nil {
				return "the value of the binding has no JSON form"
			}
			var lacks, empty []string
			both := known.of(outputs[i].Value)
			if reason := same("", typed, body, &lacks, &empty); reason != "" {
				return "the client reads something else than the answer has: " + both.pointer(reason)
			}
			lacks = known.pointers(lacks)
			note(d.unmapped, op.ID, lacks)
			if c := d.codecs[op.Spec]; c != nil {
				undeclared := both.pointers(slices.DeleteFunc(empty, func(at string) bool { return c.DeclaresField(op.ID, page.status, at) }))
				note(d.undeclared, op.ID, undeclared)
				o.wary = append(o.wary, misnamed(undeclared, lacks)...)
			}
		} else {
			o.notes = append(o.notes, "the binding gives no value, so what the client library reads was not compared")
		}
		if expect == nil {
			continue
		}
		list, others, err := itemsOf(body, expect)
		if err != nil {
			return err.Error()
		}
		items = append(items, list...)
		if changed := beside.merge(others, ""); changed != "" {
			return "/" + known.path(changed) + " changes from page to page"
		}
	}
	if expect == nil {
		return ""
	}
	want, err := d.expected(expect, o.state)
	if err != nil {
		return err.Error()
	}
	for i := range want {
		want[i] = d.shown(op, pages[0].status, want[i], expect)
	}
	if reason := sameObjects(want, items, o.known); reason != "" {
		if at := inside(want, items); expect.Key != "" && expect.At == "" && at != "" {
			reason += ". The answer has an object like it at " + o.known.pointer(at) + ": at: " + o.known.pointer(at) + " in expect says that this is the one"
		}
		return reason
	}
	return o.compareBeside(beside, expect.Fields, len(want))
}

// placed says in an expect where the one object is, when the answer has it inside another and only one place fits.
func (d *driver[C]) placed(op contract.ScopeOperation, status int, expect *contract.CaseExpect) *contract.CaseExpect {
	c, r := d.codecs[op.Spec], d.resource(expect.Resource)
	if c == nil || r == nil || expect.Key == "" || expect.At != "" {
		return expect
	}
	found := *expect
	found.At = c.PlaceOf(op.ID, status, r.Schema)
	return &found
}

// names are those that the specification has for the fields of an answer.
type names map[string]bool

func (d *driver[C]) known(op contract.ScopeOperation, status int) names {
	if c := d.codecs[op.Spec]; c != nil {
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
	data, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return decoded(data)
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
// list.
func itemsOf(body any, expect *contract.CaseExpect) (items []any, beside level, err error) {
	if expect.At != "" {
		inside := at(body, expect.At)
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
// that are the emulator's own.
func (d *driver[C]) expected(expect *contract.CaseExpect, held state) ([]any, error) {
	resource := d.resource(expect.Resource)
	if resource == nil {
		return nil, fmt.Errorf("expect: %s has no resource %s", contract.ConfigFile, expect.Resource)
	}
	if expect.Empty { // nothing that is stored says why, such as what a filter of the vendor's looks for
		return nil, nil
	}
	objects := held[expect.Resource]
	for _, name := range slices.Sorted(maps.Keys(expect.Where)) {
		if known := slices.ContainsFunc(slices.Collect(maps.Values(objects)), func(object map[string]any) bool { _, there := field(object, name); return there }); !known && len(objects) > 0 {
			return nil, fmt.Errorf("expect: no %s that the emulator holds has the field %s, so where fits none: a field in an object has a path, such as attributes.status", expect.Resource, name)
		}
	}
	var out []any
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
		out = append(out, object)
	}
	if len(out) == 0 {
		if behind := func(key string) bool { return strings.HasSuffix(key, "/"+expect.Key) }; resource.Parent != "" && expect.Key != "" && slices.ContainsFunc(slices.Collect(maps.Keys(objects)), behind) {
			return nil, fmt.Errorf("expect: the emulator holds no such %s: the key of a %s has that of its %s before it: key: %s-KEY/ITS-OWN", expect.Resource, expect.Resource, resource.Parent, strings.ToUpper(resource.Parent))
		}
		return nil, fmt.Errorf("expect: the emulator holds no such %s", expect.Resource)
	}
	return out, nil
}

// shown is a stored object as the operation's answer can have it: an answer declares fewer fields than
// the resource, sometimes.
func (d *driver[C]) shown(op contract.ScopeOperation, status int, object any, expect *contract.CaseExpect) any {
	c := d.codecs[op.Spec]
	if c == nil {
		return object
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

// sameObjects wants every object once, in whatever order.
func sameObjects(want, got []any, known names) string {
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
			return "what is stored is not what is read back: " + strings.Join(known.pointers(nearest(w, left)), ", ")
		}
		left = slices.Delete(left, i, i+1)
	}
	return ""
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

// nearest names the fields in which the most alike object differs. Values are the emulator's own, and
// still stay out, as everywhere.
func nearest(want any, got []any) []string {
	var best []string
	for _, g := range got {
		if differ := places("", want, g); best == nil || len(differ) < len(best) {
			best = differ
		}
	}
	return best
}

// places are where two values differ, as deep as both are objects.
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
		out = append(out, places(at+"/"+name, x[name], y[name])...)
	}
	return out
}

// same compares what a client library made of an answer with the answer, on every field that it has. lacks
// gets the fields that it does not have, and empty those that it has with nothing in them and the answer does not have.
func same(at string, typed, raw any, lacks, empty *[]string) string {
	// A library leaves out what is empty, and gives what is missing as the empty value of the field's type.
	if typed == nil && nothing(raw) || raw == nil && hollow(typed) {
		return ""
	}
	switch t := typed.(type) {
	case map[string]any:
		r, ok := raw.(map[string]any)
		if !ok {
			return place(at)
		}
		for _, name := range slices.Sorted(maps.Keys(t)) {
			value, there := r[name]
			if !there && hollow(t[name]) {
				*empty = append(*empty, at+"/"+name)
				continue
			}
			if reason := same(at+"/"+name, t[name], value, lacks, empty); reason != "" {
				return reason
			}
		}
		for _, name := range slices.Sorted(maps.Keys(r)) {
			if _, there := t[name]; !there && !nothing(r[name]) {
				*lacks = append(*lacks, at+"/"+name)
			}
		}
		return ""
	case []any:
		r, ok := raw.([]any)
		if !ok || len(r) != len(t) {
			return place(at)
		}
		for i := range t {
			if reason := same(at, t[i], r[i], lacks, empty); reason != "" {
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
