package specs

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/protospec"
)

// protoDiffer compares what a method takes and gives in two versions. A place in it is the full name of a field or of a
// value of an enum, such as depot.v1.Crate.name; rest are the REST calls of the method.
//
// Comments do not count, and neither does what is only for generated code or for a reader, such as deprecated.
type protoDiffer struct {
	a, b    *protobuf
	op      string
	changes []contract.SpecChange
	listed  map[contract.SpecChange]bool
	done    map[string]bool // the pairs of messages, and the enums, on each side of the call
	todo    []func()
	spent   *budget
	err     error
}

func (p *protobuf) compare(newer versioned, op contract.ScopeOperation, spent *budget) ([]contract.SpecChange, error) {
	b, ok := newer.(*protobuf)
	if !ok {
		return nil, &UnreadableError{op.ID, errors.New("is in two versions of different formats")}
	}
	d := &protoDiffer{a: p, b: b, op: op.ID, listed: map[contract.SpecChange]bool{}, done: map[string]bool{}, spent: spent}
	d.method(p.Method(op.ID), b.Method(op.ID))
	for len(d.todo) > 0 && d.err == nil {
		next := d.todo[0]
		d.todo = d.todo[1:]
		next()
	}
	if d.err != nil {
		return nil, &UnreadableError{op.ID, d.err}
	}
	return d.changes, nil
}

func (p *protobuf) compareAll(newer versioned, ids []string, spent *budget) (*wideDiff, error) {
	return compareEach(p, newer, ids, spent)
}

func (d *protoDiffer) method(x, y protoreflect.MethodDescriptor) {
	if x.IsStreamingClient() != y.IsStreamingClient() || x.IsStreamingServer() != y.IsStreamingServer() {
		d.add(contract.OperationRemoved, "", true) // the call of the older version is not there any more
		return
	}
	was, is := restRules(x), restRules(y)
	if lost := slices.ContainsFunc(was, func(r string) bool { return !slices.Contains(is, r) }); lost || len(was) != len(is) { // one more harms nobody
		d.add(contract.ParamChanged, "rest", lost)
	}
	if textOption(x.Parent(), "google.api.default_host") != textOption(y.Parent(), "google.api.default_host") {
		d.add(contract.ParamChanged, "google.api.default_host", true)
	}
	scopes := func(m protoreflect.MethodDescriptor) []string {
		return slices.Sorted(strings.SplitSeq(strings.ReplaceAll(textOption(m.Parent(), "google.api.oauth_scopes"), " ", ""), ","))
	}
	if !slices.Equal(scopes(x), scopes(y)) {
		d.add(contract.SecurityChanged, "google.api.oauth_scopes", false)
	}
	for _, side := range []struct {
		request bool
		x, y    protoreflect.MessageDescriptor
		change  string
	}{{true, x.Input(), y.Input(), contract.ParamChanged}, {false, x.Output(), y.Output(), contract.ResponseFieldChanged}} {
		if side.x.FullName() != side.y.FullName() {
			d.add(side.change, string(side.x.FullName()), true)
		}
		d.message(side.x, side.y, side.request)
	}
}

func (d *protoDiffer) add(change, at string, breaking bool) {
	c := contract.SpecChange{Op: d.op, Change: change, At: at, Breaking: breaking}
	if d.listed[c] {
		return
	}
	if d.err = cmp.Or(d.err, d.spent.list(len(at))); d.err == nil {
		d.listed[c] = true
		d.changes = append(d.changes, c)
	}
}

// look counts what is compared, by the length of its text too.
func (d *protoDiffer) look(length int) { d.err = cmp.Or(d.err, d.spent.step(1+length/100)) }

// once puts a comparison off, and leaves out one that was there before: messages can hold each other.
func (d *protoDiffer) once(key string, run func()) {
	if !d.done[key] {
		d.done[key] = true
		d.todo = append(d.todo, run)
	}
}

// message compares two messages, once for each side of the call.
func (d *protoDiffer) message(x, y protoreflect.MessageDescriptor, request bool) {
	if !protospec.InLibrary(x.ParentFile().Path()) {
		d.once(fmt.Sprint(x.FullName(), " ", y.FullName(), " ", request), func() { d.fields(x, y, request) })
	}
}

func (d *protoDiffer) fields(x, y protoreflect.MessageDescriptor, request bool) {
	added, removed, changed := contract.ResponseFieldAdded, contract.ResponseFieldRemoved, contract.ResponseFieldChanged
	if request {
		added, removed, changed = contract.ParamAdded, contract.ParamRemoved, contract.ParamChanged
	}
	was, is := partners(x, y), partners(y, x)
	for i := 0; i < x.Fields().Len() && d.err == nil; i++ {
		before := x.Fields().Get(i)
		at, after := string(before.FullName()), y.Fields().ByName(before.Name())
		if d.look(len(at)); after == nil {
			d.add(removed, at, true)
			continue
		}
		form, now := wireForm(before), wireForm(after)
		d.look(len(form) + len(now))
		if form != now || was[before.Name()] != is[before.Name()] {
			d.add(changed, at, true)
		} else if request && protospec.IsRequired(before) != protospec.IsRequired(after) {
			d.add(changed, at, protospec.IsRequired(after))
		}
		if differs, breaking := d.names(before, after); differs {
			d.add(changed, at, breaking)
		}
		if before.IsMap() && after.IsMap() {
			before, after = before.MapValue(), after.MapValue()
		}
		if p, q := before.Message(), after.Message(); p != nil && q != nil && p.FullName() == q.FullName() {
			d.message(p, q, request)
		}
		if p, q := before.Enum(), after.Enum(); p != nil && q != nil && p.FullName() == q.FullName() {
			d.once(fmt.Sprint(p.FullName(), " ", request), func() { d.enum(p, q, changed) })
		}
	}
	for i := 0; i < y.Fields().Len() && d.err == nil; i++ {
		f := y.Fields().Get(i)
		if d.look(len(f.FullName())); x.Fields().ByName(f.Name()) == nil {
			d.add(added, string(f.FullName()), f.Cardinality() == protoreflect.Required || request && protospec.IsRequired(f))
		}
	}
}

// partners gives each field of a oneof the first name of those that stand in it, of the fields that both versions have. So
// two versions have the same oneofs when it is the same for each field, whatever the names of the oneofs are.
func partners(m, other protoreflect.MessageDescriptor) map[protoreflect.Name]protoreflect.Name {
	out := map[protoreflect.Name]protoreflect.Name{}
	for i := range m.Oneofs().Len() {
		var both []protoreflect.Name
		for j, all := 0, m.Oneofs().Get(i).Fields(); j < all.Len(); j++ {
			if name := all.Get(j).Name(); other.Fields().ByName(name) != nil {
				both = append(both, name)
			}
		}
		if len(both) > 0 {
			first := slices.Min(both)
			for _, name := range both {
				out[name] = first
			}
		}
	}
	return out
}

// enum compares two versions of an enum. Nobody may fail at a new value, but for one of an enum that is closed.
func (d *protoDiffer) enum(x, y protoreflect.EnumDescriptor, changed string) {
	at := string(x.FullName())
	if x.IsClosed() != y.IsClosed() {
		d.add(changed, at, true)
	}
	for i := 0; i < x.Values().Len() && d.err == nil; i++ {
		before := x.Values().Get(i)
		d.look(len(before.FullName()))
		if after := y.Values().ByName(before.Name()); after == nil || after.Number() != before.Number() {
			d.add(changed, at+"."+string(before.Name()), true)
		}
	}
	for i := 0; i < y.Values().Len() && d.err == nil; i++ {
		v := y.Values().Get(i)
		if d.look(len(v.FullName())); x.Values().ByName(v.Name()) == nil {
			d.add(changed, at+"."+string(v.Name()), y.IsClosed())
		}
	}
}

// restRules writes the REST calls of a method, each with all that google.api.http says of it.
func restRules(m protoreflect.MethodDescriptor) []string {
	v, ok := protospec.Option(m, "google.api.http")
	if !ok {
		return nil
	}
	rule := proto.Clone(v.Message().Interface()).ProtoReflect()
	fields, all := rule.Descriptor().Fields(), []protoreflect.Message{rule}
	if more := fields.ByName("additional_bindings"); more != nil {
		for list, i := v.Message().Get(more).List(), 0; i < list.Len(); i++ {
			all = append(all, list.Get(i).Message())
		}
		rule.Clear(more)
	}
	var out []string
	for _, one := range all {
		out = append(out, bytesOf(one))
	}
	return out
}

func bytesOf(m protoreflect.Message) string {
	data, _ := proto.MarshalOptions{Deterministic: true, AllowPartial: true}.Marshal(m.Interface()) // the compiler has checked the texts in it
	return string(data)
}

// wireForm is all that the bytes and the JSON of a field depend on.
func wireForm(f protoreflect.FieldDescriptor) string {
	out := fmt.Sprint(f.Number(), f.Kind(), f.Cardinality(), f.HasPresence(), f.JSONName(), " ", f.Default())
	if one := f.ContainingOneof(); one != nil && !one.IsSynthetic() {
		out += " in a oneof"
	}
	if f.IsMap() {
		return out + " from " + f.MapKey().Kind().String() + " to " + wireForm(f.MapValue())
	}
	if f.Message() != nil {
		out += string(f.Message().FullName())
	}
	if f.Enum() != nil {
		out += string(f.Enum().FullName())
	}
	return out
}

// names compares the names of resources that a field can have. The codec judges them, so an emulator of the older version
// can be wrong when a pattern is gone.
func (d *protoDiffer) names(before, after protoreflect.FieldDescriptor) (differs, breaking bool) {
	x, y := namesOfKinds(before), namesOfKinds(after)
	if !slices.Equal(x, y) {
		return true, true
	}
	for _, kind := range x {
		kind = strings.TrimPrefix(kind, "parent of ")
		was, are := d.a.patterns()[kind], d.b.patterns()[kind]
		d.look(100 * (len(was) + len(are)))
		if !slices.Equal(was, are) {
			differs = true
			breaking = breaking || len(was) == 0 || slices.ContainsFunc(was, func(p string) bool { return !slices.Contains(are, p) }) && len(are) > 0
		}
	}
	return differs, breaking
}

func namesOfKinds(f protoreflect.FieldDescriptor) []string {
	own, parents := protospec.Resources(f)
	for _, kind := range parents {
		own = append(own, "parent of "+kind)
	}
	return own
}

// textOption gives an option that is a text; empty without it.
func textOption(d protoreflect.Descriptor, option protoreflect.FullName) string {
	if v, ok := protospec.Option(d, option); ok {
		return v.String()
	}
	return ""
}
