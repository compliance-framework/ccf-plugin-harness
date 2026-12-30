package protobuf

import (
	"maps"
	"net/http"
	"slices"
	"strings"

	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/internal/grpcwire"
)

// tally is what the messages of an answer say of the fields that they can have. A place has the JSON names of the fields.
// The items of a list have one place together, and so have the values of a map, behind a * for the key.
type tally struct{ seen, missed, unset, set map[string]bool }

// tell reads a good answer; nil for one that is none, or that cannot be read.
func (c *Codec) tell(id string, resp *codec.Response) *tally {
	op := c.operations[id]
	if op == nil || resp.Status != http.StatusOK || op.method.Output().Fields().Len() == 0 {
		return nil
	}
	messages, ok := c.good(op, resp)
	if !ok {
		return nil
	}
	t := &tally{map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}}
	if len(messages) == 0 {
		t.missed["/*"] = true
	}
	for _, m := range messages {
		t.message(m, "")
	}
	delete(t.unset, op.paging.Next) // the last page has none
	return t
}

// good reads the messages of a good answer, whichever way it came.
func (c *Codec) good(op *operation, resp *codec.Response) (messages []*dynamicpb.Message, ok bool) {
	if !grpcwire.IsCall(resp.Header.Get("Content-Type")) {
		value, isJSON := parsed(resp.Body)
		if !isJSON || noREST(op.method) != nil {
			return nil, false
		}
		m, broken := c.encode(op.method.Output(), value)
		return []*dynamicpb.Message{m}, broken == nil
	}
	if code, ok := codeOf(resp); !ok || code != grpcwire.OK {
		return nil, false
	}
	messages, err := c.readMessages(op.method.Output(), resp.Header, resp.Body, maxAnswer)
	return messages, err == nil
}

func (t *tally) message(m protoreflect.Message, at string) {
	t.seen[at+"/*"] = true
	d := m.Descriptor()
	for i := range d.Fields().Len() {
		f := d.Fields().Get(i)
		place, there := at+"/"+f.JSONName(), m.Has(f)
		if !there && (f.HasPresence() || isUnspecified(f)) {
			if one := f.ContainingOneof(); one == nil || one.IsSynthetic() || m.WhichOneof(one) == nil { // or else another one is there
				t.missed[place] = true
			}
			continue
		}
		t.seen[place] = true
		switch hasFields := below(f) != nil; {
		case hasFields && f.IsMap(): // a key is data, so a * stands for it
			if !there {
				t.missed[place+"/*"] = true
			}
			m.Get(f).Map().Range(func(_ protoreflect.MapKey, v protoreflect.Value) bool {
				t.seen[place+"/*"] = true
				t.message(v.Message(), place+"/*")
				return true
			})
		case hasFields && f.IsList():
			if !there {
				t.missed[place+"/*"] = true
			}
			for list, i := m.Get(f).List(), 0; i < list.Len(); i++ {
				t.message(list.Get(i).Message(), place)
			}
		case hasFields:
			t.message(m.Get(f).Message(), place)
		case f.HasPresence() || isUnspecified(f):
		case there:
			t.set[place] = true
		default:
			t.unset[place] = true
		}
	}
}

// below is the message whose fields the specification has for a field, or for the items or the values of one; nil for none.
func below(f protoreflect.FieldDescriptor) protoreflect.MessageDescriptor {
	if f.IsMap() {
		f = f.MapValue()
	}
	if d := f.Message(); d != nil && !ownJSON(d) {
		return d
	}
	return nil
}

// isUnspecified tells whether a field is an enum without presence whose 0 says that nothing was said, as is the convention.
// The 0 of another enum is a value like any.
func isUnspecified(f protoreflect.FieldDescriptor) bool {
	if f.HasPresence() || f.IsList() || f.Enum() == nil {
		return false
	}
	zero := f.Enum().Values().ByNumber(0)
	return zero != nil && strings.HasSuffix(string(zero.Name()), "UNSPECIFIED")
}

// Fields implements codec.Teller. An enum that is unspecified is lacking. Of the fields of a oneof there can be only one, so the others are not lacking beside it.
func (c *Codec) Fields(id string, resp *codec.Response) (has, lacks []string) {
	t := c.tell(id, resp)
	if t == nil {
		return nil, nil
	}
	return slices.Sorted(maps.Keys(t.seen)), without(t.missed, t.seen)
}

// Defaults implements codec.Defaulter. A list of messages that is empty is not named here, because Fields says so, and
// neither is the way to the next page.
func (c *Codec) Defaults(id string, resp *codec.Response) (unset, set []string) {
	t := c.tell(id, resp)
	if t == nil {
		return nil, nil
	}
	return without(t.unset, t.set), slices.Sorted(maps.Keys(t.set))
}

func without(from, those map[string]bool) []string {
	return slices.DeleteFunc(slices.Sorted(maps.Keys(from)), func(at string) bool { return those[at] })
}

// Names implements codec.Namer, for the view.
func (c *Codec) Names(id string, status int) map[string]bool {
	out, op := map[string]bool{}, c.operations[id]
	seen := map[protoreflect.FullName]bool{}
	var add func(d protoreflect.MessageDescriptor)
	add = func(d protoreflect.MessageDescriptor) {
		if d.FullName() == anyMessage {
			out["@type"] = true
		}
		if seen[d.FullName()] || ownJSON(d) {
			return
		}
		seen[d.FullName()] = true
		for i := range d.Fields().Len() {
			f := d.Fields().Get(i)
			out[f.JSONName()] = true
			if f.IsMap() {
				f = f.MapValue() // the names in it are data
			}
			if f.Message() != nil {
				add(f.Message())
			}
		}
	}
	switch {
	case op == nil:
	case status == 0:
		add(op.method.Input())
	case status < 400:
		add(op.method.Output())
	default:
		for _, name := range []string{"error", "code", "message", "status", "details", "@type"} {
			out[name] = true
		}
		details.RangeMessages(func(m protoreflect.MessageType) bool {
			add(m.Descriptor())
			return true
		})
	}
	return out
}

// isOpen tells whether no specification says what stands in a field.
func isOpen(f protoreflect.FieldDescriptor) bool {
	if f.IsMap() {
		return below(f) == nil
	}
	return f.Message() != nil && slices.Contains([]protoreflect.FullName{anyMessage, "google.protobuf.Struct", "google.protobuf.Value", "google.protobuf.ListValue"}, f.Message().FullName())
}

// maxPlaces is how many messages of one level are looked at. A specification has far fewer.
const maxPlaces = 10_000

// Places finds the fields that a good answer of an operation can have and whose path ends with these names: those nearest
// to the top. A plugin writes a field by either of its names, so both count. Where no specification says what stands in a
// field, such as a Struct or a map of texts, the place is that of the field. In a map of messages any name can be the key,
// and a * stands for it; a plugin that takes the values alone has none.
func (c *Codec) Places(id string, names []string) []string {
	op := c.operations[id]
	if op == nil || len(names) == 0 || len(names) > 60 {
		return nil
	}
	type place struct {
		at    string
		named uint64 // bit n is set when the path so far ends with the first n of the names
		in    protoreflect.MessageDescriptor
	}
	type state struct {
		named uint64
		in    protoreflect.FullName
	}
	last := uint64(1) << len(names)
	level, seen := []place{{in: op.method.Output()}}, map[state]bool{}
	for len(level) > 0 && len(level) <= maxPlaces {
		var next []place
		found := map[string]bool{}
		for _, p := range level { // what was looked at with as much of the path has nothing nearer in it: a message can hold itself
			seen[state{p.named, p.in.FullName()}] = true
		}
		for _, p := range level {
			for i := range p.in.Fields().Len() {
				f := p.in.Fields().Get(i)
				here := place{at: p.at + "/" + f.JSONName(), in: below(f)}
				for n, name := range names {
					if (p.named|1)&(1<<n) != 0 && (name == f.JSONName() || name == string(f.Name())) {
						here.named |= 1 << (n + 1)
					}
				}
				if here.named&last != 0 || here.named != 0 && isOpen(f) {
					found[here.at] = true
				}
				if here.in == nil {
					continue
				}
				if f.IsMap() {
					here.at += "/*"
					if withKey := here.named << 1; withKey&last != 0 && fieldOf(here.in, names[len(names)-1]) == nil {
						found[here.at] = true
					} else {
						here.named |= withKey
					}
				}
				if !seen[state{here.named, here.in.FullName()}] {
					next = append(next, here)
				}
			}
		}
		if len(found) > 0 {
			return slices.Sorted(maps.Keys(found))
		}
		level = next
	}
	return nil
}
