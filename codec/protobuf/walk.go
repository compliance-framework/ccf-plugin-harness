package protobuf

import (
	"fmt"
	"maps"
	"math"
	"slices"
	"strconv"
	"unicode/utf8"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/protospec"
)

const fieldMask = "google.protobuf.FieldMask"

// walk looks for what a message has that its specification does not allow, on every level. A place has the JSON names of
// the fields. The key of a map is data, so a * stands for it.
type walk struct {
	found               *findings
	c                   *Codec
	invalid, undeclared string                         // the kinds of the findings
	answer              protoreflect.MessageDescriptor // of the operation, in a request; else nil
	partial             bool                           // an update with a mask, so what is required can be missing further down
	open                map[string]bool                // what is required and has its default value, where nothing tells whether it was sent
}

func (w *walk) add(kind, at, rule string) {
	w.found.add(kind, at, rule)
}

func (w *walk) message(m protoreflect.Message, at string) {
	d := m.Descriptor()
	w.unknown(m, at)
	if d.FullName() == anyMessage {
		w.any(m, at)
		return
	}
	if !hasForm(m) {
		w.add(w.invalid, at, noForm)
		return
	}
	for i := range d.Fields().Len() {
		f := d.Fields().Get(i)
		if !m.Has(f) {
			there := at + "/" + f.JSONName()
			switch required := w.answer != nil && protospec.IsRequired(f) && (at == "" || !w.partial); {
			case required && isHidden(f):
				w.open[there] = true
			case required:
				w.add(w.invalid, there, "required")
			}
			continue
		}
		there, v := at+"/"+f.JSONName(), m.Get(f)
		switch {
		case f.IsMap():
			v.Map().Range(func(key protoreflect.MapKey, v protoreflect.Value) bool {
				if text, ok := key.Interface().(string); ok && !utf8.ValidString(text) {
					w.add(w.invalid, there+"/*", noForm)
				}
				w.value(f.MapValue(), v, there+"/*")
				return true
			})
		case f.IsList():
			for i := range v.List().Len() {
				w.value(f, v.List().Get(i), there+"/"+strconv.Itoa(i))
			}
		case f.Message() != nil && f.Message().FullName() == fieldMask && w.answer != nil:
			w.message(v.Message(), there)
			w.mask(d, v.Message(), there)
		default:
			w.value(f, v, there)
		}
	}
}

const noForm = "has a value that has no form in JSON"

// hasForm tells whether JSON can have a value of the types that have a form of their own there. A mask of any kind can be
// shown, and walk.any looks into what has its type beside it.
func hasForm(m protoreflect.Message) bool {
	d := m.Descriptor()
	if d.ParentFile().Package() != "google.protobuf" {
		return true
	}
	number := func(name protoreflect.Name) int64 { return m.Get(d.Fields().ByName(name)).Int() }
	switch d.Name() {
	case "Timestamp": // from the year 1 to 9999
		seconds, nanos := number("seconds"), number("nanos")
		return seconds >= -62135596800 && seconds <= 253402300799 && nanos >= 0 && nanos <= 999999999
	case "Duration": // 10,000 years, and both parts with one sign
		seconds, nanos := number("seconds"), number("nanos")
		return seconds >= -315576000000 && seconds <= 315576000000 && nanos >= -999999999 && nanos <= 999999999 && (seconds >= 0 || nanos <= 0) && (seconds <= 0 || nanos >= 0)
	case "Value":
		is := m.WhichOneof(d.Oneofs().ByName("kind"))
		if is != nil && is.Kind() == protoreflect.DoubleKind {
			return !math.IsNaN(m.Get(is).Float()) && !math.IsInf(m.Get(is).Float(), 0)
		}
		return is != nil
	}
	return true
}

// isHidden tells whether a message says nothing of a field that has its default value, although that is a value like any
// other: a number, a truth or a value of an enum. An empty text or list is hidden too, and nothing that somebody needs.
func isHidden(f protoreflect.FieldDescriptor) bool {
	return !f.HasPresence() && !f.IsList() && !f.IsMap() && f.Kind() != protoreflect.StringKind && f.Kind() != protoreflect.BytesKind
}

// unsure lists the fields of a request that are required and have their default value, so that nobody can tell whether the
// client sent them. The items of a list have one place together.
func (c *Codec) unsure(m protoreflect.Message, answer protoreflect.MessageDescriptor) []string {
	w := c.walkOf(&findings{}, m, answer)
	w.message(m, "")
	out := map[string]bool{}
	for at := range w.open {
		for listIndex.MatchString(at) {
			at = listIndex.ReplaceAllString(at, "$1")
		}
		out[at] = true
	}
	return slices.Sorted(maps.Keys(out))
}

// Unsure implements codec.Doubter.
func (c *Codec) Unsure(id string, req *codec.Request) []string {
	op := c.operations[id]
	if op == nil {
		return nil
	}
	m := c.request(op, req)
	if m == nil {
		return nil
	}
	return c.unsure(m, op.method.Output())
}

func (w *walk) value(f protoreflect.FieldDescriptor, v protoreflect.Value, at string) {
	switch f.Kind() {
	case protoreflect.MessageKind, protoreflect.GroupKind:
		w.message(v.Message(), at)
	case protoreflect.EnumKind:
		if f.Enum().Values().ByNumber(v.Enum()) == nil {
			w.add(w.invalid, at, "enum")
		}
	case protoreflect.StringKind:
		switch name := v.String(); {
		case !utf8.ValidString(name): // the library looks at the texts of proto3 alone
			w.add(w.invalid, at, noForm)
		case name != "" && w.c.resources.wrongName(f, name):
			w.add(w.invalid, at, "resource name")
		}
	}
}

// unknown finds the fields that the message does not have. The library keeps a field that has another type on the wire
// with them.
func (w *walk) unknown(m protoreflect.Message, at string) {
	d := m.Descriptor()
	for rest := m.GetUnknown(); len(rest) > 0; {
		number, _, n := protowire.ConsumeField(rest)
		if n <= 0 {
			return
		}
		if f := d.Fields().ByNumber(number); f != nil {
			w.add(w.invalid, at+"/"+f.JSONName(), "is not written as a "+typeOf(f))
		} else {
			w.add(w.undeclared, fmt.Sprintf("%s/#%d", at, number), fmt.Sprintf("%s has no field %d", d.FullName(), number))
		}
		rest = rest[n:]
	}
}

func (w *walk) any(m protoreflect.Message, at string) {
	inside, err := w.c.open(m)
	if err != nil {
		w.add(w.invalid, at, err.Error())
	}
	if inside != nil {
		w.message(inside, at)
	}
}

func (w *walk) mask(d protoreflect.MessageDescriptor, mask protoreflect.Message, at string) {
	targets := masked(d, w.answer)
	paths := mask.Get(mask.Descriptor().Fields().ByName("paths")).List()
	for i := range paths.Len() {
		fits := func(d protoreflect.MessageDescriptor) bool { return hasPath(d, paths.Get(i).String()) }
		if len(targets) > 0 && !slices.ContainsFunc(targets, fits) {
			w.add(w.invalid, at, "field mask")
		}
	}
}

func (c *Codec) walkOf(f *findings, m protoreflect.Message, answer protoreflect.MessageDescriptor) *walk {
	w := &walk{found: f, c: c, invalid: contract.ResBodyInvalid, undeclared: contract.ResFieldUndeclared, answer: answer, open: map[string]bool{}}
	if answer != nil {
		w.invalid, w.undeclared = contract.ReqBodyInvalid, contract.ReqBodyFieldUndeclared
		update := m.Descriptor().Fields().ByName("update_mask")
		w.partial = update != nil && m.Has(update)
	}
	return w
}

// checkMessages judges the messages of a request, or of an answer when answer is nil. A value that has no form in JSON, such
// as a time in the year 20000, is found too, because nobody could read the view.
func (c *Codec) checkMessages(f *findings, messages []protoreflect.Message, stream bool, answer protoreflect.MessageDescriptor) {
	for i, m := range messages {
		w := c.walkOf(f, m, answer)
		at := ""
		if stream {
			at = "/" + strconv.Itoa(i)
		}
		w.message(m, at)
	}
}
