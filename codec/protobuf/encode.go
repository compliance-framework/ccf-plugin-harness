package protobuf

import (
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"strings"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/oas"
	"github.com/compliance-framework/ccf-plugin-harness/internal/said"
)

// misfit is a value that a message cannot hold. At is a JSON pointer and Rule holds no value. The names in At can be data.
type misfit struct {
	At, Rule   string
	Undeclared bool // the message has no such field

	shown string // At with the names marked that nothing declares
}

func (m misfit) finding() codec.Finding {
	f := codec.Finding{Kind: contract.ResBodyInvalid, At: m.At, Rule: m.Rule}
	if m.Undeclared {
		f.Kind = contract.ResFieldUndeclared
	}
	if f.At == "" {
		f.At = "body"
	}
	return f
}

// place is where a value stands.
type place struct {
	at, shown string
	depth     int
}

func (p place) field(name string) place {
	return place{p.at + "/" + oas.Escape(name), p.shown + "/" + oas.Escape(name), p.depth + 1}
}

// key is a name that nothing declares: a field that there is not, or the key of a map.
func (p place) key(name string) place {
	return place{p.at + "/" + oas.Escape(name), p.shown + "/" + said.Name(oas.Escape(name)), p.depth + 1}
}

func (p place) misfit(rule string) misfit { return misfit{At: p.at, shown: p.shown, Rule: rule} }

// message finds a message that the subset has by its full name; nil when it has none.
func (c *Codec) message(name string) protoreflect.MessageDescriptor {
	d, err := c.files.FindDescriptorByName(protoreflect.FullName(name))
	if m, ok := d.(protoreflect.MessageDescriptor); err == nil && ok {
		return m
	}
	return nil
}

// encode makes a message of a JSON value that somebody sent, or lists all that does not fit.
func (c *Codec) encode(d protoreflect.MessageDescriptor, value any) (*dynamicpb.Message, []misfit) {
	return c.encodeUpTo(maxMemory/messageCost, d, value)
}

// encodeUpTo does so for a value with no more than so many objects, each of which can become a message.
func (c *Codec) encodeUpTo(most int, d protoreflect.MessageDescriptor, value any) (*dynamicpb.Message, []misfit) {
	data, err := json.Marshal(value)
	if err != nil {
		return nil, []misfit{place{}.misfit("cannot be written as JSON")}
	}
	if objectsIn(data) > most {
		return nil, []misfit{place{}.misfit(errTooMany.Error())}
	}
	m := dynamicpb.NewMessage(d)
	if c.fits(m, data) {
		return m, nil
	}
	plain, _ := written(data)
	s := &search{Codec: c, left: 2<<20 + 8*len(data)}
	out := s.misfits(d, plain, place{})
	if s.isOver(out) {
		out = append(out[:min(len(out), maxFindings)], place{}.misfit("has more than what is told here that does not fit"))
	}
	if out == nil { // such as two fields of which there can be one
		out = []misfit{place{}.misfit("does not fit " + string(d.FullName()))}
	}
	return nil, out
}

func (c *Codec) fits(m *dynamicpb.Message, data []byte) bool {
	options := protojson.UnmarshalOptions{Resolver: c.types, AllowPartial: true, RecursionLimit: maxDepth}
	if options.Unmarshal(data, m) == nil {
		return true
	}
	value, _ := written(data)
	paths := readMasks(m.Descriptor(), value)
	proto.Reset(m)
	if len(paths) == 0 || options.Unmarshal(compact(value), m) != nil {
		return false
	}
	putPaths(m, paths)
	return true
}

// search looks for what does not fit by trying the parts of a message one by one. It ends when it has found enough, or has
// tried so much that it would cost many times what the message does.
type search struct {
	*Codec
	left int // bytes that it can still try
}

func (s *search) isOver(out []misfit) bool { return s.left < 0 || len(out) >= maxFindings }

func (s *search) fits(d protoreflect.MessageDescriptor, value any) bool {
	data := compact(value)
	if s.left -= len(data) + 100; s.left < 0 { // a message costs something too
		return true
	}
	return s.Codec.fits(dynamicpb.NewMessage(d), data)
}

func (s *search) misfits(d protoreflect.MessageDescriptor, value any, at place) []misfit {
	if at.depth > maxDepth {
		return []misfit{at.misfit("stands in too many others")}
	}
	object, isObject := value.(map[string]any)
	if ownJSON(d) || !isObject {
		if s.fits(d, value) {
			return nil
		}
		return []misfit{at.misfit("is no " + string(d.FullName()))}
	}
	var out []misfit
	for _, name := range slices.Sorted(maps.Keys(object)) {
		if s.isOver(out) {
			break
		}
		f := fieldOf(d, name)
		if f == nil {
			one := at.key(name).misfit("is not declared by " + string(d.FullName()))
			one.Undeclared = true
			out = append(out, one)
			continue
		}
		v, there := object[name], at.field(name)
		alone := func(v any) bool { return s.fits(d, map[string]any{name: v}) }
		inside := func(f protoreflect.FieldDescriptor, v any, at place, wrap func(any) any) {
			if f.Message() != nil {
				out = append(out, s.misfits(f.Message(), v, at)...)
			} else if !alone(wrap(v)) {
				out = append(out, at.misfit("is no "+typeOf(f)))
			}
		}
		if alone(v) {
			continue
		}
		list, isList := v.([]any)
		entries, isMap := v.(map[string]any)
		switch {
		case f.IsMap() && isMap:
			for _, key := range slices.Sorted(maps.Keys(entries)) {
				if s.isOver(out) {
					break
				}
				if !alone(map[string]any{key: nil}) && !alone(map[string]any{key: zero(f.MapValue())}) {
					out = append(out, there.key(key).misfit("is not named by a "+typeOf(f.MapKey())))
					continue
				}
				inside(f.MapValue(), entries[key], there.key(key), func(v any) any { return map[string]any{key: v} })
			}
		case f.IsList() && isList:
			for i, item := range list {
				if s.isOver(out) {
					break
				}
				inside(f, item, there.field(strconv.Itoa(i)), func(v any) any { return []any{v} })
			}
		case f.IsMap():
			out = append(out, there.misfit("is no object"))
		case f.IsList():
			out = append(out, there.misfit("is no list"))
		default:
			inside(f, v, there, func(v any) any { return v })
		}
	}
	return out
}

// zero is a value that a field can have.
func zero(f protoreflect.FieldDescriptor) any {
	switch f.Kind() {
	case protoreflect.StringKind, protoreflect.BytesKind:
		return ""
	case protoreflect.BoolKind:
		return false
	case protoreflect.MessageKind, protoreflect.GroupKind:
		return map[string]any{}
	}
	return 0
}

func typeOf(f protoreflect.FieldDescriptor) string {
	if f.Enum() != nil {
		return "value of " + string(f.Enum().FullName())
	}
	return f.Kind().String()
}

// ownJSON tells whether a message has a form of its own in JSON, such as a text for a time.
func ownJSON(d protoreflect.MessageDescriptor) bool {
	if d.ParentFile().Package() != "google.protobuf" {
		return false
	}
	switch name := string(d.Name()); name {
	case "Any", "Timestamp", "Duration", "FieldMask", "Struct", "Value", "ListValue":
		return true
	default:
		return strings.HasSuffix(name, "Value")
	}
}
