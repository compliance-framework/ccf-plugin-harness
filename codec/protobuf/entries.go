package protobuf

import (
	"fmt"
	"strconv"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// checkEntries looks into the maps of messages as they were sent. The library drops what does not belong into an entry, a
// value of another type for example, and gives the default value in its place, so the messages that it read do not show it.
// They have to be ones that it could read.
func (c *Codec) checkEntries(f *findings, d protoreflect.MessageDescriptor, messages [][]byte, stream, request bool) {
	w := &walk{found: f, c: c, invalid: contract.ResBodyInvalid, undeclared: contract.ResFieldUndeclared}
	if request {
		w.invalid, w.undeclared = contract.ReqBodyInvalid, contract.ReqBodyFieldUndeclared
	}
	for i, data := range messages {
		at := ""
		if stream {
			at = "/" + strconv.Itoa(i)
		}
		w.entries(d, data, at)
	}
}

func (w *walk) entries(d protoreflect.MessageDescriptor, data []byte, at string) {
	if d.FullName() == anyMessage {
		if kind, inside := w.c.anyOf(data); kind != nil {
			w.entries(kind, inside, at)
		}
		return
	}
	items := map[protoreflect.FieldNumber]int{}
	eachField(data, func(number protowire.Number, kind protowire.Type, value []byte) {
		f := d.Fields().ByNumber(number)
		if f == nil || f.Message() == nil || kind != protowire.BytesType {
			return // walk.unknown finds what is wrong with it
		}
		there := at + "/" + f.JSONName()
		switch inside, _ := protowire.ConsumeBytes(value); {
		case f.IsMap():
			w.entry(f, inside, there+"/*")
		case f.IsList():
			w.entries(f.Message(), inside, there+"/"+strconv.Itoa(items[number]))
			items[number]++
		default:
			w.entries(f.Message(), inside, there)
		}
	})
}

// anyOf reads a google.protobuf.Any without a copy of what is in it. The type is nil for one that nobody knows.
func (c *Codec) anyOf(data []byte) (kind protoreflect.MessageDescriptor, inside []byte) {
	url := ""
	eachField(data, func(number protowire.Number, wire protowire.Type, value []byte) {
		if wire != protowire.BytesType {
			return
		}
		switch text, _ := protowire.ConsumeBytes(value); number {
		case 1:
			url = string(text)
		case 2:
			inside = text
		}
	})
	if known, err := c.types.FindMessageByURL(url); err == nil {
		kind = known.Descriptor()
	}
	return kind, inside
}

func (w *walk) entry(f protoreflect.FieldDescriptor, data []byte, at string) {
	eachField(data, func(number protowire.Number, kind protowire.Type, value []byte) {
		switch key, v := f.MapKey(), f.MapValue(); {
		case number > v.Number():
			w.add(w.undeclared, fmt.Sprintf("%s/#%d", at, number), fmt.Sprintf("an entry of a map has no field %d", number))
		case number == key.Number() && kind != wireType(key.Kind()):
			w.add(w.invalid, at, "has a key that is not written as a "+typeOf(key))
		case number == v.Number() && kind != wireType(v.Kind()):
			w.add(w.invalid, at, "is not written as a "+typeOf(v))
		case number == v.Number() && v.Message() != nil:
			inside, _ := protowire.ConsumeBytes(value)
			w.entries(v.Message(), inside, at)
		}
	})
}

// eachField goes over the fields of a message in the order in which they were sent.
func eachField(data []byte, visit func(protowire.Number, protowire.Type, []byte)) {
	for len(data) > 0 {
		number, kind, tag := protowire.ConsumeTag(data)
		if tag < 0 {
			return
		}
		size := protowire.ConsumeFieldValue(number, kind, data[tag:])
		if size < 0 {
			return
		}
		visit(number, kind, data[tag:tag+size])
		data = data[tag+size:]
	}
}

func wireType(kind protoreflect.Kind) protowire.Type {
	switch kind {
	case protoreflect.StringKind, protoreflect.BytesKind, protoreflect.MessageKind:
		return protowire.BytesType
	case protoreflect.Fixed32Kind, protoreflect.Sfixed32Kind, protoreflect.FloatKind:
		return protowire.Fixed32Type
	case protoreflect.Fixed64Kind, protoreflect.Sfixed64Kind, protoreflect.DoubleKind:
		return protowire.Fixed64Type
	}
	return protowire.VarintType
}
