package protobuf

import (
	"errors"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// An empty message is two bytes on the wire and some hundred in the memory, so the size of a body does not bound what it
// takes to read it. These are about what the library needs for a message, for the entry of a map and for the item of a list.
const (
	messageCost = 450
	entryCost   = 100
	itemCost    = 24

	// maxMemory is the most that the messages of a body can take: about a million of them.
	maxMemory = 512 << 20
)

var errTooMany = errors.New("has more messages or items than the harness reads at once")

// limits has the names of the limits by what a finding says of them.
var limits = map[string]string{errTooLarge.Error(): "too-large", errTooMany.Error(): "too-many-messages"}

// objectsIn counts the objects of a JSON text. A brace in a string begins none.
func objectsIn(data []byte) (n int) {
	inText := false
	for i := 0; i < len(data); i++ {
		switch {
		case data[i] == '"':
			inText = !inText
		case inText && data[i] == '\\':
			i++
		case !inText && data[i] == '{':
			n++
		}
	}
	return n
}

// memoryOf tells about how much of the memory a message will take, without reading it. What is nested deeper than the
// library reads is not followed.
func (c *Codec) memoryOf(d protoreflect.MessageDescriptor, data []byte, depth int) int {
	if depth > maxDepth*(maxAny+1) {
		return 0
	}
	if d.FullName() == anyMessage {
		if kind, inside := c.anyOf(data); kind != nil {
			return messageCost + c.memoryOf(kind, inside, depth+1)
		}
		return messageCost
	}
	cost := messageCost
	eachField(data, func(number protowire.Number, kind protowire.Type, value []byte) {
		f := d.Fields().ByNumber(number)
		if f == nil {
			return
		}
		var inside []byte
		if kind == protowire.BytesType {
			inside, _ = protowire.ConsumeBytes(value)
		}
		switch {
		case f.IsMap():
			cost += entryCost
			if in := f.MapValue().Message(); in != nil {
				cost += messageCost
				eachField(inside, func(number protowire.Number, kind protowire.Type, value []byte) {
					if number == f.MapValue().Number() && kind == protowire.BytesType {
						message, _ := protowire.ConsumeBytes(value)
						cost += c.memoryOf(in, message, depth+1) - messageCost
					}
				})
			}
			return
		case f.IsList():
			cost += itemCost * itemsOf(f, kind, inside)
		}
		if f.Message() != nil && kind == protowire.BytesType {
			cost += c.memoryOf(f.Message(), inside, depth+1)
		}
	})
	return cost
}

// itemsOf counts what one field on the wire adds to a list: numbers can be packed into one.
func itemsOf(f protoreflect.FieldDescriptor, kind protowire.Type, inside []byte) int {
	if kind != protowire.BytesType {
		return 1
	}
	switch wireType(f.Kind()) {
	case protowire.Fixed32Type:
		return len(inside) / 4
	case protowire.Fixed64Type:
		return len(inside) / 8
	case protowire.VarintType:
		n := 0
		for _, b := range inside {
			if b < 0x80 { // the last byte of one
				n++
			}
		}
		return n
	}
	return 1
}
