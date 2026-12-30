package protobuf

import (
	"os"
	"slices"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/protospec"
)

const getOrder = "order.v1.Orders/Get"

const orderText = `syntax = "proto3";
package order.v1;
import "google/api/field_behavior.proto";
import "google/protobuf/any.proto";
service Orders { rpc Get(Order) returns (Order); }
message Order {
  bool sure = 1 [(google.api.field_behavior) = REQUIRED];
  double count = 2 [(google.api.field_behavior) = REQUIRED];
  Kind kind = 3 [(google.api.field_behavior) = REQUIRED];
  string text = 4 [(google.api.field_behavior) = REQUIRED];
  bytes raw = 5 [(google.api.field_behavior) = REQUIRED];
  repeated int32 list = 6 [(google.api.field_behavior) = REQUIRED];
  map<string, int32> counts = 7 [(google.api.field_behavior) = REQUIRED];
  Item item = 8 [(google.api.field_behavior) = REQUIRED];
  optional bool maybe = 9 [(google.api.field_behavior) = REQUIRED];
  repeated Item items = 10;
  map<int64, Item> named = 11;
  google.protobuf.Any extra = 12;
  map<string, sfixed32> small = 13;
  map<string, double> wide = 14;
}
enum Kind { FULL = 0; HEADERS = 1; }
message Item { fixed32 size = 1 [(google.api.field_behavior) = REQUIRED]; map<string, Item> inner = 2; }
`

func orderCodec(t *testing.T) (*Codec, protoreflect.MessageDescriptor) {
	t.Helper()
	const behavior = "google/api/field_behavior.proto"
	data, err := os.ReadFile("../../internal/refgrpc/proto/" + behavior)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := protospec.Compile([]protospec.File{{Path: "order/v1/order.proto", Text: orderText}, {Path: behavior, Text: string(data)}})
	if err != nil {
		t.Fatal(err)
	}
	c := &Codec{files: spec.Files, types: types{spec.Types}, operations: map[string]*operation{getOrder: {method: spec.Method(getOrder)}}}
	return c, c.message("order.v1.Order")
}

// protobuf does not send a number, a truth or a value of an enum that is 0, so nobody can say that a client forgot it. An
// empty text, list or message is no value that a method which needs one could work with.
func TestRequired(t *testing.T) {
	c, d := orderCodec(t)
	const full = `"text": "a", "raw": "YQ", "list": [0], "counts": {"a": 0}, "item": {"size": 1}, "maybe": false`
	for name, tc := range map[string]struct {
		text       string
		want, open []string
	}{
		"all with a value":     {`{` + full + `, "sure": true, "count": 1, "kind": "HEADERS"}`, nil, nil},
		"what 0 can stand for": {`{` + full + `}`, nil, []string{"/count", "/kind", "/sure"}},
		"nothing":              {`{}`, []string{"/text", "/raw", "/list", "/counts", "/item", "/maybe"}, []string{"/count", "/kind", "/sure"}},
		"further down":         {`{` + full + `, "sure": true, "count": 1, "kind": "HEADERS", "items": [{"size": 1}, {}], "named": {"7": {}}}`, nil, []string{"/items/size", "/named/*/size"}},
	} {
		v, _ := parsed([]byte(tc.text))
		m, broken := c.encode(d, v)
		if broken != nil {
			t.Fatalf("%s: %+v", name, broken)
		}
		var want []string
		for _, at := range tc.want {
			want = append(want, contract.ReqBodyInvalid+" "+at+": required")
		}
		f := &findings{}
		c.checkMessages(f, []protoreflect.Message{m}, false, d)
		same(t, name, f.list, want...)
		if got := c.unsure(m, d); !slices.Equal(got, tc.open) || !slices.Equal(c.Unsure(getOrder, call(getOrder, message(t, c, getOrder, false, tc.text))), got) {
			t.Errorf("%s: nobody can tell of %q, want %q", name, got, tc.open)
		}
	}
}

func TestUnsureOfNothing(t *testing.T) {
	c, _ := orderCodec(t)
	if got := c.Unsure("a.B/C", call("a.B/C", nil)); got != nil {
		t.Errorf("an operation of nobody: %q", got)
	}
	if got := c.Unsure(getOrder, call(getOrder, []byte{0xff})); got != nil {
		t.Errorf("a request that nobody can read: %q", got)
	}
}

// The library drops what does not belong into an entry of a map, so only the bytes show it.
func TestEntriesOfAMap(t *testing.T) {
	c, d := orderCodec(t)
	text := func(field protowire.Number, s string) []byte { return inside(field, []byte(s)) }
	join := func(parts ...[]byte) []byte { return slices.Concat(parts...) }
	fixed := protowire.AppendFixed32(protowire.AppendTag(nil, 1, protowire.Fixed32Type), 1)
	for name, tc := range map[string]struct {
		data []byte
		want []string
	}{
		"right ones":                   {join(inside(7, join(text(1, "a"), number(2, 5))), inside(7, nil), inside(11, join(number(1, 5), inside(2, fixed)))), nil},
		"of one size":                  {join(inside(13, join(text(1, "a"), protowire.AppendFixed32(protowire.AppendTag(nil, 2, protowire.Fixed32Type), 1))), inside(14, join(text(1, "a"), protowire.AppendFixed64(protowire.AppendTag(nil, 2, protowire.Fixed64Type), 1)))), nil},
		"a value of another type":      {inside(7, join(text(1, "a"), text(2, marker))), []string{"res.body-invalid /counts/*: is not written as a int32"}},
		"a key of another type":        {inside(7, join(number(1, 5), number(2, 5))), []string{"res.body-invalid /counts/*: has a key that is not written as a string"}},
		"a number for a message":       {inside(11, join(number(1, 5), number(2, 5))), []string{"res.body-invalid /named/*: is not written as a message"}},
		"a third field":                {inside(7, join(text(1, "a"), number(2, 5), number(3, 5))), []string{"res.field-undeclared /counts/*/#3: an entry of a map has no field 3"}},
		"in the message of an entry":   {inside(11, inside(2, inside(2, join(number(1, 5), inside(2, nil))))), []string{"res.body-invalid /named/*/inner/*: has a key that is not written as a string"}},
		"in the second item of a list": {join(inside(10, nil), inside(10, inside(2, number(3, 1)))), []string{"res.field-undeclared /items/1/inner/*/#3: an entry of a map has no field 3"}},
		"in a message of any type":     {inside(12, join(text(1, "a/order.v1.Order"), inside(2, inside(7, number(1, 5))))), []string{"res.body-invalid /extra/counts/*: has a key that is not written as a string"}},
		"in one of a type of nobody":   {inside(12, join(text(1, "a/b.C"), inside(2, inside(7, number(1, 5))))), nil},
		"twice the same":               {join(inside(7, number(3, 1)), inside(7, number(3, 2))), []string{"res.field-undeclared /counts/*/#3: an entry of a map has no field 3"}},
	} {
		f := &findings{}
		c.checkEntries(f, d, [][]byte{tc.data}, false, false)
		same(t, name, f.list, tc.want...)
	}
	f := &findings{}
	c.checkEntries(f, d, [][]byte{nil, inside(7, number(3, 1))}, true, true)
	same(t, "in a stream", f.list, "req.body-field-undeclared /1/counts/*/#3: an entry of a map has no field 3")
}
