package protobuf

import (
	"math"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/compliance-framework/ccf-plugin-harness/internal/protospec"
)

// What has no form in JSON is told as the library itself has it, at the edges of each type too.
func TestHasForm(t *testing.T) {
	spec, err := protospec.Compile([]protospec.File{{Path: "a.proto", Text: `syntax = "proto2"; package a;
import "google/protobuf/duration.proto"; import "google/protobuf/struct.proto"; import "google/protobuf/timestamp.proto";
message M { optional google.protobuf.Timestamp at = 1; optional google.protobuf.Duration long = 2; optional google.protobuf.Value value = 3; }
message Text { map<string, string> by = 1; optional string plain = 2; }`}})
	if err != nil {
		t.Fatal(err)
	}
	c := &Codec{files: spec.Files, types: types{spec.Types}}
	set := func(field string, message []byte) {
		m := dynamicpb.NewMessage(c.message("a.M"))
		f := m.Descriptor().Fields().ByName(protoreflect.Name(field))
		if err := proto.Unmarshal(inside(f.Number(), message), m); err != nil {
			t.Fatal(err)
		}
		_, err := protojson.Marshal(m)
		if got := hasForm(m.Get(f).Message()); got != (err == nil) {
			t.Errorf("%s of %v: %v, and the library says %v", field, m, got, err)
		}
	}
	edges := []int64{-315576000001, -315576000000, -62135596801, -62135596800, -1, 0, 1, 253402300799, 253402300800, 315576000000, 315576000001}
	for _, seconds := range edges {
		for _, nanos := range []int64{-1000000000, -999999999, -1, 0, 1, 999999999, 1000000000} {
			both := append(number(1, uint64(seconds)), number(2, uint64(nanos))...) //nolint:gosec // as protobuf writes it
			set("at", both)
			set("long", both)
		}
	}
	for _, v := range []float64{0, 1.5, math.NaN(), math.Inf(1), math.Inf(-1)} {
		set("value", protowire.AppendFixed64(protowire.AppendTag(nil, 2, protowire.Fixed64Type), math.Float64bits(v)))
	}
	set("value", nil)
	set("value", inside(3, nil))
	// The library looks at the texts of proto3 alone when it reads a message.
	for name, data := range map[string][]byte{"/by/*": inside(1, append(inside(1, []byte{0xff}), inside(2, nil)...)), "/plain": inside(2, []byte{0xff})} {
		m, f := dynamicpb.NewMessage(c.message("a.Text")), &findings{}
		if err := proto.Unmarshal(data, m); err != nil {
			t.Fatal(err)
		}
		c.checkMessages(f, []protoreflect.Message{m}, false, nil)
		same(t, name, f.list, "res.body-invalid "+name+": "+noForm)
	}
}
