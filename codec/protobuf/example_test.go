package protobuf

import (
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/compliance-framework/ccf-plugin-harness/internal/protospec"
)

// What is proposed fits, leaves nothing out that an emulator would be told of, and says what it leaves out.
func TestExample(t *testing.T) {
	c := newCodec(t)
	for id, op := range c.operations {
		object, repairs, ok := c.Example(id)
		if !ok || len(repairs) == 0 {
			t.Fatalf("%s has none", id)
		}
		ref := string(op.method.Output().FullName())
		if broken := c.CheckObject(ref, object, nil); len(broken) > 0 {
			t.Errorf("%s: %v of %v", id, broken, object)
		}
		if left := c.LeavesOut(ref, object); len(left) > 0 {
			t.Errorf("%s: %v is not there", id, left)
		}
	}
	object, repairs, _ := c.Example(list)
	crates, _ := object["crates"].([]any)
	if len(crates) != 1 || object["nextPageToken"] != "" || !strings.Contains(strings.Join(repairs, " "), "/crates/*/createTime") {
		t.Fatalf("got %v, %q", object, repairs)
	}
	if one, _ := crates[0].(map[string]any); one["name"] != "depots/example-depot/crates/example-crate" || one["state"] != "STORED" {
		t.Errorf("the crate is %v", one)
	}
	if _, _, ok := c.Example("depot.v1.Depot/Load"); ok {
		t.Error("there is one for a method that is not in the scope")
	}
}

// Every kind of field, a message inside of itself, and patterns of names.
func TestExampleOfEveryKind(t *testing.T) {
	c, spec := yardCodec(t)
	object, _, _ := c.Example("yard.v1.Yard/UpdateTruck")
	want := map[string]any{"id": "trucks/example-maker~example-truck", "name": "example-name", "plate": "example-plate", "behind": map[string]any{}, "load": []any{}, "stops": []any{"example-stops"}}
	if !reflect.DeepEqual(object, want) {
		t.Errorf("got %v", object)
	}
	of := func(message string) map[string]any {
		d, err := spec.Files.FindDescriptorByName(protoreflect.FullName("yard.v1." + message))
		if err != nil {
			t.Fatal(err)
		}
		return (&example{patterns: spec.Patterns()}).message(d.(protoreflect.MessageDescriptor), "", nil)
	}
	if got := of("Move_"); !reflect.DeepEqual(got["lanes"], []any{"yards/example-yard/lanes/example-lane"}) || got["any"] != "example-any" || got["other"] != "example-other" {
		t.Errorf("got %v", got)
	}
	if got := of("Options"); !reflect.DeepEqual(got, map[string]any{"fast": true, "lanes": []any{1}, "gear": "FIRST", "more": map[string]any{"example": "example-value"}, "key": "ZXhhbXBsZQ=="}) {
		t.Errorf("got %v", got)
	}

	all, err := protospec.Compile([]protospec.File{{Path: "all.proto", Text: `syntax = "proto3";
import "google/protobuf/duration.proto"; import "google/protobuf/empty.proto"; import "google/protobuf/field_mask.proto"; import "google/protobuf/struct.proto"; import "google/protobuf/timestamp.proto"; import "google/protobuf/wrappers.proto";
enum Only { ONLY_UNSPECIFIED = 0; }
message All {
  int64 a = 1; uint64 b = 2; sint64 c = 3; fixed64 d = 4; sfixed64 e = 5; int32 f = 6; uint32 g = 7; float h = 8; double i = 9; Only only = 10;
  map<bool, int64> by_bool = 11; map<int64, bytes> by_number = 12;
  repeated google.protobuf.Duration durations = 13; repeated google.protobuf.FieldMask masks = 14; repeated google.protobuf.Struct structs = 15; repeated google.protobuf.Value anything = 16;
  repeated google.protobuf.ListValue lists = 17; repeated google.protobuf.Timestamp times = 18; repeated google.protobuf.Empty nothing = 19;
  repeated google.protobuf.StringValue s = 20; repeated google.protobuf.BoolValue t = 21; repeated google.protobuf.Int32Value u = 22; repeated google.protobuf.UInt32Value v = 23; repeated google.protobuf.Int64Value w = 24;
  repeated google.protobuf.UInt64Value x = 25; repeated google.protobuf.FloatValue y = 26; repeated google.protobuf.DoubleValue z = 27; repeated google.protobuf.BytesValue raw = 28;
}`}})
	if err != nil {
		t.Fatal(err)
	}
	c = &Codec{files: all.Files, types: types{all.Types}}
	object = (&example{}).message(all.Root.Messages().Get(0), "", nil)
	if broken := c.CheckObject("All", object, nil); len(broken) > 0 || len(object) != 28 || object["a"] != "1" || object["only"] != "ONLY_UNSPECIFIED" {
		t.Errorf("%v of %v", broken, object)
	}
	if empty := slices.Sorted(maps.Keys(object)); len(object["times"].([]any)) != 1 || len(object["nothing"].([]any)) != 0 {
		t.Errorf("%v: %v", empty, object)
	}
}
