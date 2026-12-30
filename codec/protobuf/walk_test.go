package protobuf

import (
	"os"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/httprule"
	"github.com/compliance-framework/ccf-plugin-harness/internal/protospec"
)

// yard has what the depot has not.
const yard = `syntax = "proto3";
package yard.v1;
import "google/api/annotations.proto";
import "google/api/field_behavior.proto";
import "google/api/httpbody.proto";
import "google/api/resource.proto";
import "google/api/routing.proto";
import "google/protobuf/any.proto";
import "google/protobuf/field_mask.proto";
import "google/protobuf/struct.proto";
import "google/protobuf/timestamp.proto";
import "google/protobuf/wrappers.proto";
option (google.api.resource_definition) = { type: "yard.example.com/Lane" pattern: "yards/{yard}/lanes/{lane}" pattern: "lanes/{lane=**}" };
option (google.api.resource_definition) = { type: "yard.example.com/Plan" pattern: "yards/{yard}/plan" };
option (google.api.resource_definition) = { type: "yard.example.com/All" pattern: "*" };
service Yard {
  rpc UpdateTruck(UpdateTruckRequest) returns (Truck) { option (google.api.http) = { patch: "/v1/{truck.id=trucks/*}" body: "truck" }; }
  rpc Move(Move_) returns (Truck) {
    option (google.api.routing) = { routing_parameters { field: "id" } };
    option (google.api.http) = { post: "/v1/{id=trucks/*}:move" body: "*" additional_bindings { get: "/v1/{id=trucks/*}:move" } };
  }
  rpc Watch(Move_) returns (stream Truck) { option (google.api.http) = { get: "/v1/watch" }; }
  rpc ListCodes(Move_) returns (Codes) { option (google.api.http) = { get: "/v1/codes" }; }
  rpc Picture(Move_) returns (google.api.HttpBody) { option (google.api.http) = { get: "/v1/picture" }; }
  rpc Plate(Move_) returns (Truck) { option (google.api.http) = { get: "/v1/a" additional_bindings { get: "/v1/plate" response_body: "plate" } }; }
}
message Truck {
  option (google.api.resource) = { type: "yard.example.com/Truck" pattern: "trucks/{maker}~{truck}" name_field: "id" };
  string id = 1;
  string name = 2;
  string plate = 3 [(google.api.field_behavior) = REQUIRED];
  map<string, Truck> behind = 4;
  repeated google.protobuf.Any load = 5;
  optional bool full = 6 [(google.api.field_behavior) = OPTIONAL, (google.api.field_behavior) = REQUIRED];
  google.protobuf.Struct notes = 7;
  oneof power { string fuel = 8; Truck pulled_by = 9; int32 horses = 10; }
  repeated string stops = 11;
}
message UpdateTruckRequest {
  Truck truck = 1 [(google.api.field_behavior) = REQUIRED];
  google.protobuf.FieldMask update_mask = 2;
}
message Codes { google.protobuf.ListValue codes = 1; repeated Truck trucks = 2; }
message Options { bool fast = 1; google.protobuf.BoolValue loud = 2; repeated int32 lanes = 3; google.protobuf.Timestamp at = 4; Gear gear = 5; map<string, string> more = 6; bytes key = 7; }
enum Gear { GEAR_UNSPECIFIED = 0; FIRST = 1; }
enum Brand { BRAND_UNSPECIFIED = 0; LAST = 2147483647; }
message Move_ {
  Brand brand = 8;
  Options options = 7;
  string id = 1;
  repeated string lanes = 2 [(google.api.resource_reference) = { type: "yard.example.com/Lane" }];
  string yard = 3 [(google.api.resource_reference) = { child_type: "yard.example.com/Lane" }];
  string planned = 4 [(google.api.resource_reference) = { child_type: "yard.example.com/Plan" }];
  string any = 5 [(google.api.resource_reference) = { type: "yard.example.com/All" }];
  string other = 6 [(google.api.resource_reference) = { type: "else.example.com/Thing" }];
}
`

const routing = `syntax = "proto3";
package google.api;
import "google/protobuf/descriptor.proto";
extend google.protobuf.MethodOptions { RoutingRule routing = 72295729; }
message RoutingRule { repeated RoutingParameter routing_parameters = 2; }
message RoutingParameter { string field = 1; string path_template = 2; }
`

// told writes findings as "kind place: rule", and fails when a value is in one.
func told(t *testing.T, name string, list []codec.Finding) []string {
	t.Helper()
	var out []string
	for _, f := range list {
		out = append(out, f.Kind+" "+f.At+": "+f.Rule)
	}
	if strings.Contains(strings.Join(out, "\n"), marker) {
		t.Errorf("%s: a value is in the findings: %q", name, out)
	}
	return out
}

func same(t *testing.T, name string, got []codec.Finding, want ...string) {
	t.Helper()
	if text := told(t, name, got); !slices.Equal(text, want) {
		t.Errorf("%s:\ngot  %q\nwant %q", name, text, want)
	}
}

// number is a field that a message does not have, or a declared one with a number in it.
func number(field protowire.Number, v uint64) []byte {
	return protowire.AppendVarint(protowire.AppendTag(nil, field, protowire.VarintType), v)
}

func inside(field protowire.Number, message []byte) []byte {
	return protowire.AppendBytes(protowire.AppendTag(nil, field, protowire.BytesType), message)
}

// The library writes none of these masks.
func TestViewOfAMask(t *testing.T) {
	c := newCodec(t)
	for path, want := range map[string]string{"*": "*", "crates.*.create_time": "crates.*.createTime", "createTime": "createTime", "a_1": "a_1"} {
		mask := append(inside(1, []byte("page_size")), inside(1, []byte(path))...)
		seen, _ := c.View(list, call(list, append(inside(1, []byte("harnessmask7q")), inside(5, mask)...)), nil)
		if text := `{"parent":"harnessmask7q","readMask":"pageSize,` + want + `"}`; string(seen.Body) != text {
			t.Errorf("%s: got %s", path, seen.Body)
		}
	}
}

func yardCodec(t *testing.T) (*Codec, *protospec.Spec) {
	t.Helper()
	return codecOf(t, protospec.File{Path: "yard/v1/yard.proto", Text: yard}, protospec.File{Path: "google/api/routing.proto", Text: routing},
		protospec.File{Path: "google/api/httpbody.proto", Text: "syntax = \"proto3\"; package google.api; message HttpBody { bytes data = 2; }"})
}

// codecOf has every method of the first file in its scope. The others are what it imports beside google/api.
func codecOf(t *testing.T, files ...protospec.File) (*Codec, *protospec.Spec) {
	t.Helper()
	for _, path := range []string{"google/api/annotations.proto", "google/api/field_behavior.proto", "google/api/http.proto", "google/api/resource.proto"} {
		data, err := os.ReadFile("../../internal/refgrpc/proto/" + path)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, protospec.File{Path: path, Text: string(data)})
	}
	spec, err := protospec.Compile(files)
	if err != nil {
		t.Fatal(err)
	}
	c := &Codec{files: spec.Files, types: types{spec.Types}, resources: resourcesOf(spec), operations: map[string]*operation{}}
	for _, op := range spec.Operations() {
		c.operations[op.ID] = &operation{ScopeOperation: contract.ScopeOperation{ID: op.ID, Pagination: contract.PaginationNone}, method: spec.Method(op.ID)}
		for _, form := range op.REST {
			c.calls = append(c.calls, restCall{op.ID, form, must(httprule.Parse(form.Path))})
		}
	}
	c.index = &contract.Index{Operations: spec.Operations()}
	return c, spec
}

func TestWalk(t *testing.T) {
	c, spec := yardCodec(t)
	for name, tc := range map[string]struct {
		op, text string
		want     []string
	}{
		"an update":                       {"UpdateTruck", `{"truck": {"id": "trucks/a~b", "plate": "x", "full": false}, "updateMask": "plate,name"}`, nil},
		"an update of a part":             {"UpdateTruck", `{"truck": {"name": "x"}, "updateMask": "name"}`, nil},
		"everything, and a part of it":    {"UpdateTruck", `{"truck": {"name": "x"}}`, []string{"req.body-invalid /truck/plate: required", "req.body-invalid /truck/full: required"}},
		"an update of nothing":            {"UpdateTruck", `{"updateMask": "name"}`, []string{"req.body-invalid /truck: required"}},
		"a mask of another message":       {"UpdateTruck", `{"truck": {}, "updateMask": "lanes"}`, []string{"req.body-invalid /updateMask: field mask"}},
		"a mask into a map":               {"UpdateTruck", `{"truck": {}, "updateMask": "behind.a.b,notes.x"}`, nil},
		"the name of the resource":        {"UpdateTruck", `{"truck": {"id": "trucks/PLANTED"}, "updateMask": "id"}`, []string{"req.body-invalid /truck/id: resource name"}},
		"an answer in a map":              {"", `{"behind": {"PLANTED": {"id": "PLANTED"}}}`, []string{"res.body-invalid /behind/*/id: resource name"}},
		"an answer needs nothing":         {"", `{}`, nil},
		"a message of any type":           {"", `{"load": [{}, {"@type": "a/yard.v1.Truck", "id": "trucks/a~b"}, {"@type": "a/yard.v1.Truck", "id": "PLANTED"}]}`, []string{"res.body-invalid /load/2/id: resource name"}},
		"names of all kinds":              {"Move", `{"lanes": ["yards/a/lanes/b", "lanes/a/b"], "yard": "yards/a", "planned": "yards/a", "any": "x/y", "other": "x"}`, nil},
		"a wrong one in a list":           {"Move", `{"lanes": ["yards/a/lanes/b", "PLANTED"]}`, []string{"req.body-invalid /lanes/1: resource name"}},
		"a child where its parent stands": {"Move", `{"yard": "yards/a/lanes/b"}`, []string{"req.body-invalid /yard: resource name"}},
		"the parent of what is alone":     {"Move", `{"planned": "yards/a/plan"}`, []string{"req.body-invalid /planned: resource name"}},
	} {
		d, answer := c.message("yard.v1.Truck"), protoreflect.MessageDescriptor(nil)
		if tc.op != "" {
			method := spec.Method("yard.v1.Yard/" + tc.op)
			d, answer = method.Input(), method.Output()
		}
		v, _ := parsed([]byte(tc.text))
		m, broken := c.encode(d, v)
		if broken != nil {
			t.Fatalf("%s: %+v", name, broken)
		}
		f := &findings{}
		c.checkMessages(f, []protoreflect.Message{m}, false, answer)
		same(t, name, f.list, tc.want...)
	}
}

// What only the bytes can have: a field that nobody declares, a wrong type and a number that the enum has not.
func TestBytes(t *testing.T) {
	c := newCodec(t)
	for want, data := range map[string][]byte{
		"res.field-undeclared /size/#77: depot.v1.Crate.Size has no field 77": inside(6, number(77, 1)),
		"res.body-invalid /name: is not written as a string":                  number(1, 1),
		"res.body-invalid /state: enum":                                       number(2, 77),
	} {
		m := dynamicpb.NewMessage(c.message("depot.v1.Crate"))
		if err := proto.Unmarshal(data, m); err != nil {
			t.Fatal(err)
		}
		f := &findings{}
		c.checkMessages(f, []protoreflect.Message{m, m}, true, nil)
		at := strings.Replace(want, " /", " /0/", 1)
		same(t, want, f.list, at) // the second one has the same
	}
}

// A type that the specification does not have, in a message.
func TestAnyOfNobody(t *testing.T) {
	c, _ := yardCodec(t)
	for name, tc := range map[string]struct {
		load []byte
		want string
	}{
		"a type":  {inside(1, []byte("a/"+marker)), "has a message of a type that the specification does not have"},
		"a value": {append(inside(1, []byte("a/yard.v1.Truck")), inside(2, []byte{0xff})...), "has a message that cannot be read"},
	} {
		m := dynamicpb.NewMessage(c.message("yard.v1.Truck"))
		if err := proto.Unmarshal(inside(5, tc.load), m); err != nil {
			t.Fatal(err)
		}
		f := &findings{}
		c.checkMessages(f, []protoreflect.Message{m}, false, nil)
		same(t, name, f.list, "res.body-invalid /load/0: "+tc.want)
	}
}
