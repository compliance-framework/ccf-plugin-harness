package specs

import (
	"errors"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/protospec"
)

// shelves is a specification of its own, with whatever a comparison does not read.
var shelves = map[string]string{
	"shelf/v1/shelf.proto": `syntax = "proto3";
package shelf.v1;
import "google/api/client.proto";
import "google/api/field_behavior.proto";
import "google/api/resource.proto";
import "google/protobuf/any.proto";
import "shelf/v1/marks.proto";
import "shelf/v1/old.proto";
option go_package = "example.com/shelf";
option (file_mark) = { text: "a" };
option (google.api.resource_definition) = { type: "example.com/Room" pattern: "rooms/{room}" };
service Shelves {
  option (service_mark) = "a";
  rpc Get(GetRequest) returns (Shelf) { option (mark) = { text: "a" }; option idempotency_level = NO_SIDE_EFFECTS; option (google.api.method_signature) = "name"; }
  rpc Other(OtherRequest) returns (OtherRequest) { option (mark) = { text: "a" }; }
}
message GetRequest {
  string name = 1 [(google.api.field_behavior) = REQUIRED, (google.api.field_behavior) = IMMUTABLE];
}
message Shelf {
  option (message_mark) = { text: "a" };
  string name = 1 [(google.api.field_behavior) = OUTPUT_ONLY];
  google.protobuf.Any detail = 2;
  Kind kind = 3 [(field_marks) = "a", (field_marks) = "b"];
  oneof one { option (oneof_mark) = "a"; string a = 4; }
  Old old = 5;
  string label = 7 [(google.api.field_behavior) = NON_EMPTY_DEFAULT, (google.api.field_behavior) = UNORDERED_LIST];
}
enum Kind {
  option (enum_mark) = "a";
  KIND_UNSPECIFIED = 0;
  WOOD = 1 [(value_mark) = "a"];
}
message OtherRequest { string text = 1 [(field_marks) = "a"]; }
message Detail { string text = 1 [(google.api.resource_reference).type = "example.com/Room"]; map<string, string> labels = 5; Deep deep = 2; message Inner { int32 n = 1; } oneof one { string a = 3; string b = 4; } }
message Deep { string text = 1; }
enum Stray { STRAY_UNSPECIFIED = 0; ONE = 1; }
`,
	"shelf/v1/old.proto": `syntax = "proto2";
package shelf.v1;
message Old { optional string text = 1; extensions 100 to 199; }
message Far { extensions 100 to 199; }
extend Old { optional string more = 100; }
message Near { extend Old { optional string near = 110; } }
service Elsewhere { rpc Get(Old) returns (Old); }
`,
	"shelf/v1/marks.proto": `syntax = "proto3";
package shelf.v1;
import "google/protobuf/descriptor.proto";
message Mark { string text = 1; int32 size = 2; }
extend google.protobuf.FileOptions { Mark file_mark = 50001; }
extend google.protobuf.ServiceOptions { string service_mark = 50001; }
extend google.protobuf.MethodOptions { Mark mark = 50001; }
extend google.protobuf.MessageOptions { Mark message_mark = 50001; }
extend google.protobuf.FieldOptions { repeated string field_marks = 50001; }
extend google.protobuf.OneofOptions { string oneof_mark = 50001; }
extend google.protobuf.EnumOptions { string enum_mark = 50001; }
extend google.protobuf.EnumValueOptions { string value_mark = 50001; }
`,
	"google/api/client.proto": `syntax = "proto3";
package google.api;
import "google/protobuf/descriptor.proto";
extend google.protobuf.MethodOptions { repeated string method_signature = 1051; }
message Publishing { string text = 1; }
`,
}

// shelvesAt makes a version of it after some changes: file, old, new.
func shelvesAt(t *testing.T, changes ...string) Version {
	t.Helper()
	texts := map[string]string{}
	for name, text := range depotFiles(t) {
		if strings.HasPrefix(name, "google/api/") {
			texts[name] = text
		}
	}
	for name, text := range shelves {
		texts[name] = text
	}
	for i := 0; i < len(changes); i += 3 {
		name := changes[i]
		if !strings.Contains(name, "/") {
			name = "shelf/v1/" + name + ".proto"
		}
		if !strings.Contains(texts[name], changes[i+1]) {
			t.Fatalf("%s has no %q", name, changes[i+1])
		}
		texts[name] = strings.Replace(texts[name], changes[i+1], changes[i+2], 1)
	}
	const root = "shelf/v1/shelf.proto"
	files := []protospec.File{{Path: root, Text: texts[root]}}
	for _, name := range keys(texts, nil) {
		if name != root {
			files = append(files, protospec.File{Path: name, Text: texts[name]})
		}
	}
	data, err := protospec.Join(files)
	if err != nil {
		t.Fatal(err)
	}
	return Version{Data: data}
}

// Whatever differs and is not compared is named. With a scope that is what belongs to its operations.
func TestDiffNotesWhatIsLeftOutOfProtobuf(t *testing.T) {
	for name, tc := range map[string]struct {
		changes []string
		want    string // without a scope
		scoped  bool   // with one it says the same
	}{
		"what nobody reads": {[]string{"shelf", "example.com/shelf", "example.com/other", "shelf", "NO_SIDE_EFFECTS", "IDEMPOTENT", "shelf", "= \"name\"", "= \"\"", "shelf", "string a = 4;", "string a = 4 [deprecated = true]; /* text */",
			"shelf", "REQUIRED, (google.api.field_behavior) = IMMUTABLE", "IMMUTABLE, (google.api.field_behavior) = REQUIRED", "shelf", "message Deep {", "message Deep { reserved 7;",
			"shelf", "NON_EMPTY_DEFAULT, (google.api.field_behavior) = UNORDERED_LIST", "UNORDERED_LIST, (google.api.field_behavior) = NON_EMPTY_DEFAULT"}, "", true},
		"an annotation of the file":          {[]string{"shelf", "(file_mark) = { text: \"a\" }", "(file_mark) = { text: \"b\" }"}, "shelf.v1.file_mark, at shelf/v1/shelf.proto", true},
		"of the service":                     {[]string{"shelf", "(service_mark) = \"a\"", "(service_mark) = \"b\""}, "shelf.v1.service_mark, at shelf.v1.Shelves", true},
		"of a method":                        {[]string{"shelf", "(mark) = { text: \"a\" }", "(mark) = { text: \"a\" size: 1 }"}, "shelf.v1.mark, at shelf.v1.Shelves.Get", true},
		"of a method that no scope has":      {[]string{"shelf", "(OtherRequest) { option (mark) = { text: \"a\" };", "(OtherRequest) {"}, "shelf.v1.mark, at shelf.v1.Shelves.Other", false},
		"of a message":                       {[]string{"shelf", "(message_mark) = { text: \"a\" }", "(message_mark) = { }"}, "shelf.v1.message_mark, at shelf.v1.Shelf", true},
		"an empty one that is gone":          {[]string{"shelf", "option (message_mark) = { text: \"a\" };", ""}, "shelf.v1.message_mark, at shelf.v1.Shelf", true},
		"an empty one that is new":           {[]string{"shelf", "message OtherRequest {", "message OtherRequest { option (message_mark) = {};"}, "shelf.v1.message_mark, at shelf.v1.OtherRequest", false},
		"of a field":                         {[]string{"shelf", "(field_marks) = \"b\"", "(field_marks) = \"c\""}, "shelf.v1.field_marks, at shelf.v1.Shelf.kind", true},
		"of two fields":                      {[]string{"shelf", "(field_marks) = \"b\"", "(field_marks) = \"c\"", "shelf", "text = 1 [(field_marks) = \"a\"]", "text = 1"}, "shelf.v1.field_marks, at shelf.v1.OtherRequest.text, and 1 more", false},
		"of a oneof":                         {[]string{"shelf", "(oneof_mark) = \"a\"", "(oneof_mark) = \"b\""}, "shelf.v1.oneof_mark, at shelf.v1.Shelf.one", true},
		"of an enum":                         {[]string{"shelf", "(enum_mark) = \"a\"", "(enum_mark) = \"b\""}, "shelf.v1.enum_mark, at shelf.v1.Kind", true},
		"of a value":                         {[]string{"shelf", "(value_mark) = \"a\"", "(value_mark) = \"b\""}, "shelf.v1.value_mark, at shelf.v1.Kind.WOOD", true},
		"another behavior":                   {[]string{"shelf", "= IMMUTABLE", "= INPUT_ONLY"}, "google.api.field_behavior, at shelf.v1.GetRequest.name", true},
		"required in an answer":              {[]string{"shelf", "= OUTPUT_ONLY", "= REQUIRED"}, "google.api.field_behavior, at shelf.v1.Shelf.name", true},
		"required there too":                 {[]string{"shelf", "= OUTPUT_ONLY", "= OUTPUT_ONLY, (google.api.field_behavior) = REQUIRED"}, "google.api.field_behavior, at shelf.v1.Shelf.name", true},
		"another syntax":                     {[]string{"marks", "proto3", "proto2", "marks", "string text = 1; int32 size = 2;", "optional string text = 1; optional int32 size = 2;", "marks", "{ Mark file", "{ optional Mark file", "marks", "{ string service", "{ optional string service", "marks", "{ Mark mark", "{ optional Mark mark", "marks", "{ Mark message", "{ optional Mark message", "marks", "{ string oneof", "{ optional string oneof", "marks", "{ string enum", "{ optional string enum", "marks", "{ string value", "{ optional string value"}, "syntax, at shelf/v1/marks.proto", false},
		"a type for an Any":                  {[]string{"shelf", "message Deep { string text = 1; }", "message Deep { string text = 2; }"}, "types that no operation leads to, at shelf.v1.Deep", false},
		"a type in it":                       {[]string{"shelf", "int32 n = 1;", "int64 n = 1;"}, "types that no operation leads to, at shelf.v1.Detail.Inner", false},
		"the names of another resource":      {[]string{"shelf", "text = 1 [(google.api.resource_reference).type = \"example.com/Room\"]", "text = 1 [(google.api.resource_reference).type = \"example.com/Hall\"]"}, "types that no operation leads to, at shelf.v1.Detail", false},
		"a map in it":                        {[]string{"shelf", "map<string, string> labels", "map<string, int64> labels"}, "types that no operation leads to, at shelf.v1.Detail", false},
		"its oneofs":                         {[]string{"shelf", "string a = 3; string b = 4; }", "string a = 3; } oneof two { string b = 4; }"}, "types that no operation leads to, at shelf.v1.Detail", false},
		"a type that is gone":                {[]string{"shelf", "Deep deep = 2;", "", "shelf", "message Deep { string text = 1; }", ""}, "types that no operation leads to, at shelf.v1.Deep, and 1 more", false},
		"an enum of it":                      {[]string{"shelf", "ONE = 1;", "ONE = 1; TWO = 2;"}, "types that no operation leads to, at shelf.v1.Stray", false},
		"a resource that no field names":     {[]string{"shelf", "rooms/{room}", "houses/{house}"}, "patterns of resources that no field names, at example.com/Room", false},
		"an extension":                       {[]string{"old", "string more = 100", "string more = 101"}, "extensions of messages, at shelf.v1.more", false},
		"an extension in a message":          {[]string{"old", "string near = 110", "string near = 111"}, "extensions of messages, at shelf.v1.Near.near", false},
		"a range for extensions":             {[]string{"old", "text = 1; extensions 100 to 199;", "text = 1; extensions 100 to 299;"}, "numbers for extensions, at shelf.v1.Old", true},
		"a service of another file":          {[]string{"old", "rpc Get(Old)", "rpc Take(Old)"}, "services of files that are imported, at shelf.v1.Elsewhere", false},
		"what an annotation can have":        {[]string{"marks", "int32 size = 2;", "int32 size = 2; int32 more = 3;"}, "", true},
		"an annotation of an annotation":     {[]string{"marks", "int32 size = 2;", "int32 size = 2 [(field_marks) = \"a\"];"}, "", true},
		"a type beside Google's annotations": {[]string{"google/api/client.proto", "message Publishing { string text = 1; }", "message Publishing { }"}, "", true},
		"what a new operation leads to": {[]string{"shelf", "service Shelves {", "service Shelves {\n rpc New(Deep) returns (Fresh);", "shelf", "message Deep { string text = 1; }", "message Deep { int32 text = 1; }\nmessage Fresh { string room = 1 [(google.api.resource_reference) = { type: \"example.com/Room\" }]; }",
			"shelf", "rooms/{room}", "houses/{house}"}, "", true},
		"an annotation of what is new or gone": {[]string{"shelf", "Kind kind = 3 [(field_marks) = \"a\", (field_marks) = \"b\"];", "Kind sort = 6 [(field_marks) = \"c\"];"}, "", true},
	} {
		for _, scope := range [][]contract.ScopeOperation{nil, {{ID: "shelf.v1.Shelves/Get"}}} {
			want := tc.want
			if scope != nil && !tc.scoped {
				want = ""
			}
			if want != "" {
				want = "not compared, and not the same in both versions: " + want
			}
			for _, turn := range [][2]Version{{shelvesAt(t), shelvesAt(t, tc.changes...)}, {shelvesAt(t, tc.changes...), shelvesAt(t)}} {
				d, err := Diff(turn[0], turn[1], scope)
				if err != nil {
					t.Errorf("%s: %v", name, err)
				} else if got := strings.Join(d.Notes, "; "); got != want && (scope == nil || name != "of two fields") || d.Changed != (strings.HasSuffix(name, "or gone") || strings.HasPrefix(name, "what a new")) && scope == nil {
					t.Errorf("%s, with the scope %v: %t, %s\n got %q\nwant %q", name, scope, d.Changed, withOps(d.Unscoped), got, want)
				}
			}
		}
	}
}

// What an edition says of a text is in no form of a field.
func TestDiffNotesTheFeaturesOfAnEdition(t *testing.T) {
	const text = `edition = "2023"; package a; service S { rpc Get(M) returns (M); } message M { string text = 1; }`
	version := func(text string) Version {
		data, err := protospec.Join([]protospec.File{{Path: "a/a.proto", Text: text}})
		if err != nil {
			t.Fatal(err)
		}
		return Version{Data: data}
	}
	d, err := Diff(version(text), version(strings.Replace(text, "text = 1", "text = 1 [features.utf8_validation = NONE]", 1)), nil)
	if err != nil || d.Changed || len(d.Notes) != 1 || !strings.HasSuffix(d.Notes[0], ": FieldOptions.features, at a.M.text") {
		t.Errorf("got %+v, %v", d, err)
	}
	x, err := readVersion(version(text).Data)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x.uncompared(x, nil, true, &budget{total: maxTotal}); !errors.Is(err, errTooMuch) {
		t.Errorf("after all the others: %v", err)
	}
}

// A long name costs more than a short one.
func TestTheNotesOfProtobufHaveAnEnd(t *testing.T) {
	steps := func(letters int) int {
		data, err := protospec.Join([]protospec.File{{Path: "a.proto", Text: `syntax = "proto3"; message ` + strings.Repeat("a", letters) + ` { string text = 1; }`}})
		if err != nil {
			t.Fatal(err)
		}
		p, err := parseProtobuf(data)
		if err != nil {
			t.Fatal(err)
		}
		spent := &budget{}
		leftoversOf(p, nil, true, spent)
		return spent.total
	}
	if short, long := steps(10), steps(10_000); short == 0 || long < short+200 { // its own name, and that of the field in it
		t.Errorf("%d steps, and %d", short, long)
	}
}
