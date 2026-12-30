package protospec

import (
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

const (
	head = "syntax = \"proto3\";\n"
	a    = head + "package a;\nimport \"b/b.proto\";\nimport \"google/protobuf/empty.proto\";\nservice A { rpc Get(b.B) returns (google.protobuf.Empty); }\n"
	b    = head + "package b;\nmessage B { string name = 1; }\nservice Other { rpc Get(B) returns (B); }\n"
)

func TestBundle(t *testing.T) {
	data, err := Join([]File{{"a/a.proto", a}, {"c/c.proto", strings.TrimSuffix(b, "\n")}, {"b/b.proto", b}})
	if err != nil {
		t.Fatal(err)
	}
	want := "// ==== harness: file a/a.proto\n" + a + "// ==== harness: file b/b.proto\n" + b + "// ==== harness: file c/c.proto\n" + b
	if string(data) != want {
		t.Errorf("got\n%s", data)
	}
	files, err := Split(data)
	if err != nil || len(files) != 3 || files[0] != (File{"a/a.proto", a}) || files[1] != (File{"b/b.proto", b}) {
		t.Errorf("got %v, %v", files, err)
	}
	if again, err := Join(files); err != nil || string(again) != want {
		t.Errorf("the second time it is another one: %v", err)
	}
	if IsBundle([]byte(a)) || !IsBundle(data) {
		t.Error("what is a bundle")
	}
	for name, tc := range map[string]struct {
		files []File
		want  string
	}{
		"nothing":                {nil, "there is no root file"},
		"a file twice":           {[]File{{"a.proto", a}, {"a.proto", a}}, "a.proto: is there twice"},
		"a file of the library":  {[]File{{"a.proto", a}, {"google/protobuf/empty.proto", b}}, "comes with the harness"},
		"a path above the root":  {[]File{{"../a.proto", a}}, "whose path cannot be read"},
		"a path of no .proto":    {[]File{{"a.txt", a}}, "whose path cannot be read"},
		"the harness's own line": {[]File{{"a.proto", a + mark + "x.proto\n"}}, "a.proto: has a line that starts with"},
	} {
		if _, err := Join(tc.files); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want %s", name, err, tc.want)
		}
	}
	if _, err := Open([]byte(a)); err == nil || !strings.Contains(err.Error(), "does not start with") {
		t.Errorf("a file that is no bundle: %v", err)
	}
}

func TestCompile(t *testing.T) {
	s, err := Compile([]File{{"a/a.proto", a}, {"b/b.proto", b}})
	if err != nil {
		t.Fatal(err)
	}
	if ops := s.Operations(); len(ops) != 1 || ops[0].ID != "a.A/Get" || ops[0].Stream != "" || ops[0].REST != nil {
		t.Errorf("the root has %+v", ops)
	}
	if m := s.Method("a.A/Get"); m == nil || m.Input().FullName() != "b.B" || m.Output().FullName() != "google.protobuf.Empty" {
		t.Errorf("got %v", m)
	}
	for _, id := range []string{"a.A/Put", "b.Other/Get", "b.B/name", "a.C/Get", "a.A", ""} {
		if m := s.Method(id); m != nil {
			t.Errorf("%q is %v", id, m.FullName())
		}
	}
	if _, err := s.Types.FindMessageByName("b.B"); err != nil {
		t.Error(err)
	}
	for name, tc := range map[string]struct {
		files []File
		want  string
	}{
		"nothing":             {nil, "there is no root file"},
		"an import too few":   {[]File{{"a/a.proto", a}}, "b/b.proto is imported and is not there"},
		"what cannot be read": {[]File{{"a/a.proto", "message"}}, "a/a.proto:1:"},
	} {
		if _, err := Compile(tc.files); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want %s", name, err, tc.want)
		}
	}
}

func TestRESTForms(t *testing.T) {
	const http = head + `package google.api;
import "google/protobuf/descriptor.proto";
extend google.protobuf.MethodOptions { HttpRule http = 72295728; }
message HttpRule {
  string selector = 1;
  oneof pattern { string get = 2; string put = 3; string post = 4; string delete = 5; string patch = 6; Custom custom = 8; }
  string body = 7; repeated HttpRule additional_bindings = 11;
}
message Custom { string kind = 1; string path = 2; }
`
	const root = head + `package a;
import "google/api/annotations.proto";
message M {}
service A {
  rpc Two(M) returns (M) { option (google.api.http) = { post: "/v1/a:two" body: "*" additional_bindings { get: "/v1/b" } additional_bindings { custom { kind: "HEAD" path: "/v1/c" } } }; }
  rpc Both(stream M) returns (stream M);
  rpc In(stream M) returns (M);
  rpc Out(M) returns (stream M);
}
`
	s, err := Compile([]File{{"a.proto", root}, {"google/api/annotations.proto", http}})
	if err != nil {
		t.Fatal(err)
	}
	ops := s.Operations()
	var streams []string
	for _, op := range ops {
		streams = append(streams, op.ID+" "+op.Stream)
	}
	if got := strings.Join(streams, ", "); got != "a.A/Both bidi, a.A/In client, a.A/Out server, a.A/Two " {
		t.Errorf("got %s", got)
	}
	if rest := ops[3].REST; len(rest) != 2 || rest[0] != (contract.RESTForm{Method: "POST", Path: "/v1/a:two", Body: "*"}) || rest[1] != (contract.RESTForm{Method: "GET", Path: "/v1/b"}) {
		t.Errorf("got %+v", rest)
	}
}
