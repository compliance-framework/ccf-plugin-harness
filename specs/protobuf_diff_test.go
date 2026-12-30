package specs

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/protospec"
)

const library = `syntax = "proto3";
package library.v1;

import "google/api/annotations.proto";
import "google/api/client.proto";
import "google/api/field_behavior.proto";
import "google/api/resource.proto";

option go_package = "example.com/library";
option (google.api.resource_definition) = { type: "library.example.com/Shelf" pattern: "shelves/{shelf}" };

service Library {
  option (google.api.default_host) = "library.example.com";
  option (google.api.oauth_scopes) = "https://example.com/a, https://example.com/b";
  // Lists books.
  rpc ListBooks(ListBooksRequest) returns (ListBooksResponse) {
    option (google.api.http) = { get: "/v1/{parent=shelves/*}/books" };
  }
  rpc Burn(ListBooksRequest) returns (ListBooksResponse);
}

message ListBooksRequest {
  string parent = 1 [(google.api.field_behavior) = REQUIRED, (google.api.resource_reference) = { child_type: "library.example.com/Book" }];
  string shelf = 2 [(google.api.resource_reference) = { type: "library.example.com/Shelf" }];
  Filter filter = 3;
}

message Filter {
  Genre genre = 1;
  int32 size = 2;
  Filter without = 10;
}

message ListBooksResponse {
  repeated Book books = 1;
}

message Book {
  option (google.api.resource) = { type: "library.example.com/Book" pattern: "shelves/{shelf}/books/{book}" };
  string name = 1;
  Genre genre = 2;
  map<string, Page> pages = 3;
  Book sequel = 4;
  int32 weight = 5;
  oneof cover { string soft = 10; string hard = 11; string none = 12; }
}

message Page { string text = 1; }
message Alone { string text = 1; }

enum Genre {
  GENRE_UNSPECIFIED = 0;
  PROSE = 1;
}
`

const client = `syntax = "proto3";
package google.api;
import "google/protobuf/descriptor.proto";
extend google.protobuf.ServiceOptions { string default_host = 1049; string oauth_scopes = 1050; }
`

// libraryAt makes a version of the specification after some changes of its text: old, new, old, new.
func libraryAt(t *testing.T, changes ...string) Version {
	t.Helper()
	text := library
	for i := 0; i < len(changes); i += 2 {
		if !strings.Contains(text, changes[i]) {
			t.Fatalf("there is no %q", changes[i])
		}
		text = strings.Replace(text, changes[i], changes[i+1], 1)
	}
	files := []protospec.File{{Path: "library/v1/library.proto", Text: text}, {Path: "google/api/client.proto", Text: client}}
	for name, text := range depotFiles(t) {
		if name != depotFile {
			files = append(files, protospec.File{Path: name, Text: text})
		}
	}
	data, err := protospec.Join(files)
	if err != nil {
		t.Fatal(err)
	}
	return Version{Data: data}
}

func TestDiffProtobuf(t *testing.T) {
	const listBooks = "library.v1.Library/ListBooks"
	scope := []contract.ScopeOperation{{ID: listBooks}}
	for name, tc := range map[string]struct {
		changes []string
		want    []string // change at, with ! for a breaking one
	}{
		"nothing": {nil, nil},
		"what nobody reads": {[]string{"// Lists books.", "// Lists all books.", "example.com/library", "example.com/books", "string name = 1;", "string name = 1 [deprecated = true]; // its name",
			"https://example.com/a, https://example.com/b", "https://example.com/b,https://example.com/a"}, nil},
		"a stream now":                {[]string{"returns (ListBooksResponse) {", "returns (stream ListBooksResponse) {"}, []string{"!operation-removed "}},
		"a stream of requests now":    {[]string{"ListBooks(ListBooksRequest)", "ListBooks(stream ListBooksRequest)"}, []string{"!operation-removed "}},
		"another field as the answer": {[]string{"/books\" }", "/books\" response_body: \"books\" }"}, []string{"!param-changed rest"}},
		"a method of its own":         {[]string{"/books\" }", "/books\" additional_bindings { custom: { kind: \"LIST\" path: \"/v1/books\" } } }"}, []string{"param-changed rest"}},
		"another REST path":           {[]string{"/v1/{parent=shelves/*}/books", "/v2/{parent=shelves/*}/books"}, []string{"!param-changed rest"}},
		"no REST call any more":       {[]string{"option (google.api.http) = { get: \"/v1/{parent=shelves/*}/books\" };", ""}, []string{"!param-changed rest"}},
		"one more REST call":          {[]string{"/books\" }", "/books\" additional_bindings { get: \"/v1/books\" } }"}, []string{"param-changed rest"}},
		"another host":                {[]string{"\"library.example.com\"", "\"books.example.com\""}, []string{"!param-changed google.api.default_host"}},
		"another scope":               {[]string{"https://example.com/b\"", "https://example.com/c\""}, []string{"security-changed google.api.oauth_scopes"}},
		"the request in another one": {[]string{"ListBooks(ListBooksRequest)", "ListBooks(Outer)", "string shelf = 2 [(google.api.resource_reference) = { type: \"library.example.com/Shelf\" }];", "",
			"message Alone {", "message Outer { Filter filter = 3; string parent = 1 [(google.api.field_behavior) = REQUIRED, (google.api.resource_reference) = { child_type: \"library.example.com/Book\" }]; ListBooksRequest inner = 4; }\nmessage Alone {"},
			[]string{"!param-changed library.v1.ListBooksRequest", "!param-removed library.v1.ListBooksRequest.shelf", "param-added library.v1.Outer.inner"}},
		"another request":              {[]string{"ListBooks(ListBooksRequest)", "ListBooks(Alone)"}, []string{"!param-changed library.v1.ListBooksRequest", "!param-removed library.v1.ListBooksRequest.parent", "!param-removed library.v1.ListBooksRequest.shelf", "!param-removed library.v1.ListBooksRequest.filter", "param-added library.v1.Alone.text"}},
		"a new parameter":              {[]string{"int32 size = 2;", "int32 size = 2; string author = 3;"}, []string{"param-added library.v1.Filter.author"}},
		"one that is required":         {[]string{"int32 size = 2;", "int32 size = 2; string author = 3 [(google.api.field_behavior) = REQUIRED];"}, []string{"!param-added library.v1.Filter.author"}},
		"a parameter that is gone":     {[]string{"int32 size = 2;", ""}, []string{"!param-removed library.v1.Filter.size"}},
		"a parameter of another type":  {[]string{"int32 size = 2;", "int64 size = 2;"}, []string{"!param-changed library.v1.Filter.size"}},
		"required from now on":         {[]string{"int32 size = 2;", "int32 size = 2 [(google.api.field_behavior) = REQUIRED];"}, []string{"!param-changed library.v1.Filter.size"}},
		"not required any more":        {[]string{"(google.api.field_behavior) = REQUIRED, ", ""}, []string{"param-changed library.v1.ListBooksRequest.parent"}},
		"no name any more":             {[]string{"string shelf = 2 [(google.api.resource_reference) = { type: \"library.example.com/Shelf\" }];", "int64 shelf = 2;"}, []string{"!param-changed library.v1.ListBooksRequest.shelf"}},
		"a new field":                  {[]string{"string text = 1;", "string text = 1; int32 number = 2;"}, []string{"response-field-added library.v1.Page.number"}},
		"new and required there":       {[]string{"string text = 1;", "string text = 1; int32 number = 2 [(google.api.field_behavior) = REQUIRED];"}, []string{"response-field-added library.v1.Page.number"}},
		"required in an answer":        {[]string{"int32 weight = 5;", "int32 weight = 5 [(google.api.field_behavior) = REQUIRED];"}, nil},
		"a field that is gone":         {[]string{"string text = 1;", ""}, []string{"!response-field-removed library.v1.Page.text"}},
		"another number":               {[]string{"int32 weight = 5;", "int32 weight = 6;"}, []string{"!response-field-changed library.v1.Book.weight"}},
		"another type":                 {[]string{"int32 weight = 5;", "string weight = 5;"}, []string{"!response-field-changed library.v1.Book.weight"}},
		"a list now":                   {[]string{"int32 weight = 5;", "repeated int32 weight = 5;"}, []string{"!response-field-changed library.v1.Book.weight"}},
		"with presence now":            {[]string{"int32 weight = 5;", "optional int32 weight = 5;"}, []string{"!response-field-changed library.v1.Book.weight"}},
		"in a oneof now":               {[]string{"Book sequel = 4;", "oneof next { Book sequel = 4; }"}, []string{"!response-field-changed library.v1.Book.sequel"}},
		"no oneof any more":            {[]string{"oneof cover { string soft = 10; string hard = 11; string none = 12; }", "string soft = 10; string hard = 11; string none = 12;"}, []string{"!response-field-changed library.v1.Book.hard", "!response-field-changed library.v1.Book.none", "!response-field-changed library.v1.Book.soft"}},
		"two oneofs":                   {[]string{"string hard = 11; string none = 12; }", "string hard = 11; } oneof other { string none = 12; }"}, []string{"!response-field-changed library.v1.Book.none"}},
		"a oneof with another name":    {[]string{"oneof cover {", "oneof binding {"}, nil},
		"one more in a oneof":          {[]string{"string none = 12; }", "string none = 12; string all = 13; }"}, []string{"response-field-added library.v1.Book.all"}},
		"one more, and one below it":   {[]string{"map<string, Page> pages = 3;", "map<string, Page> pages = 33;", "message Page { string text = 1; }", "message Page { }"}, []string{"!response-field-changed library.v1.Book.pages", "!response-field-removed library.v1.Page.text"}},
		"another name in JSON":         {[]string{"int32 weight = 5;", "int32 weight = 5 [json_name = \"grams\"];"}, []string{"!response-field-changed library.v1.Book.weight"}},
		"another message":              {[]string{"Book sequel = 4;", "Alone sequel = 4;"}, []string{"!response-field-changed library.v1.Book.sequel"}},
		"another message in a map":     {[]string{"map<string, Page>", "map<string, Alone>"}, []string{"!response-field-changed library.v1.Book.pages"}},
		"another key of a map":         {[]string{"map<string, Page>", "map<int32, Page>"}, []string{"!response-field-changed library.v1.Book.pages"}},
		"a new value":                  {[]string{"PROSE = 1;", "PROSE = 1; VERSE = 2;"}, []string{"param-changed library.v1.Genre.VERSE", "response-field-changed library.v1.Genre.VERSE"}},
		"a value with another number":  {[]string{"PROSE = 1;", "PROSE = 2;"}, []string{"!param-changed library.v1.Genre.PROSE", "!response-field-changed library.v1.Genre.PROSE"}},
		"one more pattern":             {[]string{"pattern: \"shelves/{shelf}\"", "pattern: \"shelves/{shelf}\" pattern: \"rooms/{room}\""}, []string{"param-changed library.v1.ListBooksRequest.shelf"}},
		"another name of a variable":   {[]string{"shelves/{shelf}/books/{book}", "shelves/{shelf_id}/books/{book_id=*}"}, nil},
		"a variable of any length":     {[]string{"shelves/{shelf}/books/{book}", "shelves/{shelf}/books/{book=**}"}, []string{"!param-changed library.v1.ListBooksRequest.parent", "!response-field-changed library.v1.Book.name"}},
		"another pattern":              {[]string{"\"shelves/{shelf}/books/{book}\"", "\"books/{book}\""}, []string{"!param-changed library.v1.ListBooksRequest.parent", "!response-field-changed library.v1.Book.name"}},
		"a pattern where none was":     {[]string{"library.example.com/Shelf\" }]", "library.example.com/Room\" }]"}, []string{"!param-changed library.v1.ListBooksRequest.shelf"}},
		"a type that nobody describes": {[]string{"option (google.api.resource_definition) = { type: \"library.example.com/Shelf\" pattern: \"shelves/{shelf}\" };", ""}, []string{"param-changed library.v1.ListBooksRequest.shelf"}},
	} {
		diff, err := Diff(libraryAt(t), libraryAt(t, tc.changes...), scope)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		texts := func(changes []contract.SpecChange) []string {
			var out []string
			for _, c := range changes {
				if c.Op == listBooks {
					out = append(out, strings.Repeat("!", map[bool]int{true: 1}[c.Breaking])+c.Change+" "+c.At)
				}
			}
			slices.Sort(out)
			return out
		}
		got := texts(diff.Scoped)
		slices.Sort(tc.want)
		if all, err := Diff(libraryAt(t), libraryAt(t, tc.changes...), nil); err != nil || !slices.Equal(texts(all.Unscoped), tc.want) || all.Notes != nil && tc.want != nil {
			t.Errorf("%s: without a scope: %+v, %v", name, all, err)
		}
		if !slices.Equal(got, tc.want) || diff.Changed != (len(tc.want) > 0) {
			t.Errorf("%s:\ngot  %q\nwant %q", name, got, tc.want)
		}
	}
	diff, err := Diff(libraryAt(t), libraryAt(t, "rpc Burn(", "rpc Lend("), []contract.ScopeOperation{{ID: "library.v1.Library/Burn"}})
	if err != nil || len(diff.Added) != 1 || len(diff.Removed) != 1 || len(diff.Scoped) != 1 || diff.Scoped[0].Change != contract.OperationRemoved || diff.From.Version != "library.v1" {
		t.Errorf("got %+v, %v", diff, err)
	}
	// Without a scope a method that no plugin was said to use is compared as well.
	all, err := Diff(libraryAt(t), libraryAt(t, "rpc Burn(ListBooksRequest) returns (ListBooksResponse)", "rpc Burn(Alone) returns (ListBooksResponse)"), nil)
	if err != nil || !all.Changed || all.Compared != contract.ComparedAll || len(all.Scoped) != 0 || len(all.Unscoped) == 0 || slices.ContainsFunc(all.Unscoped, func(c contract.SpecChange) bool { return c.Op != "library.v1.Library/Burn" }) {
		t.Errorf("got %+v, %v", all, err)
	}
	if _, err := Diff(libraryAt(t), Version{Data: []byte("{\"openapi\": \"3.0.0\"}")}, nil); err == nil {
		t.Error("two formats were compared")
	}
}

// The forms of a name are a set, and what their variables are called is for a reader.
func TestTheFormsOfAName(t *testing.T) {
	forms := func(patterns string) []string {
		p, err := parseProtobuf(libraryAt(t, `pattern: "shelves/{shelf}/books/{book}"`, patterns).Data)
		if err != nil {
			t.Fatal(err)
		}
		return p.patterns()["library.example.com/Book"]
	}
	want := []string{"books/{}", "shelves/{=**}/books/{}"}
	for _, patterns := range []string{`pattern: "shelves/{shelf=**}/books/{book}" pattern: "books/{book}"`, `pattern: "books/{name}" pattern: "shelves/{s=**}/books/{b}" pattern: "books/{b}"`} {
		if got := forms(patterns); !slices.Equal(got, want) {
			t.Errorf("got %q", got)
		}
	}
}

// proto2 has enums that are closed, and fields without which nobody can read a message.
func TestDiffOfProto2(t *testing.T) {
	version := func(text string) Version {
		data, err := protospec.Join([]protospec.File{{Path: "a/a.proto", Text: text}})
		if err != nil {
			t.Fatal(err)
		}
		return Version{Data: data}
	}
	const text = `edition = "2023"; package a; service S { rpc Get(M) returns (M); }
message M { E e = 1; string text = 2; } enum E { option features.enum_type = CLOSED; ZERO = 0; ONE = 1; }`
	for change, want := range map[[2]string]string{
		{"ONE = 1;", "ONE = 1; TWO = 2;"}:       "a.S/Get param-changed a.E.TWO true; a.S/Get response-field-changed a.E.TWO true",
		{"CLOSED", "OPEN"}:                      "a.S/Get param-changed a.E true; a.S/Get response-field-changed a.E true",
		{"text = 2;", "text = 2; int32 n = 3;"}: "a.S/Get param-added a.M.n false; a.S/Get response-field-added a.M.n false",
		{"text = 2;", "text = 2; int32 n = 3 [features = {field_presence: LEGACY_REQUIRED}];"}: "a.S/Get param-added a.M.n true; a.S/Get response-field-added a.M.n true",
	} {
		d, err := Diff(version(text), version(strings.Replace(text, change[0], change[1], 1)), nil)
		if err != nil {
			t.Errorf("%s: %v", change[1], err)
		} else if got := withOps(d.Unscoped); got != want {
			t.Errorf("%s:\n got %s\nwant %s", change[1], got, want)
		}
	}
}

// A message can be compared with another one first, and then with itself further down.
func TestDiffOfAMessageInItself(t *testing.T) {
	version := func(text string) Version {
		data, err := protospec.Join([]protospec.File{{Path: "a/a.proto", Text: `syntax = "proto3"; package a; ` + text}})
		if err != nil {
			t.Fatal(err)
		}
		return Version{Data: data}
	}
	d, err := Diff(version("service S { rpc Get(M) returns (N); } message M { M m = 1; int32 n = 2; } message N {}"),
		version("service S { rpc Get(O) returns (N); } message O { M m = 1; int32 n = 2; } message M { M m = 1; } message N {}"), nil)
	if want := "a.S/Get param-changed a.M true; a.S/Get param-removed a.M.n true"; err != nil || withOps(d.Unscoped) != want {
		t.Errorf("got %s, %v", withOps(d.Unscoped), err)
	}
}

// An operation that is too large to be compared is undecided, and the others are compared. All together have an end too.
func TestDiffOfProtobufHasAnEnd(t *testing.T) {
	version := func(methods, fields, letters int, small string) Version {
		var text strings.Builder
		name := strings.Repeat("a", letters)
		fmt.Fprintf(&text, "syntax = \"proto3\"; package p; service S { rpc Few(Small) returns (Small);")
		for i := range methods {
			fmt.Fprintf(&text, "\n rpc M%d(%s) returns (Small);", i, name)
		}
		fmt.Fprintf(&text, "}\nmessage Small { %s n = 1; }\nmessage %s {", small, name)
		for i := range fields {
			fmt.Fprintf(&text, "\n %s f%d = %d;", small, i, i+1)
		}
		data, err := protospec.Join([]protospec.File{{Path: "p/p.proto", Text: text.String() + "}\n"}})
		if err != nil {
			t.Fatal(err)
		}
		return Version{Data: data}
	}
	from, to := version(1, 120, 100_000, "int32"), version(1, 120, 100_000, "int64")
	d, err := Diff(from, to, nil)
	if want := "p.S/Few param-changed p.Small.n true; p.S/Few response-field-changed p.Small.n true; p.S/M0 undecided  true"; err != nil || withOps(d.Unscoped) != want || len(d.Notes) != 1 || d.Notes[0] != "undecided: p.S/M0: "+errTooFar.Error() {
		t.Errorf("one that is too large: %v, %.200s, %.200q", err, withOps(d.Unscoped), d.Notes)
	}
	if _, err := Diff(from, to, []contract.ScopeOperation{{ID: "p.S/M0"}}); !errors.Is(err, errTooFar) {
		t.Errorf("with a scope: %v", err)
	}
	if d, err := Diff(from, to, []contract.ScopeOperation{{ID: "p.S/Few"}}); err != nil || len(d.Scoped) != 2 {
		t.Errorf("with the scope of a small one: %v", err)
	}
	for what, one := range map[string][2]Version{
		"many operations": {version(100, 40, 100_000, "int32"), version(100, 40, 100_000, "int32 ")},
		"many places":     {version(20, 60, 50_000, "int32"), version(20, 60, 50_000, "int64")},
	} {
		_, err := Diff(one[0], one[1], nil)
		if _, ok := errors.AsType[*UnreadableError](err); !ok || !errors.Is(err, errTooMuch) {
			t.Errorf("%s: got %v", what, err)
		}
	}
}

func TestLatestProtobuf(t *testing.T) {
	const head = "https://api.github.com/repos/example/apis/commits?per_page=1"
	at := func(ref, name string) string {
		return "https://raw.githubusercontent.com/example/apis/" + ref + "/" + name
	}
	vendor := func(change func(web)) *Downloader {
		w := web{head: fmt.Sprintf(`[{"sha": %q}]`, newCommit)}
		for name, text := range depotFiles(t) {
			w[at(oldCommit, name)], w[at(newCommit, name)] = text, text
		}
		change(w)
		return &Downloader{Transport: w, Pause: 1}
	}
	http := "google/api/http.proto"
	for name, tc := range map[string]struct {
		change  func(web)
		address string
		want    string
	}{
		"a commit that touched no file of it": {func(web) {}, at(oldCommit, depotFile), at(oldCommit, depotFile)},
		"a commit that touched an import":     {func(w web) { w[at(newCommit, http)] += "// more\n" }, at(oldCommit, depotFile), at(newCommit, depotFile)},
		"the address that moves":              {func(web) {}, at("HEAD", depotFile), at(newCommit, depotFile)},
		"a commit that is gone":               {func(w web) { delete(w, at(oldCommit, depotFile)) }, at(oldCommit, depotFile), at(newCommit, depotFile)},
	} {
		d := vendor(tc.change)
		got, err := d.Latest(context.Background(), tc.address)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		data, err := d.Spec(context.Background(), tc.want)
		if err != nil || got.URL != tc.want || got.Revision != revisionOf(tc.want) || got.SHA256 != contract.Sum(data) {
			t.Errorf("%s: got %+v, %v", name, got, err)
		}
	}
	if _, err := vendor(func(w web) { delete(w, at(newCommit, http)) }).Latest(context.Background(), at(oldCommit, depotFile)); err == nil {
		t.Error("the newest version lacks a file, and nobody says so")
	}
	// Both sides of a comparison are read with their imports.
	d := vendor(func(web) {})
	version, err := d.At(context.Background(), at(oldCommit, depotFile))
	if err != nil || version.Name != oldCommit || !protospec.IsBundle(version.Data) {
		t.Errorf("got %s, %v", version.Name, err)
	}
	locked := contract.LockedSpec{Version: "1", Source: contract.SpecSource{URL: at(oldCommit, depotFile), SHA256: contract.Sum(version.Data)}}
	if pinned, err := d.Pinned(context.Background(), locked); err != nil || !slices.Equal(pinned.Data, version.Data) {
		t.Errorf("what is pinned: %v", err)
	}
}
