package protospec

import (
	"os"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/reflect/protoreflect"
)

const garden = `// A licence.

syntax = "proto3";

package garden.v1;

import "garden/v1/plants.proto";
import "garden/v1/tools.proto"; // only for what goes
import "garden/v1/zones.proto";
import "google/api/field_behavior.proto";
import "google/api/resource.proto";
import "google/protobuf/empty.proto";

option go_package = "example.com/garden";
option java_package = "com.example.garden";

// Keeps a garden.
service Garden {
  // Gives a bed.
  rpc GetBed(GetBedRequest) returns (Bed);

  // Digs.
  rpc Dig(DigRequest) returns (google.protobuf.Empty) {
    option deprecated = true;
  } // hard work

  // Waters.
  rpc Water(DigRequest) returns (google.protobuf.Empty);
}

// Rests.
service Shed { rpc Open(DigRequest) returns (google.protobuf.Empty); }

// Asks for a bed.
message GetBedRequest {
  string name = 1 [(google.api.field_behavior) = REQUIRED, (google.api.resource_reference) = { type: "garden.example.com/Bed" }];
}

// Asks to dig.
message DigRequest { Tool tool = 1; }

message A {} message Bed { // two on one line
  // What grows there.
  repeated Plant plants = 1;
  map<string, Soil> soils = 2;
  message Edge { Stone stone = 1; }
}

enum Soil { SOIL_UNSPECIFIED = 0; }
enum Weather { WEATHER_UNSPECIFIED = 0; }
message Stone {}
`

var gardenFiles = []File{
	{"garden/v1/garden.proto", garden},
	{"garden/v1/plants.proto", "syntax = \"proto3\";\npackage garden.v1;\nimport public \"garden/v1/seeds.proto\";\nmessage Tree {}\n"},
	{"garden/v1/seeds.proto", "syntax = \"proto3\";\npackage garden.v1;\nmessage Plant { Plant parent = 1; }\nmessage Weed {}\n"},
	{"garden/v1/tools.proto", "syntax = \"proto3\";\npackage garden.v1;\nmessage Tool {}\n"},
	{"garden/v1/zones.proto", `syntax = "proto3";
package garden.v1;
import "google/api/resource.proto";
option (google.api.resource_definition) = { type: "garden.example.com/Bed" pattern: "beds/{bed}" };
message Zone {}
`},
}

func annotation(t *testing.T, path string) File {
	t.Helper()
	data, err := os.ReadFile("../refgrpc/proto/" + path)
	if err != nil {
		t.Fatal(err)
	}
	return File{path, string(data)}
}

func gardenSpec(t *testing.T) ([]File, *Spec) {
	t.Helper()
	files := append(slices.Clone(gardenFiles), annotation(t, "google/api/field_behavior.proto"), annotation(t, "google/api/resource.proto"))
	s, err := Compile(files)
	if err != nil {
		t.Fatal(err)
	}
	return files, s
}

func TestCut(t *testing.T) {
	files, s := gardenSpec(t)
	out, err := s.Cut(files, []string{"garden.v1.Garden/GetBed"})
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, f := range out {
		paths = append(paths, f.Path)
		if !strings.HasPrefix(f.Text, Notice+"\n") || strings.Count(f.Text, Notice) != 1 {
			t.Errorf("%s does not say that it was cut", f.Path)
		}
	}
	if want := []string{"garden/v1/garden.proto", "garden/v1/plants.proto", "garden/v1/seeds.proto", "garden/v1/zones.proto", "google/api/field_behavior.proto", "google/api/resource.proto"}; !slices.Equal(paths, want) {
		t.Errorf("the files are %q", paths)
	}
	want := Notice + `
// A licence.

syntax = "proto3";

package garden.v1;

import "garden/v1/plants.proto";
import "garden/v1/zones.proto";
import "google/api/field_behavior.proto";
import "google/api/resource.proto";
import "google/protobuf/empty.proto";

// Keeps a garden.
service Garden {
  // Gives a bed.
  rpc GetBed(GetBedRequest) returns (Bed);
}

// Asks for a bed.
message GetBedRequest {
  string name = 1 [(google.api.field_behavior) = REQUIRED, (google.api.resource_reference) = { type: "garden.example.com/Bed" }];
}

 message Bed { // two on one line
  // What grows there.
  repeated Plant plants = 1;
  map<string, Soil> soils = 2;
  message Edge { Stone stone = 1; }
}

enum Soil { SOIL_UNSPECIFIED = 0; }
message Stone {}
`
	if out[0].Text != want {
		t.Errorf("the root is\n%s", out[0].Text)
	}
	texts := map[string]string{}
	for _, f := range out {
		texts[f.Path] = f.Text
	}
	for path, gone := range map[string]string{"garden/v1/plants.proto": "Tree", "garden/v1/seeds.proto": "Weed", "garden/v1/zones.proto": "Zone", "google/api/resource.proto": "java_package"} {
		if strings.Contains(texts[path], gone) {
			t.Errorf("%s still has %s", path, gone)
		}
	}
	// It stands by itself, and it can be cut again.
	small, err := Compile(out)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := small.Files.FindDescriptorByName("garden.v1.Plant"); err != nil {
		t.Error(err)
	}
	again, err := small.Cut(out, []string{"garden.v1.Garden/GetBed"})
	if err != nil || !slices.Equal(again, out) {
		t.Errorf("cut again it is\n%v, %v", again, err)
	}
	// A file that defines a resource which no field names is not needed.
	if out, err := s.Cut(files, []string{"garden.v1.Garden/Water"}); err != nil || len(out) != 2 || out[1].Path != "garden/v1/tools.proto" {
		t.Errorf("got %+v, %v", out, err)
	}
	for _, id := range []string{"garden.v1.Garden/Sing", "garden.v1.Bed/x", ""} {
		if _, err := s.Cut(files, []string{id}); err == nil {
			t.Errorf("%q was found", id)
		}
	}
	if _, err := s.Cut(files, nil); err == nil {
		t.Error("nothing was asked for, and there is a subset")
	}
}

// An extend block keeps the options in use and no others, because those can need messages that are gone.
func TestCutOptions(t *testing.T) {
	files := []File{{"a/a.proto", `syntax = "proto3";
package a;
import "a/options.proto";
service S { option (label) = "x"; rpc Get(M) returns (M); }
message M { oneof one { option (group) = {}; string a = 1; } Kind kind = 2; }
enum Kind { KIND_UNSPECIFIED = 0 [(value) = 1]; }
`}, {"a/options.proto", `syntax = "proto3";
package a;
import "google/protobuf/descriptor.proto";
extend google.protobuf.ServiceOptions {
  string label = 50001;
  Other other = 50002;
}
extend google.protobuf.OneofOptions { Group group = 50001; }
extend google.protobuf.EnumValueOptions { int32 value = 50001; }
extend google.protobuf.MethodOptions { Other never = 50001; }
message Group { Inner inner = 1; }
message Inner {}
message Other {}
`}}
	s, err := Compile(files)
	if err != nil {
		t.Fatal(err)
	}
	out, err := s.Cut(files, []string{"a.S/Get"})
	if err != nil {
		t.Fatal(err)
	}
	want := Notice + `
syntax = "proto3";
package a;
import "google/protobuf/descriptor.proto";
extend google.protobuf.ServiceOptions {
  string label = 50001;
}
extend google.protobuf.OneofOptions { Group group = 50001; }
extend google.protobuf.EnumValueOptions { int32 value = 50001; }
message Group { Inner inner = 1; }
message Inner {}
`
	if out[1].Text != want {
		t.Errorf("got\n%s", out[1].Text)
	}
	if _, err := Compile(out); err != nil {
		t.Error(err)
	}
}

// An option of a oneof and one of a value bring their messages with them.
func TestCutFollowsEveryOption(t *testing.T) {
	const options = `syntax = "proto3";
package a;
import "google/protobuf/descriptor.proto";
extend google.protobuf.OneofOptions { Group group = 50001; }
extend google.protobuf.EnumValueOptions { Label label = 50001; }
message Group { bool on = 1; }
message Label { bool on = 1; }
`
	files := []File{{"a/a.proto", `syntax = "proto3";
package a;
import "a/options.proto";
service S { rpc Get(M) returns (M); rpc Other(N) returns (N); }
message M { oneof one { option (group) = {on: true}; string a = 1; } }
message N { Kind kind = 1; }
enum Kind { KIND_UNSPECIFIED = 0 [(label) = {on: true}]; }
`}, {"a/options.proto", options}}
	s, err := Compile(files)
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string][2]string{"a.S/Get": {"message Group", "message Label"}, "a.S/Other": {"message Label", "message Group"}} {
		out, err := s.Cut(files, []string{id})
		if err != nil || len(out) != 2 {
			t.Errorf("%s: %v, %v", id, out, err)
			continue
		}
		if !strings.Contains(out[1].Text, want[0]) || strings.Contains(out[1].Text, want[1]) {
			t.Errorf("%s: got\n%s", id, out[1].Text)
		}
	}
}

// A type of resource is declared by a message too. The field that names it is judged by its patterns, so they stay, and with
// them the message, which needs its own. What the fields of that message refer to is judged by nobody.
func TestCutKeepsThePatternsOfANamedResource(t *testing.T) {
	files := []File{{"a/a.proto", `syntax = "proto3";
package a;
import "a/b.proto";
import "google/api/resource.proto";
service S { rpc Get(M) returns (N); rpc List(L) returns (N); rpc Plain(N) returns (N); }
message M { string name = 1 [(google.api.resource_reference).type = "x.com/Bed"]; }
message L { string parent = 1 [(google.api.resource_reference).child_type = "x.com/Bed"]; string shed = 2 [(google.api.resource_reference).type = "x.com/Shed"]; }
message N {}
`}, {"a/b.proto", `syntax = "proto3";
package a;
import "google/api/resource.proto";
message Bed {
  option (google.api.resource) = { type: "x.com/Bed" pattern: "gardens/{garden}/beds/{bed}" };
  Soil soil = 1;
  string gardener = 2 [(google.api.resource_reference).type = "x.com/Gardener"];
}
message Soil {}
message Gardener { option (google.api.resource) = { type: "x.com/Gardener" pattern: "gardeners/{gardener}" }; }
message Outer { message Shed { option (google.api.resource) = { type: "x.com/Shed" pattern: "sheds/{shed}" }; } }
`}, annotation(t, "google/api/resource.proto")}
	s, err := Compile(files)
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{"a.S/Get": "a.Bed a.Soil", "a.S/List": "a.Bed a.Outer a.Soil", "a.S/Plain": ""} {
		out, err := s.Cut(files, []string{id})
		if err != nil {
			t.Fatal(err)
		}
		small, err := Compile(out)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, name := range []string{"a.Bed", "a.Gardener", "a.Outer", "a.Soil"} {
			if _, err := small.Files.FindDescriptorByName(protoreflect.FullName(name)); err == nil {
				got = append(got, name)
			}
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%s: got %q, want %q", id, got, want)
		}
		if hasPattern := slices.ContainsFunc(out, func(f File) bool { return strings.Contains(f.Text, "gardens/{garden}/beds/{bed}") }); hasPattern != (want != "") {
			t.Errorf("%s: the pattern is there: %t", id, hasPattern)
		}
		if again, err := small.Cut(out, []string{id}); err != nil || !slices.Equal(again, out) {
			t.Errorf("%s: cut again it is\n%v, %v", id, again, err)
		}
	}
}

// A licence wants its header to stay with every copy, wherever the file has it.
func TestCutKeepsTheLicenceHeader(t *testing.T) {
	const header = "// Copyright 2026 Example\n//\n// Licensed under the Apache License, Version 2.0.\n"
	const rest = "service S { rpc Get(M) returns (M); }\nmessage M {}\n"
	for name, tc := range map[string]struct{ text, want string }{
		"before syntax":              {header + "\nsyntax = \"proto3\";\n\n// Names.\noption go_package = \"x\";\npackage a;\n" + rest, header + "\nsyntax = \"proto3\";\n\npackage a;\n" + rest},
		"before an option":           {"syntax = \"proto3\";\n\n" + header + "\n// Names.\noption go_package = \"x\";\n\npackage a;\n" + rest, "syntax = \"proto3\";\n\n" + header + "\npackage a;\n" + rest},
		"behind a line of its own":   {"syntax = \"proto3\";\n\n// Shelves.\n" + header + "\noption go_package = \"x\";\npackage a;\n" + rest, "syntax = \"proto3\";\n\n// Shelves.\n" + header + "package a;\n" + rest},
		"at the option itself":       {"syntax = \"proto3\";\n" + header + "option go_package = \"x\";\npackage a;\n" + rest, "syntax = \"proto3\";\n" + header + "package a;\n" + rest},
		"between two other comments": {"syntax = \"proto3\";\npackage a;\n\n// One.\n\n" + header + "\n// Two.\nmessage Gone {}\n" + rest, "syntax = \"proto3\";\npackage a;\n\n" + header + rest},
		"as one comment":             {"syntax = \"proto3\";\n/* SPDX-License-Identifier: MIT */\nimport \"google/protobuf/any.proto\";\npackage a;\nimport \"a/gone.proto\";\n" + rest, "syntax = \"proto3\";\n/* SPDX-License-Identifier: MIT */\nimport \"google/protobuf/any.proto\";\npackage a;\n" + rest},
		"behind a byte order mark":   {"\ufeff" + header + "syntax = \"proto3\";\noption go_package = \"x\";\npackage a;\n" + rest, header + "syntax = \"proto3\";\npackage a;\n" + rest},
	} {
		files := []File{{"a/a.proto", tc.text}, {"a/gone.proto", "syntax = \"proto3\";"}}
		s, err := Compile(files)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		out, err := s.Cut(files, []string{"a.S/Get"})
		if err != nil || out[0].Text != Notice+"\n"+tc.want {
			t.Errorf("%s: got %v\n%s", name, err, out[0].Text)
			continue
		}
		small, err := Compile(out)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if again, err := small.Cut(out, []string{"a.S/Get"}); err != nil || !slices.Equal(again, out) {
			t.Errorf("%s: cut again it is\n%v, %v", name, again, err)
		}
	}
}

func TestNamesALicence(t *testing.T) {
	for text, want := range map[string]bool{
		"// Copyright 2026 A\n": true, "/*\n * Licensed under MIT\n */": true, "x // SPDX-License-Identifier: MIT": true, "// Permission is hereby granted, free of charge": true, "// (c) 2026 A. All rights reserved.": true,
		"// Whether the user has a licence.\nmessage Licence {}": false, "message Copyright {}": false, "": false,
	} {
		if got := NamesALicence(text); got != want {
			t.Errorf("%q: %v", text, got)
		}
	}
}

func TestHead(t *testing.T) {
	h, err := Head(garden)
	if err != nil || h.Package != "garden.v1" || len(h.Imports) != 6 || h.Imports[0] != "garden/v1/plants.proto" {
		t.Errorf("got %+v, %v", h, err)
	}
	for _, text := range []string{"<html>", "syntax = ", `{"openapi": "3.0.0"}`} {
		if _, err := Head(text); err == nil {
			t.Errorf("%s was read", text)
		}
	}
	if !InLibrary("google/protobuf/any.proto") || InLibrary("google/api/http.proto") {
		t.Error("what is in the library is wrong")
	}
}
