package specs

import (
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/protospec"
)

const depotRepo = "https://raw.githubusercontent.com/example/apis/" + oldCommit + "/"

const (
	depotFile  = "depot/v1/depot.proto"
	getCrate   = "depot.v1.Depot/GetCrate"
	listCrates = "depot.v1.Depot/ListCrates"
	loadCrates = "depot.v1.Depot/Load"
)

// depotFiles are the .proto files of the reference emulator by the paths of their imports.
func depotFiles(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, name := range []string{depotFile, "google/api/annotations.proto", "google/api/field_behavior.proto", "google/api/http.proto", "google/api/resource.proto"} {
		data, err := os.ReadFile("../internal/refgrpc/proto/" + name)
		if err != nil {
			t.Fatal(err)
		}
		out[name] = string(data)
	}
	return out
}

// depotTool makes an emulator's folder for a scope, and a vendor on GitHub with some files.
func depotTool(t *testing.T, files map[string]string, ids ...string) (*Tool, *contract.Scope, web) {
	t.Helper()
	w := web{depotRepo + "LICENSE": textOf("Apache-2.0")}
	for name, text := range files {
		w[depotRepo+name] = text
	}
	tool, s, _ := emulator(t, w)
	write(t, tool.Dir, "harness.yaml", `{apiVersion: harness.ccf.dev/v1alpha1, kind: HarnessConfig, routes: [{spec: depot, hosts: [depot.example.com]}], requiredResponseHeaders: [], undeclaredParams: []}`)
	for _, id := range ids {
		s.Operations = append(s.Operations, contract.ScopeOperation{ID: id, Spec: "depot", Use: contract.UseRead, Docs: "https://example.com", Pagination: contract.PaginationNone, Errors: []int{401}})
	}
	saveScope(t, tool, s)
	return tool, s, w
}

var fromGitHub = &Source{Spec: "depot", URL: depotRepo + depotFile, Version: "1", Licence: "Apache-2.0"}

func TestPinProtobuf(t *testing.T) {
	ctx := context.Background()
	tool, s, w := depotTool(t, depotFiles(t), getCrate)
	if err := tool.Pin(ctx, s, fromGitHub); err != nil {
		t.Fatal(err)
	}
	first := contents(t, tool.Dir)
	subset := first["spec/depot.proto.txt"]
	if !strings.Contains(subset, "rpc GetCrate") || strings.Contains(subset, "rpc Load") || strings.Contains(subset, "ListCratesRequest {") || !strings.Contains(first["spec/depot.index.json"], loadCrates) || first["spec/depot.licence.txt"] == "" {
		t.Errorf("got %v", first)
	}
	lock, err := contract.ParseLock("spec.lock", []byte(first["spec.lock"]))
	if err != nil {
		t.Fatal(err)
	}
	if spec := lock.Specs[0]; spec.Format != contract.FormatProtobuf || spec.Source.Revision != oldCommit || spec.Source.Upstream != strings.Replace(depotRepo, oldCommit, "HEAD", 1)+depotFile || !spec.Vendored {
		t.Errorf("the lock has %+v", spec)
	}
	for name, again := range map[string]*Source{"the second time": fromGitHub, "by the lock": nil} {
		if err := tool.Pin(ctx, s, again); err != nil || !maps.Equal(contents(t, tool.Dir), first) {
			t.Errorf("%s: other files, %v", name, err)
		}
	}
	if err := tool.Verify(ctx, true); err != nil {
		t.Error(err)
	}
	// One byte of an import is enough.
	annotations := w[depotRepo+"google/api/annotations.proto"]
	w[depotRepo+"google/api/annotations.proto"] = annotations + "\n"
	isMismatch(t, "a changed import", tool.Verify(ctx, true), depotRepo+depotFile+": has the SHA-256")
	w[depotRepo+"google/api/annotations.proto"] = annotations
	// A scope that needs another subset, both ways.
	for name, ids := range map[string][]string{"one more": {getCrate, listCrates}, "another": {listCrates}} {
		other := *s
		other.Operations = nil
		for _, id := range ids {
			op := s.Operations[0]
			op.ID = id
			other.Operations = append(other.Operations, op)
		}
		saveScope(t, tool, &other)
		if err := tool.Verify(ctx, false); err == nil || !strings.Contains(err.Error(), "scope") {
			t.Errorf("%s: got %v", name, err)
		}
	}
	saveScope(t, tool, s)
	// A subset that was made for more than the scope has now.
	wide := *s
	wide.Operations = append(slices.Clone(s.Operations), s.Operations[0])
	wide.Operations[1].ID = listCrates
	saveScope(t, tool, &wide)
	if err := tool.Pin(ctx, &wide, nil); err != nil {
		t.Fatal(err)
	}
	saveScope(t, tool, s)
	isMismatch(t, "a subset with too much", tool.Verify(ctx, false), "spec/depot.proto.txt: was not made for the scope as it is now")
	if err := tool.Pin(ctx, s, nil); err != nil || !maps.Equal(contents(t, tool.Dir), first) {
		t.Errorf("pinned back it is another one: %v", err)
	}
	// Somebody edited the subset and wrote the hash of it.
	edited := strings.Replace(subset, "int64 weight = 5", "int32 weight = 5", 1)
	write(t, tool.Dir, "spec/depot.proto.txt", edited)
	write(t, tool.Dir, "spec.lock", strings.Replace(first["spec.lock"], contract.Sum([]byte(subset)), contract.Sum([]byte(edited)), 1))
	isMismatch(t, "an edited subset", tool.Verify(ctx, true), "spec/depot.proto.txt: the pinned specification gives a file with the SHA-256")
}

// A specification that is not in the repo is built again from what the lock pins.
func TestFetchProtobuf(t *testing.T) {
	ctx := context.Background()
	tool, s, _ := depotTool(t, depotFiles(t), getCrate)
	source := *fromGitHub
	source.NotVendored = true
	if err := tool.Pin(ctx, s, &source); err != nil {
		t.Fatal(err)
	}
	first := contents(t, tool.Dir)
	if err := os.Remove(filepath.Join(tool.Dir, "spec/depot.proto.txt")); err != nil {
		t.Fatal(err)
	}
	if err := tool.Fetch(ctx); err != nil || !maps.Equal(contents(t, tool.Dir), first) {
		t.Errorf("other files, %v", err)
	}
}

// The reference emulator is pinned like every other one, from the files beside it.
func TestTheReferenceIsPinned(t *testing.T) {
	const licenceURL = "https://raw.githubusercontent.com/googleapis/googleapis/172e6463a2dfae51c381cbeff940454b04f62bff/LICENSE"
	dir := "../internal/refgrpc"
	want := contents(t, dir)
	tool, _, _ := depotTool(t, nil)
	tool.Download = &Downloader{Root: "..", Transport: web{licenceURL: want["spec/depot.licence.txt"]}}
	write(t, tool.Dir, "harness.yaml", want["harness.yaml"])
	s, err := contract.ParseScope("scope.json", []byte(want["scope.json"]))
	if err != nil {
		t.Fatal(err)
	}
	if err := tool.Pin(context.Background(), s, &Source{Spec: "depot", URL: "internal/refgrpc/proto/" + depotFile, Version: "1", Licence: "Apache-2.0", LicenceText: licenceURL}); err != nil {
		t.Fatal(err)
	}
	for name, text := range contents(t, tool.Dir) {
		if name == "scope.json" { // is written by hand there
			continue
		}
		if os.Getenv("HARNESS_UPDATE") != "" {
			write(t, dir, name, text)
		} else if want[name] != text {
			t.Errorf("%s is another one: run the test with HARNESS_UPDATE=1", name)
		}
	}
}

// twoCalls are the files of a service whose GetCrate and Other have these REST calls.
func twoCalls(crate, other string) map[string]string {
	const rule = `syntax = "proto3"; package google.api; message HttpRule { string get = 2; }`
	const annotations = `syntax = "proto3"; package google.api; import "google/api/http.proto"; import "google/protobuf/descriptor.proto"; extend google.protobuf.MethodOptions { HttpRule http = 72295728; }`
	return map[string]string{"google/api/http.proto": rule, "google/api/annotations.proto": annotations, depotFile: fmt.Sprintf(`syntax = "proto3"; package depot.v1; import "google/api/annotations.proto";
		service Depot {
			rpc GetCrate(M) returns (M) { option (google.api.http) = { get: %q }; }
			rpc Other(M) returns (M) { option (google.api.http) = { get: %q }; }
			rpc Third(M) returns (M) { option (google.api.http) = { get: "/v2/{name=*}" }; }
		}
		message M { string name = 1; string other = 2; }`, crate, other)}
}

// Of two REST calls that one path fits the more specific one is meant, and when nobody calls either it is no matter.
func TestPinCallsThatOnePathFits(t *testing.T) {
	for name, tc := range map[string]struct{ crate, other, op string }{
		"a list and one of it": {"/v1/{name=depots/*/crates/**}", "/v1/{other=depots/*}/crates", getCrate},
		"in no scope":          {"/v1/{name=depots/*}", "/v1/{other=depots/*}", "depot.v1.Depot/Third"},
	} {
		tool, s, _ := depotTool(t, twoCalls(tc.crate, tc.other), tc.op)
		if err := tool.Pin(context.Background(), s, fromGitHub); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A file can come without a word of its licence. A subset that is in the repo is a copy of it, so somebody has to look.
func TestPinNamesAFileWithoutALicence(t *testing.T) {
	const header = "// Copyright 2026 Example. Licensed under the Apache License, Version 2.0.\n"
	for name, tc := range map[string]struct {
		root, rule  string
		notVendored bool
		want        []string
	}{
		"both have it":       {root: header, rule: "/* SPDX-License-Identifier: Apache-2.0 */"},
		"one has none":       {root: header, rule: "// Copied from the licensed files.\n", want: []string{"depot: google/api/http.proto says nothing of a copyright or a licence, and the subset in the repo has a copy of it: see that Apache-2.0 holds for it too"}},
		"none has it":        {want: []string{"depot: depot/v1/depot.proto and google/api/http.proto say nothing of a copyright or a licence, and the subset in the repo has a copy of them: see that Apache-2.0 holds for them too"}},
		"none, not vendored": {notVendored: true},
	} {
		files := twoCalls("/v1/{name=a/*}", "/v1/{name=b/*}")
		files[depotFile] = tc.root + files[depotFile]
		files["google/api/http.proto"] = tc.rule + files["google/api/http.proto"]
		files["google/api/annotations.proto"] = header + files["google/api/annotations.proto"]
		tool, s, _ := depotTool(t, files, getCrate)
		var got []string
		tool.Note = func(text string) {
			if strings.Contains(text, "nothing of a copyright") {
				got = append(got, text)
			}
		}
		source := *fromGitHub
		source.NotVendored = tc.notVendored
		if err := tool.Pin(context.Background(), s, &source); err != nil || !slices.Equal(got, tc.want) {
			t.Errorf("%s: got %q, %v", name, got, err)
		}
	}
}

func TestPinProtobufRefuses(t *testing.T) {
	const head = "syntax = \"proto3\";\npackage depot.v1;\n"
	service := func(messages string) string {
		return head + "service Depot { rpc GetCrate(M) returns (M); }\n" + messages
	}
	many := map[string]string{depotFile: service("message M {}")}
	for i := range maxProtoFiles {
		name := fmt.Sprintf("a/%d.proto", i)
		many[depotFile] = strings.Replace(many[depotFile], head, head+fmt.Sprintf("import %q;\n", name), 1)
		many[name] = "syntax = \"proto3\";"
	}
	for name, tc := range map[string]struct {
		files  map[string]string // nil: the depot's, after change
		change func(map[string]string)
		op     string
		url    string
		config string
		want   string
	}{
		"an import that is missing": {change: func(f map[string]string) { delete(f, "google/api/http.proto") },
			want: "google/api/annotations.proto imports google/api/http.proto, which has to be in the same repo at the same commit: " + depotRepo + "google/api/http.proto: the server answered 404"},
		"a folder that is not that of the package": {files: map[string]string{"protos/depot.proto": service("message M {}")}, url: depotRepo + "protos/depot.proto",
			want: depotRepo + "protos/depot.proto: is not in the folder of its package, depot/v1/"},
		"half of its name":                      {files: map[string]string{"mydepot/v1/depot.proto": service("message M {}")}, url: depotRepo + "mydepot/v1/depot.proto", want: "is not in the folder of its package"},
		"no package":                            {files: map[string]string{depotFile: "syntax = \"proto3\";"}, want: "is not in the folder of its package"},
		"a branch":                              {url: "https://raw.githubusercontent.com/example/apis/HEAD/" + depotFile, want: "HEAD is the newest commit of the default branch"},
		"a method that streams from the client": {op: loadCrates, want: loadCrates + ": takes a stream of requests, which the harness does not support"},
		"a method that there is not":            {op: "depot.v1.Depot/Burn", want: "depot.v1.Depot/Burn is not in the specification"},
		"a web page":                            {files: map[string]string{depotFile: "<html></html>"}, want: "is no .proto file that can be read"},
		"an import above the root":              {files: map[string]string{depotFile: head + "import \"../x.proto\";"}, want: "imports a file by a path that is not below the root"},
		"too many files":                        {files: many, want: "brings more than 200 files with it"},
		"a file that is too large":              {files: map[string]string{depotFile: service("message M {}") + "//" + strings.Repeat("x", maxProtoBytes)}, want: "has more than 20 MiB with what it imports"},
		"too large with an import":              {files: map[string]string{depotFile: head + "import \"a.proto\";", "a.proto": "//" + strings.Repeat("x", maxProtoBytes)}, want: "has more than 20 MiB with what it imports"},
		"what does not compile":                 {files: map[string]string{depotFile: service("")}, want: "the .proto files cannot be read"},
		"a group": {files: map[string]string{depotFile: strings.Replace(service("message M { optional group Old = 1 { optional string a = 1; } }"), "proto3", "proto2", 1)},
			want: "depot.v1.M.old is a group"},
		"an extension further down": {files: map[string]string{depotFile: strings.Replace(service("message M { repeated N n = 1; } message N { extensions 100 to 200; }"), "proto3", "proto2", 1)},
			want: "depot.v1.N can have extensions"},
		"two calls that nothing tells apart": {files: twoCalls("/v1/{name=depots/*}", "/v1/{other=depots/*}"),
			want: "depot.v1.Depot/GetCrate and depot.v1.Depot/Other have REST calls that one path fits, GET /v1/{name=depots/*} and /v1/{other=depots/*}, and nothing tells which is meant"},
		"two calls that say as much": {files: twoCalls("/v1/{name=depots/*}", "/v1/{name=*/crates}"), want: "nothing tells which is meant"},
		"a prefix":                   {config: `{spec: depot, prefix: /v1, `, want: "it takes no prefix, path or basePath"},
		"an envelope":                {config: `errorEnvelopes: { depot: { none: true } }, `, want: "takes none, because gRPC gives every error the same form"},
	} {
		files := tc.files
		if files == nil {
			files = depotFiles(t)
		}
		if tc.change != nil {
			tc.change(files)
		}
		op, source := tc.op, *fromGitHub
		if op == "" {
			op = getCrate
		}
		if tc.url != "" {
			source.URL = tc.url
		}
		tool, s, _ := depotTool(t, files, op)
		if tc.config != "" {
			text := contents(t, tool.Dir)["harness.yaml"]
			before := "{spec: depot, "
			if !strings.HasPrefix(tc.config, before) {
				before, tc.config = "requiredResponseHeaders", tc.config+"requiredResponseHeaders"
			}
			write(t, tool.Dir, "harness.yaml", strings.Replace(text, before, tc.config, 1))
		}
		tool.Download.Pause = 1
		before := contents(t, tool.Dir)
		if err := tool.Pin(context.Background(), s, &source); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v\nwant %s", name, err, tc.want)
		}
		if !maps.Equal(contents(t, tool.Dir), before) {
			t.Errorf("%s: something was written", name)
		}
	}
}

// A specification of another format still has to say what the vendor's errors look like.
func TestOnlyProtobufNeedsNoEnvelope(t *testing.T) {
	tool, s, w := depotTool(t, depotFiles(t), getCrate)
	w["https://example.com/openapi.yaml"] = "openapi: 3.0.3\ninfo: { title: t, version: \"1\" }\npaths: { /a: { get: { operationId: " + getCrate + ", responses: { 200: { description: ok } } } } }\n"
	err := tool.Pin(context.Background(), s, &Source{Spec: "depot", URL: "https://example.com/openapi.yaml", Version: "1", Licence: "Proprietary"})
	if err == nil || !strings.Contains(err.Error(), "harness.yaml has no error envelope for depot") {
		t.Errorf("got %v", err)
	}
}

// Before the download nobody knows whether a route without a prefix is right.
func TestARouteWithoutAPrefix(t *testing.T) {
	tool, s, _ := emulator(t, web{orgsURL: string(testdata(t, "orgs.yaml")), "https://example.com/LICENSE": mit}, "orgs/get")
	write(t, tool.Dir, "harness.yaml", strings.Replace(contents(t, tool.Dir)["harness.yaml"], ", prefix: /", "", 1))
	err := tool.Pin(context.Background(), s, &Source{Spec: "rest", URL: orgsURL, Version: "1", Licence: "MIT", LicenceText: "https://example.com/LICENSE"})
	if err == nil || !strings.Contains(err.Error(), "must have a prefix or a path") {
		t.Errorf("got %v", err)
	}
	if _, there := contents(t, tool.Dir)["spec.lock"]; there {
		t.Error("it was pinned all the same")
	}
}

func TestImportRoot(t *testing.T) {
	const query = "https://git.example.com/a%2Fb/depot/v1/x.proto?ref=1"
	for address, want := range map[string]string{
		depotRepo + depotFile:    depotRepo + "google/api/http.proto",
		query:                    "https://git.example.com/a%2Fb/google/api/http.proto?ref=1",
		"protos/" + depotFile:    "protos/google/api/http.proto",
		"my protos/" + depotFile: "my protos/google/api/http.proto",
		depotFile:                "google/api/http.proto",
	} {
		at, name, err := importRoot(address, "depot.v1")
		if err != nil || at("google/api/http.proto") != want {
			t.Errorf("%s: %v", address, err)
		}
		if !strings.HasPrefix(name, "depot/v1/") {
			t.Errorf("%s: is imported as %s", address, name)
		}
	}
	if isProto("https://example.com/a.proto.yaml") || !isProto(query) || !isProto(depotFile) || isProto("specs/openapi.yaml") {
		t.Error("what is a .proto file")
	}
}

func TestCheckPlanOfProtobuf(t *testing.T) {
	d := &Downloader{Transport: web{}}
	for name, text := range depotFiles(t) {
		d.Transport.(web)[depotRepo+name] = text
	}
	data, err := d.Spec(context.Background(), depotRepo+depotFile)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		ids    []string
		field  string
		docs   string
		format string
		want   string
		ends   string
	}{
		"as it is":                    {ids: []string{getCrate, listCrates}},
		"by the name of the .proto":   {ids: []string{listCrates}, field: "crates[].create_time"},
		"by the name in JSON":         {ids: []string{listCrates}, field: "crates[].createTime"},
		"a field further down":        {ids: []string{listCrates}, field: "crates[].size.width"},
		"the key of a map":            {ids: []string{listCrates}, field: "crates[].labels.owner"},
		"the answer itself":           {ids: []string{getCrate}, field: "crate.sealed"},
		"put deeper by the plugin":    {ids: []string{listCrates}, field: "depots[].crates[].size.width"},
		"beside the list":             {ids: []string{listCrates}, field: "crates.next_page_token"},
		"below a time":                {ids: []string{getCrate}, field: "crate.create_time.seconds"},
		"nothing below a time":        {ids: []string{getCrate}, field: "crate.create_time.year", want: "crate.create_time.year: the answer of"},
		"a field that is not there":   {ids: []string{getCrate}, field: "crate.colour", want: "subject organization: crate.colour: the answer of " + getCrate + " does not have it"},
		"a field below a text":        {ids: []string{getCrate}, field: "crate.name.first", want: "crate.name.first: the answer of"},
		"a method that there is not":  {ids: []string{"depot.v1.Depot/Burn"}, want: "operation depot.v1.Depot/Burn: is not in the specification depot", ends: "specification depot"},
		"without its package":         {ids: []string{"Depot/GetCrate"}, want: "specification depot. Its id is " + getCrate},
		"with a dot for the slash":    {ids: []string{"depot.v1.Depot.GetCrate"}, want: "specification depot. Its id is " + getCrate},
		"the method alone":            {ids: []string{"GetCrate"}, want: "specification depot. Its id is " + getCrate},
		"the end of a name":           {ids: []string{"epot/GetCrate"}, want: "The services of " + depotFile + " are depot.v1.Depot"},
		"a service that there is not": {ids: []string{"depot.v1.Yard/GetCrate"}, want: "specification depot. The services of " + depotFile + " are depot.v1.Depot"},
		"a short name of no method":   {ids: []string{"Depot/Burn"}, want: "operation Depot/Burn: is not in the specification depot", ends: "specification depot"},
		"a stream of requests":        {ids: []string{loadCrates}, want: "operation " + loadCrates + ": takes a stream of requests"},
		"errors without their source": {ids: []string{getCrate}, docs: "none", want: "the specification does not list the error 401, so errorDocs"},
		"another format":              {ids: []string{getCrate}, format: contract.FormatOpenAPI, want: "has the format protobuf, and the plan says openapi"},
	} {
		p := checkable(t)
		p.Vendor.Specs = p.Vendor.Specs[:1]
		p.Vendor.Specs[0] = contract.ManifestSpec{ID: "depot", Format: contract.FormatProtobuf, URL: depotRepo + depotFile, SHA256: contract.Sum(data)}
		if tc.format != "" {
			p.Vendor.Specs[0].Format = tc.format
		}
		p.Emulator.Operations = nil
		for _, id := range tc.ids {
			op := contract.ManifestOperation{ScopeOperation: contract.ScopeOperation{ID: id, Spec: "depot", Errors: []int{401}}, ErrorDocs: "https://example.com"}
			if tc.docs != "" {
				op.ErrorDocs = ""
			}
			p.Emulator.Operations = append(p.Emulator.Operations, op)
		}
		p.Subjects = p.Subjects[:1]
		p.Subjects[0].Fields = nil
		if tc.field != "" {
			p.Subjects[0].Fields = []contract.InputField{{Path: tc.field, From: tc.ids[:1]}}
		}
		err := d.CheckPlan(context.Background(), p, nothing)
		isMismatch(t, name, err, tc.want)
		if tc.ends != "" && !strings.HasSuffix(strings.TrimSpace(err.Error()), tc.ends) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

// Nobody can say what stands in a google.protobuf.Struct.
func TestFieldsOfAnOpenMessage(t *testing.T) {
	s, err := protospec.Compile([]protospec.File{{Path: "a.proto", Text: `syntax = "proto3"; import "google/protobuf/struct.proto"; import "google/protobuf/duration.proto";
message M { google.protobuf.Struct open = 1; google.protobuf.Duration closed = 2; }`}})
	if err != nil {
		t.Fatal(err)
	}
	m := s.Root.Messages().Get(0)
	if !hasField(m, []string{"open", "a", "b"}) || hasField(m, []string{"closed", "a"}) {
		t.Error("what is open")
	}
}

// The keys of a map are data, and what stands behind one is declared.
func TestFieldsInAMapOfMessages(t *testing.T) {
	s, err := protospec.Compile([]protospec.File{{Path: "a.proto", Text: `syntax = "proto3";
message M { map<string, Item> by = 1; map<string, string> labels = 2; }
message Item { int32 size = 1; map<string, Item> more = 2; }`}})
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]bool{"by": true, "by.red": true, "by.red.size": true, "by[].size": true, "by.size": true, "by.red.more.blue.size": true, "by.red.colour": false, "by[].colour": false, "by.red.size.x": false, "labels.env.x": true} {
		if got := hasField(s.Root.Messages().ByName("M"), strings.Split(path, ".")); got != want {
			t.Errorf("%s: %v", path, got)
		}
	}
}

func TestListOfProtobuf(t *testing.T) {
	var files []protospec.File
	for _, name := range slices.Backward(slices.Sorted(maps.Keys(depotFiles(t)))) {
		files = append(files, protospec.File{Path: name, Text: depotFiles(t)[name]})
	}
	slices.SortStableFunc(files, func(a, b protospec.File) int { return strings.Compare(a.Path, b.Path) }) // the depot comes first
	data, err := protospec.Join(files)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := read(data)
	if err != nil {
		t.Fatal(err)
	}
	all := doc.list()
	if op := all[getCrate]; len(all) != 4 || op.Method != "POST" || op.Path != "/"+getCrate || op.Summary != "Gives one crate." {
		t.Errorf("got %+v", all)
	}
	if doc.version("") != "depot.v1" || doc.version("7") != "7" || doc.format() != contract.FormatProtobuf {
		t.Error("the version or the format is wrong")
	}
}

func TestNearAMethod(t *testing.T) {
	const two = `syntax = "proto3"; package a.v1; message M {} service B { rpc Get(M) returns (M); rpc List(M) returns (M); } service C { rpc Get(M) returns (M); } service Empty {}`
	for text, wants := range map[string]map[string]string{
		two:                               {"Get": ". The services of a.proto are a.v1.B, a.v1.C", "List": ". Its id is a.v1.B/List", "v1.C.Get": ". Its id is a.v1.C/Get", "C/List": "", "a.v1.D/Get": ". The services of a.proto are a.v1.B, a.v1.C"},
		`syntax = "proto3"; message M {}`: {"C/Get": ". a.proto has no service"},
	} {
		spec, err := protospec.Compile([]protospec.File{{Path: "a.proto", Text: text}})
		if err != nil {
			t.Fatal(err)
		}
		for id, want := range wants {
			if got := (&protobuf{Spec: spec}).near(id); got != want {
				t.Errorf("%s: got %q", id, got)
			}
		}
	}
}
