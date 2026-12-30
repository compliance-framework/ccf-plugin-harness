package contract

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/fstest"
)

// protobufFolder is folder with a protobuf specification beside the present one: depot.v1.Depot has GetCrate, a list with
// a REST form and a method that takes a stream. Both of the first are in the scope.
func protobufFolder() fstest.MapFS {
	m := folder()
	index := `{"format": "protobuf", "operations": [
		{"id": "depot.v1.Depot/GetCrate", "method": "POST", "path": "/depot.v1.Depot/GetCrate"},
		{"id": "depot.v1.Depot/ListCrates", "method": "POST", "path": "/depot.v1.Depot/ListCrates", "rest": [{"method": "GET", "path": "/v1/{parent=depots/*}/crates"}]},
		{"id": "depot.v1.Depot/Load", "method": "POST", "path": "/depot.v1.Depot/Load", "stream": "client"}]}`
	addSpec(m, "depot", index)
	replace(m, "harness.yaml", "routes: [", "routes: [{spec: depot, hosts: [depot.example.com]}, ")
	replace(m, "scope.json", `"operations": [`, `"operations": [
		{"id": "depot.v1.Depot/GetCrate", "spec": "depot", "use": "read", "docs": "https://example.com", "pagination": "none", "errors": []},
		{"id": "depot.v1.Depot/ListCrates", "spec": "depot", "use": "read", "docs": "https://example.com", "pagination": "cursor-param", "errors": []}, `)
	return m
}

// addSpec puts a protobuf specification into a folder and its lock.
func addSpec(m fstest.MapFS, id, index string) {
	m["spec/"+id+".proto.txt"] = &fstest.MapFile{Data: []byte("x")}
	m["spec/"+id+".index.json"] = &fstest.MapFile{Data: []byte(index)}
	m["spec/"+id+".licence.txt"] = m["spec/rest.licence.txt"]
	replace(m, "spec.lock", "specs: [", `specs: [{id: `+id+`, format: protobuf, version: "1",
			source: {url: "https://example.com/1", upstream: "https://example.com", revision: "", sha256: `+Sum(nil)+`, bytes: 1},
			licence: {spdx: MIT, source: "", attribution: "", text: {url: "https://example.com/LICENSE", path: spec/`+id+`.licence.txt, sha256: `+Sum([]byte("MIT License"))+`}}, vendored: true, transforms: [], uncheckedPatterns: [],
			subset: {path: spec/`+id+`.proto.txt, sha256: `+Sum([]byte("x"))+`}, index: {path: spec/`+id+`.index.json, sha256: `+Sum([]byte(index))+`}},
			`)
}

func replace(m fstest.MapFS, name, from, to string) {
	text := string(m[name].Data)
	if strings.Count(text, from) != 1 {
		panic(fmt.Sprintf("%s has %q %d times", name, from, strings.Count(text, from)))
	}
	m[name] = &fstest.MapFile{Data: []byte(strings.ReplaceAll(strings.Replace(text, from, to, 1), "\t", " "))}
}

func TestProtobufFolder(t *testing.T) {
	f, err := Open(protobufFolder())
	if err != nil {
		t.Fatal(err)
	}
	if !f.UsesProtobuf() || f.Specs["depot"].Subset.Path != "spec/depot.proto.txt" {
		t.Errorf("got %+v", f.Specs["depot"].LockedSpec)
	}
	if plain, err := Open(folder()); err != nil || plain.UsesProtobuf() {
		t.Errorf("a folder without one: %v", err)
	}
	for name, tc := range map[string]struct{ file, from, to, want string }{
		"a prefix":                   {"harness.yaml", "hosts: [depot.example.com]", "hosts: [depot.example.com], prefix: /", "routes[0]: depot is a protobuf specification, which knows its own paths"},
		"a base path":                {"harness.yaml", "hosts: [depot.example.com]", "hosts: [depot.example.com], basePath: /v2", "routes[0]: depot is a protobuf specification, which knows its own paths"},
		"no prefix for the other":    {"harness.yaml", "prefix: /", "endpointPrefix: /x", "routes[1]: must have a prefix or a path, and not both"},
		"one address twice":          {"harness.yaml", "hosts: [depot.example.com]}", "hosts: [depot.example.com]}, {spec: depot, hosts: [other.example.com]}", "routes[1]: has the address of routes[0]"},
		"an envelope":                {"harness.yaml", "requiredResponseHeaders", "errorEnvelopes: {depot: {none: true}}, requiredResponseHeaders", "errorEnvelopes.depot: a protobuf specification takes none"},
		"no envelope for the other":  {"harness.yaml", `errorEnvelope: {schema: "#/components/schemas/error", template: {message: "{{.Message}}"}},`, "", "errorEnvelopes: rest has no error envelope"},
		"a method that nobody has":   {"scope.json", "depot.v1.Depot/GetCrate", "depot.v1.Depot/GetBox", "depot.v1.Depot/GetBox is not in the specification depot"},
		"a stream of requests":       {"scope.json", "depot.v1.Depot/GetCrate", "depot.v1.Depot/Load", "depot.v1.Depot/Load takes a stream of requests"},
		"pages of another kind":      {"scope.json", "cursor-param", "link-header", "depot.v1.Depot/ListCrates has the pagination link-header"},
		"no limit for the other":     {"scope.json", `"faults": []`, `"faults": ["rate-limit"]`, "harness.yaml: rateLimit is missing"},
		"a specification of no lock": {"harness.yaml", "spec: depot", "spec: other", "routes[0]: must have a prefix or a path"},
	} {
		m := protobufFolder()
		replace(m, tc.file, tc.from, tc.to)
		if _, err := Open(m); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want %s", name, err, tc.want)
		}
	}
}

func TestTwoSpecificationsWithOneRESTPath(t *testing.T) {
	for name, tc := range map[string]struct{ host, more, path, method, want string }{
		"the same":               {"yard.example.com", "", "/v1/{name=depots/*}/crates", "GET", "yard.v1.Yard/ListCrates of yard and depot.v1.Depot/ListCrates of depot have one REST path, GET /v1/{name=depots/*}/crates and /v1/{parent=depots/*}/crates, at the proxy's address: give the route of one an endpointPrefix, such as { spec: depot, endpointPrefix: /depot, ... }"},
		"one that takes it too":  {"yard.example.com", "", "/v1/{name=**}", "GET", "have one REST path"},
		"with an endpointPrefix": {"yard.example.com", ", endpointPrefix: /yard", "/v1/{name=depots/*}/crates", "GET", ""},
		"the longer address":     {"yard.example.com", ", endpointPrefix: /v1", "/{name=depots/*}/crates", "GET", ""},
		"on the same host":       {"depot.example.com", ", endpointPrefix: /yard", "/v1/{name=depots/*}/crates", "GET", "on one host: nothing tells them apart"},
		"another method":         {"yard.example.com", "", "/v1/{name=depots/*}/crates", "POST", ""},
		"another path":           {"yard.example.com", "", "/v1/{name=yards/*}/crates", "GET", ""},
	} {
		m := protobufFolder()
		addSpec(m, "yard", `{"format": "protobuf", "operations": [{"id": "yard.v1.Yard/ListCrates", "method": "POST", "path": "/yard.v1.Yard/ListCrates", "rest": [{"method": "`+tc.method+`", "path": "`+tc.path+`"}]}]}`)
		replace(m, "harness.yaml", "routes: [", "routes: [{spec: yard, hosts: ["+tc.host+"]"+tc.more+"}, ")
		if _, err := Open(m); (err == nil) != (tc.want == "") || err != nil && !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want %q", name, err, tc.want)
		}
	}
	m := protobufFolder() // neither of the two is in the scope
	replace(m, "scope.json", "depot.v1.Depot/ListCrates", "depot.v1.Depot/Other")
	replace(m, "spec/depot.index.json", `"depot.v1.Depot/Load", "method": "POST", "path": "/depot.v1.Depot/Load", "stream": "client"`, `"depot.v1.Depot/Other", "method": "POST", "path": "/depot.v1.Depot/Other"`)
	index := string(m["spec/depot.index.json"].Data)
	m["spec.lock"].Data = []byte(strings.Replace(string(m["spec.lock"].Data), Sum(protobufFolder()["spec/depot.index.json"].Data), Sum([]byte(index)), 1))
	addSpec(m, "yard", `{"format": "protobuf", "operations": [{"id": "yard.v1.Yard/ListCrates", "method": "POST", "path": "/yard.v1.Yard/ListCrates", "rest": [{"method": "GET", "path": "/v1/{name=depots/*}/crates"}]}]}`)
	replace(m, "harness.yaml", "routes: [", "routes: [{spec: yard, hosts: [yard.example.com]}, ")
	if _, err := Open(m); err != nil {
		t.Errorf("two that nobody calls: %v", err)
	}
}

// A specification of another format can have the path of a REST call too, and nobody could tell whose call it is.
func TestARESTPathOfAnotherFormat(t *testing.T) {
	for name, tc := range map[string]struct {
		path  string
		other Route
		scope string
		want  string
	}{
		"the same path":           {"/orgs/{parent=*}", Route{Prefix: "/"}, "orgs/get", "harness.yaml: depot.v1.Depot/ListCrates of depot and orgs/get of rest have one REST path, GET /orgs/{parent=*} and /orgs/{org}, at the proxy's address: give the route of one an endpointPrefix"},
		"on the same host":        {"/orgs/{parent=*}", Route{Prefix: "/", Hosts: []string{"depot.example.com"}, EndpointPrefix: "/rest"}, "orgs/get", "on one host: nothing tells them apart"},
		"one that takes it too":   {"/{parent=**}", Route{Prefix: "/"}, "orgs/get", "have one REST path"},
		"the call is in no scope": {"/orgs/{parent=*}", Route{Prefix: "/"}, "", ""},
		"another path":            {"/v1/{parent=*}", Route{Prefix: "/"}, "orgs/get", ""},
		"another method":          {"/orgs/{parent=*}/all", Route{Prefix: "/"}, "orgs/get", ""},
		"a part that is a name":   {"/files/{name=*}", Route{Prefix: "/"}, "orgs/get", "GET /files/{name=*} and /files/{file}.json"},
		"below another prefix":    {"/orgs/{parent=*}", Route{Prefix: "/v2"}, "orgs/get", ""},
		"behind a base path":      {"/orgs/{parent=*}", Route{Prefix: "/", BasePath: "/api"}, "orgs/get", ""},
		"the base path is in it":  {"/api/orgs/{parent=*}", Route{Prefix: "/", BasePath: "/api"}, "orgs/get", "GET /api/orgs/{parent=*} and /api/orgs/{org}"},
		"behind an address":       {"/orgs/{parent=*}", Route{Prefix: "/", EndpointPrefix: "/rest"}, "orgs/get", ""},
		"the address is in it":    {"/{parent=**}", Route{Prefix: "/", EndpointPrefix: "/rest"}, "orgs/get", "GET /{parent=**} and /rest/orgs/{org}, at the proxy's address"},
		"GraphQL":                 {"/{parent=*}", Route{Spec: "graph", Path: "/graphql"}, "orgs/get", "POST /{parent=*} and /graphql"},
		"GraphQL elsewhere":       {"/v1/{parent=*}", Route{Spec: "graph", Path: "/graphql"}, "orgs/get", ""},
	} {
		method := "GET"
		if tc.other.Spec == "" {
			tc.other.Spec = "rest"
		} else {
			method = "POST"
		}
		if tc.other.Hosts == nil {
			tc.other.Hosts = []string{"api.example.com"}
		}
		f := &Folder{Scope: &Scope{}, Config: &Config{Routes: []Route{{Spec: "depot", Hosts: []string{"depot.example.com"}}, tc.other}}, Specs: map[string]*Spec{
			"depot": {LockedSpec: LockedSpec{Format: FormatProtobuf}, Index: &Index{Operations: []IndexOperation{{ID: "depot.v1.Depot/ListCrates", REST: []RESTForm{{Method: method, Path: tc.path}}}}}},
			"rest": {LockedSpec: LockedSpec{Format: FormatOpenAPI}, Index: &Index{Operations: []IndexOperation{
				{ID: "orgs/get", Method: "GET", Path: "/orgs/{org}"}, {ID: "orgs/all", Method: "POST", Path: "/orgs/{org}/all"}, {ID: "files/get", Method: "GET", Path: "/files/{file}.json"}}}},
			"graph": {LockedSpec: LockedSpec{Format: FormatGraphQL}, Index: &Index{}},
		}}
		for _, id := range []string{"orgs/get", "orgs/all", "files/get"} {
			if tc.scope != "" {
				f.Scope.Operations = append(f.Scope.Operations, ScopeOperation{ID: id, Spec: "rest"})
			}
		}
		var got []string
		f.checkRESTPaths(func(format string, args ...any) { got = append(got, fmt.Sprintf(format, args...)) })
		if all := strings.Join(got, "\n"); (all == "") != (tc.want == "") || !strings.Contains(all, tc.want) || len(got) > 1 && name != "one that takes it too" && name != "the address is in it" {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
	// Of two others the first route is meant, as ever.
	rest := func() *Spec {
		return &Spec{LockedSpec: LockedSpec{Format: FormatOpenAPI}, Index: &Index{Operations: []IndexOperation{{ID: "orgs/get", Method: "GET", Path: "/orgs/{org}"}}}}
	}
	f := &Folder{Scope: &Scope{Operations: []ScopeOperation{{ID: "orgs/get"}}}, Config: &Config{Routes: []Route{{Spec: "one", Prefix: "/"}, {Spec: "two", Prefix: "/"}, {Spec: "depot"}}},
		Specs: map[string]*Spec{"one": rest(), "two": rest(), "depot": {LockedSpec: LockedSpec{Format: FormatProtobuf}, Index: &Index{}}}}
	f.checkRESTPaths(func(format string, args ...any) { t.Errorf("two others: "+format, args...) })
}

func TestProtobufIndex(t *testing.T) {
	good := `{"format": "protobuf", "operations": [{"id": "a.B/C", "method": "POST", "path": "/a.B/C", "stream": "server", "rest": [{"method": "GET", "path": "/v1/{name=*}", "body": "*"}]}]}`
	x, err := ParseIndex("x", []byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if op, ok := x.Operation("a.B/C"); !ok || op.Stream != StreamServer || op.REST[0].Body != "*" {
		t.Errorf("got %+v", op)
	}
	if data, err := json.Marshal(IndexOperation{ID: "a"}); err != nil || strings.Contains(string(data), "stream") || strings.Contains(string(data), "rest") {
		t.Errorf("an operation of OpenAPI is %s, %v", data, err)
	}
	const method = "a method has the id <package>.<Service>/<Method>"
	for from, tc := range map[string][2]string{
		`"path": "/a.B/C"`: {`"path": "/a.B/D"`, method}, `"id": "a.B/C"`: {`"id": "C"`, method}, `"method": "POST"`: {`"method": "GET"`, method},
		`"server"`: {`"both"`, "stream: must be"}, `/v1/{name=*}`: {`/v1/{name`, "operations[0].rest[0].path: has a { without its }"}, `"format": "protobuf"`: {`"format": "openapi"`, "only a protobuf index has stream and rest"},
		good: {`{"format": "protobuf", "roots": {}}`, "a protobuf index has operations too"},
	} {
		if _, err := ParseIndex("x", []byte(strings.Replace(good, from, tc[0], 1))); err == nil || !strings.Contains(err.Error(), tc[1]) {
			t.Errorf("%s: got %v, want %s", tc[0], err, tc[1])
		}
	}
}

// Before a specification is pinned nobody knows its format, and what depends on it waits for Check.
func TestConfigWithoutAFormat(t *testing.T) {
	text := []byte("apiVersion: harness.ccf.dev/v1alpha1\nkind: HarnessConfig\nrequiredResponseHeaders: []\nundeclaredParams: []\nroutes: [{spec: a, hosts: [a.example.com]}, {spec: b, hosts: [b.example.com]}]\n")
	c, err := ParseConfigOf(ConfigFile, text, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Check(ConfigFile, func(string) string { return FormatProtobuf }); err != nil {
		t.Errorf("protobuf: %v", err)
	}
	err = c.Check(ConfigFile, func(string) string { return FormatOpenAPI })
	invalid, ok := errors.AsType[*InvalidError](err)
	if _, plain := ParseConfig(ConfigFile, text); !ok || plain == nil || invalid.Error() != plain.Error() || !strings.Contains(plain.Error(), "routes[0]: must have a prefix or a path") || !strings.Contains(plain.Error(), "a has no error envelope") {
		t.Errorf("openapi: %v, and %v", err, plain)
	}
	if _, err := ParseConfigOf(ConfigFile, []byte(strings.Replace(string(text), "spec: a,", "spec: a, prefix: /, path: /x,", 1)), func(string) string { return "" }); err == nil {
		t.Error("a prefix and a path were taken")
	}
}
