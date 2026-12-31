package contract

import (
	"errors"
	"io/fs"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
)

// folder is a contract folder with one specification. Its parts can be changed before it is opened.
func folder() fstest.MapFS {
	const zeros = "0000000000000000000000000000000000000000"
	index := `{"format": "openapi", "operations": [{"id": "orgs/get", "method": "GET", "path": "/orgs/{org}"}]}`
	files := map[string]string{
		"spec/rest.json":        `{}`,
		"spec/rest.index.json":  index,
		"spec/rest.licence.txt": "MIT License",
		"scope.json": `{"apiVersion": "harness.ccf.dev/v1alpha1", "kind": "EmulatorScope", "plugin": "plugin-x",
			"manifest": {"commit": "` + zeros + `", "sha256": "` + Sum(nil) + `"},
			"operations": [{"id": "orgs/get", "spec": "rest", "use": "read", "docs": "https://example.com", "pagination": "none", "errors": []}],
			"requests": {}, "auth": ["pat"], "faults": []}`,
		"harness.yaml": `{apiVersion: harness.ccf.dev/v1alpha1, kind: HarnessConfig,
			routes: [{spec: rest, hosts: [api.example.com], prefix: /}],
			errorEnvelope: {schema: "#/components/schemas/error", template: {message: "{{.Message}}"}},
			requiredResponseHeaders: [], undeclaredParams: []}`,
		"spec.lock": `{apiVersion: harness.ccf.dev/v1alpha1, kind: SpecLock, specs: [{id: rest, format: openapi, version: "1",
			source: {url: "https://example.com/1", upstream: "https://example.com", revision: "", sha256: ` + Sum(nil) + `, bytes: 1},
			licence: {spdx: MIT, source: "", attribution: "", text: {url: "https://example.com/LICENSE", path: spec/rest.licence.txt, sha256: ` + Sum([]byte("MIT License")) + `}}, vendored: true, transforms: [], uncheckedPatterns: [],
			subset: {path: spec/rest.json, sha256: ` + Sum([]byte("{}")) + `}, index: {path: spec/rest.index.json, sha256: ` + Sum([]byte(index)) + `}}]}`,
	}
	out := fstest.MapFS{}
	for name, text := range files {
		out[name] = &fstest.MapFile{Data: []byte(strings.ReplaceAll(text, "\t", " "))}
	}
	return out
}

func TestOpen(t *testing.T) {
	f, err := Open(folder())
	if err != nil {
		t.Fatal(err)
	}
	if s := f.Specs["rest"]; s == nil || len(s.Index.Operations) != 1 || string(s.SubsetData) != "{}" || s.Version != "1" {
		t.Errorf("got %+v", s)
	}
	if want := Sum(folder()["scope.json"].Data); f.ScopeSHA256 != want {
		t.Errorf("the scope's hash is %s, want %s", f.ScopeSHA256, want)
	}
}

// A call reaches an operation only when a route leads to its path, with what servers has before it.
func TestARouteThatLeadsNowhere(t *testing.T) {
	for route, reaches := range map[string]bool{"prefix: /": true, "prefix: /orgs": true, "prefix: /v2": false, "prefix: /org": false, `path: "/orgs"`: false} {
		m := folder()
		m["harness.yaml"].Data = []byte(strings.Replace(string(m["harness.yaml"].Data), "prefix: /", route, 1))
		if _, err := Open(m); (err == nil) != reaches || err != nil && !strings.Contains(err.Error(), "no route of rest in harness.yaml leads to its path, /orgs/{org}") {
			t.Errorf("%s: %v", route, err)
		}
	}
}

func TestOptionalSlashes(t *testing.T) {
	for op, want := range map[string]string{"orgs/get": "", "orgs/gte": "harness.yaml: optionalSlashes[0]: no OpenAPI specification has orgs/gte", "Query.organization": "no OpenAPI specification has Query.organization"} {
		m := folder()
		m["harness.yaml"].Data = []byte(strings.Replace(string(m["harness.yaml"].Data), "undeclaredParams: []", `undeclaredParams: [], optionalSlashes: [{op: `+op+`, docs: "https://example.com"}]`, 1))
		if _, err := Open(m); (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", op, err, want)
		}
	}
}

// Only a GraphQL specification can have an envelope without a schema, and one with a schema fits OpenAPI only.
func TestEnvelopeOfAFormat(t *testing.T) {
	m := folder()
	config := string(m["harness.yaml"].Data)
	for envelope, want := range map[string]string{
		`{ template: { message: "{{.Message}}" } }`: "errorEnvelopes.rest: schema is missing", `{ none: true }`: "", `{ schema: "#/components/schemas/x", template: { message: "x" } }`: "",
		`{ template: { message: "{{.Other}}" } }`: "errorEnvelopes.rest.template.message: may hold", `{ template: {} }`: "errorEnvelopes.rest",
	} {
		m["harness.yaml"].Data = []byte(strings.Replace(config, "requiredResponseHeaders", "errorEnvelopes: { rest: "+envelope+" }, requiredResponseHeaders", 1))
		if _, err := Open(m); (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v", envelope, err)
		}
	}
	own := SpecEnvelope{Schema: "#/components/schemas/x", Template: map[string]any{"message": "x"}}
	if own.Fits(FormatGraphQL) == nil || own.Fits(FormatOpenAPI) != nil {
		t.Error("an envelope with a schema fits the wrong format")
	}
}

// The first issue of an emulator can be one that only sets up its folder.
func TestOpenAnEmptyScope(t *testing.T) {
	m := folder()
	cut := func(name, pattern, with string) {
		m[name].Data = regexp.MustCompile(pattern).ReplaceAll(m[name].Data, []byte(with))
	}
	cut("scope.json", `"operations": \[.*\]}?,\s+"requests"`, `"operations": [], "requests"`)
	cut("harness.yaml", `routes: \[.*\],\n`, "routes: [],\n")
	cut("spec.lock", `(?s)specs: \[.*\]\}`, "specs: []}")
	f, err := Open(m)
	if err != nil || len(f.Specs)+len(f.Scope.Operations)+len(f.Config.Routes) != 0 {
		t.Errorf("got %+v, %v", f, err)
	}
}

func TestOpenWithScope(t *testing.T) {
	m := folder()
	scope := []byte(strings.Replace(string(m["scope.json"].Data), "plugin-x", "plugin-y", 1))
	delete(m, "scope.json")
	f, err := OpenWithScope(m, scope)
	if err != nil || f.Scope.Plugin != "plugin-y" || f.ScopeSHA256 != Sum(scope) {
		t.Errorf("got %+v, %v", f, err)
	}
	if _, err := OpenWithScope(m, []byte(strings.Replace(string(scope), "orgs/get", "orgs/list", 1))); err == nil {
		t.Error("a scope that the specifications do not have is accepted")
	}
}

func TestOpenRefuses(t *testing.T) {
	edit := func(name, from, to string) func(fstest.MapFS) {
		return func(m fstest.MapFS) {
			text := string(m[name].Data)
			if strings.Count(text, from) == 0 {
				panic(from + " is not in " + name)
			}
			m[name].Data = []byte(strings.ReplaceAll(text, from, to))
		}
	}
	for want, change := range map[string]func(fstest.MapFS){
		"scope.json: operations[0].use: must be read":                                     edit("scope.json", `"read"`, `"write"`),
		"scope.json: operations[0]: orgs/list is not in the specification rest":           edit("scope.json", "orgs/get", "orgs/list"),
		"scope.json: operations[0]: spec.lock does not have the specification web":        edit("scope.json", `"spec": "rest"`, `"spec": "web"`),
		"harness.yaml: routes[0]: spec.lock does not have the specification web":          edit("harness.yaml", "spec: rest", "spec: web"),
		"operations[0]: harness.yaml has no route to the specification rest":              edit("harness.yaml", "spec: rest", "spec: web"),
		"harness.yaml: rateLimit is missing, and the scope lists the fault rate-limit":    edit("scope.json", `"faults": []`, `"faults": ["rate-limit"]`),
		"spec/rest.json: has the SHA-256 " + Sum([]byte("{ }")) + ", and spec.lock says ": edit("spec/rest.json", "{}", "{ }"),
		"spec/rest.index.json: has the SHA-256 ":                                          edit("spec/rest.index.json", "orgs/get", "orgs/got"),
		"spec/rest.json: is not vendored, so harness spec fetch has to build it first": func(m fstest.MapFS) {
			delete(m, "spec/rest.json")
			edit("spec.lock", "vendored: true", "vendored: false")(m)
		},
		"spec/rest.licence.txt: has the SHA-256 ":    edit("spec/rest.licence.txt", "MIT", "ISC"),
		"spec/rest.licence.txt: file does not exist": func(m fstest.MapFS) { delete(m, "spec/rest.licence.txt") },
		"spec/rest.json: file does not exist":        func(m fstest.MapFS) { delete(m, "spec/rest.json") },
		"spec.lock: file does not exist":             func(m fstest.MapFS) { delete(m, "spec.lock") },
		"harness.yaml: is a symbolic link":           func(m fstest.MapFS) { m["harness.yaml"].Mode = fs.ModeSymlink },
	} {
		m := folder()
		change(m)
		if _, err := Open(m); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("got %v\nwant %s", err, want)
		}
	}
	m := folder()
	m["spec/rest.json"].Data = []byte("{ }")
	_, err := Open(m)
	if _, ok := errors.AsType[*MismatchError](err); !ok {
		t.Errorf("a changed subset gives %T", err)
	}
}

func TestDescribedAnswersOfNobody(t *testing.T) {
	for op, want := range map[string]string{"orgs/get": "", "orgs/gte": "harness.yaml: answers[0]: no OpenAPI specification has orgs/gte"} {
		m := folder()
		m["harness.yaml"].Data = []byte(strings.Replace(string(m["harness.yaml"].Data), "undeclaredParams: []", `undeclaredParams: [], answers: [{op: `+op+`, status: 200, name: X, schema: {type: object}, docs: "https://example.com"}]`, 1))
		if _, err := Open(m); (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", op, err, want)
		}
	}
}

func TestCorrectionsOfNoSpecification(t *testing.T) {
	for spec, want := range map[string]string{"rest": "", "rets": "harness.yaml: corrections[0]: spec: spec.lock has no OpenAPI specification rets", "graphql": "has no OpenAPI specification graphql"} {
		m := folder()
		m["harness.yaml"].Data = []byte(strings.Replace(string(m["harness.yaml"].Data), "undeclaredParams: []", `undeclaredParams: [], corrections: [{spec: `+spec+`, at: "#/components/schemas/x", schema: {type: object}, instead: is wrong, docs: "https://example.com"}]`, 1))
		if _, err := Open(m); (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", spec, err, want)
		}
	}
}
