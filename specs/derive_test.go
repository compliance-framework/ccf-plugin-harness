package specs

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

var update = flag.Bool("update", false, "write the golden files")

const envelope = "#/components/schemas/error"

func testdata(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	if *update {
		if err := os.WriteFile(filepath.Join("testdata", name), got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if want := testdata(t, name); !bytes.Equal(got, want) {
		t.Errorf("%s differs; go test ./specs -update writes it. Got\n%s", name, got)
	}
}

func scoped(ids ...string) []contract.ScopeOperation {
	var out []contract.ScopeOperation
	for _, id := range ids {
		out = append(out, contract.ScopeOperation{ID: id, Spec: "rest"})
	}
	return out
}

func TestDerive(t *testing.T) {
	data := testdata(t, "example.json")
	d, err := Derive(data, scoped("orgs/get", "repos/get-content"), envelope)
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "subset.golden.json", d.Subset)
	golden(t, "index.golden.json", d.Index)
	if want := []string{"/paths/~1repos~1{repo}~1contents~1{path}/get/parameters/0/schema/pattern"}; !slices.Equal(d.UncheckedPatterns, want) {
		t.Errorf("unchecked patterns %v, want %v", d.UncheckedPatterns, want)
	}
	if _, err := contract.ParseIndex("index.json", d.Index); err != nil {
		t.Error(err)
	}
	var subset struct{ Components map[string]map[string]any }
	if err := json.Unmarshal(d.Subset, &subset); err != nil {
		t.Fatal(err)
	}
	for kind, group := range subset.Components {
		if _, there := group["unused"]; there {
			t.Errorf("%s has what no scoped operation reaches", kind)
		}
	}
	again, err := Derive(data, scoped("repos/get-content", "orgs/get"), envelope)
	if err != nil || !bytes.Equal(d.Subset, again.Subset) || !bytes.Equal(d.Index, again.Index) {
		t.Errorf("the same scope in another order gives other bytes, %v", err)
	}
}

func TestDeriveReadsYAML(t *testing.T) {
	text := `
openapi: 3.0.3
info: { title: t, version: 2022-11-28 }
servers: [{ url: / }]
paths:
  /a: { get: { responses: { 200: { description: ok, content: { application/json: { schema: { $ref: "#/components/schemas/error" } } } } } } }
components: { schemas: { error: { type: object } } }
`
	d, err := Derive([]byte(text), scoped("GET /a"), envelope)
	if err != nil {
		t.Fatal(err)
	}
	index, err := contract.ParseIndex("index.json", d.Index)
	if err != nil || len(index.Operations) != 1 || index.Operations[0].Path != "/a" {
		t.Errorf("got %+v, %v", index, err)
	}
}

// The servers of an operation replace those of its path, and those the document's.
func TestServersOfAnOperation(t *testing.T) {
	text := `
openapi: 3.0.3
info: { title: t, version: "1" }
servers: [{ url: "https://x.example.com/v1" }]
paths:
  /a:
    get: { operationId: document, responses: { 200: { description: ok } } }
  /b:
    servers: [{ url: "https://y.example.com/v5/" }]
    get: { operationId: path, responses: { 200: { description: ok } } }
    put: { operationId: operation, servers: [{ url: "https://o.example.com/v9" }], responses: { 200: { description: ok } } }
components: { schemas: { error: { type: object } } }
`
	d, err := Derive([]byte(text), scoped("path"), envelope)
	if err != nil {
		t.Fatal(err)
	}
	index, err := contract.ParseIndex("index.json", d.Index)
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{"document": "/v1/a", "path": "/v5/b", "operation": "/v9/b"} {
		if op, _ := index.Operation(id); op.Path != want {
			t.Errorf("%s: %s, want %s", id, op.Path, want)
		}
	}
	if !strings.Contains(string(d.Subset), "y.example.com") {
		t.Error("the subset lost the servers of the path")
	}
}

// A host that is a placeholder keeps nobody from reading the specification, and a path that cannot be read does.
func TestAServerWithoutAHost(t *testing.T) {
	for server, want := range map[string]string{
		`{ url: "https://{agent}", variables: { agent: { default: "{your-agent-url}" } } }`:    "/a",
		`{ url: "https://{agent}/v1", variables: { agent: { default: "{your-agent-url}" } } }`: "/v1/a",
		`{ url: "{scheme}://x.example.com/v1/" }`:                                              "/v1/a",
		`{ url: "//{your host}:{port}/v1" }`:                                                   "/v1/a",
		`{ url: "/v1" }`:                                                                       "/v1/a",
		`{ url: "https://x.example.com/%zz" }`:                                                 "",
	} {
		d, err := document([]byte(`
openapi: 3.0.3
info: { title: t, version: "1" }
paths:
  /a: { get: { operationId: agent, servers: [` + server + `], responses: { 200: { description: ok } } } }
  /b: { get: { operationId: other, responses: { 200: { description: ok } } } }
`))
		if want == "" {
			if err == nil || !strings.Contains(err.Error(), "agent: the path of the first server cannot be read") {
				t.Errorf("%s: got %v", server, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", server, err)
		} else if got := d.operations["agent"].Path; got != want || d.operations["other"].Path != "/b" {
			t.Errorf("%s: got %s, want %s", server, got, want)
		}
	}
}

func TestDeriveRefuses(t *testing.T) {
	data := string(testdata(t, "example.json"))
	for want, change := range map[string][2]string{
		`the reference "other.json#/a" leaves the document`:                                                    {`"#/components/schemas/organization" }`, `"other.json#/a" }`},
		`the reference "https://example.com/a" leaves the document`:                                            {`"#/components/parameters/org"`, `"https://example.com/a"`},
		`"#/paths/~1status/get" is to something that is not a component`:                                       {`"#/components/schemas/organization" }`, `"#/paths/~1status/get" }`},
		"#/components/schemas/none does not exist":                                                             {`"#/components/schemas/folder"`, `"#/components/schemas/none"`},
		"#/components/schemas/part/properties/none does not exist":                                             {"properties/inner", "properties/none"},
		"orgs/get is not in the specification. Like it are GET /orgs/{org}, GET /repos/{repo}/contents/{path}": {`"repos/get-content"`, `"orgs/get"`},
		"the schema of the error envelope: " + envelope + " does not exist":                                    {`"error": { "type": "object"`, `"problem": { "type": "object"`},
		"the subset is not a valid OpenAPI document":                                                           {`"in": "path", "required": true, "schema"`, `"in": "path", "required": false, "schema"`},
		"is not OpenAPI 3": {`"openapi": "3.0.3"`, `"x-openapi": "3.0.3"`},
		"the specification is Swagger 2.0, and harness reads OpenAPI 3: convert it":                   {`"openapi": "3.0.3"`, `"swagger": "2.0"`},
		"leaves the document, and harness reads one file: bundle the specification into one, keep it": {`"#/components/schemas/organization" }`, `"other.json#/a" }`},
		"has no operation": {`"paths"`, `"x-paths"`},
		"cannot be read":   {`"openapi"`, `"openapi`},
	} {
		if !strings.Contains(data, change[0]) {
			t.Fatalf("%s is not in the example", change[0])
		}
		_, err := Derive([]byte(strings.Replace(data, change[0], change[1], 1)), scoped("orgs/get", "repos/get-content"), envelope)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("got %v\nwant %s", err, want)
		}
	}
	_, err := Derive([]byte(data), scoped("orgs/sso"), envelope)
	if unknown, ok := errors.AsType[*UnknownOperationError](err); !ok || unknown.ID != "orgs/sso" {
		t.Errorf("an operation that is not there gives %v", err)
	}
}

// Nobody can say which operation is meant by an id that two have, so each goes by its method and path, also in the subset.
func TestDeriveOfAnIDThatSeveralHave(t *testing.T) {
	get := func(id string) string {
		return `{"get": {"operationId": "` + id + `", "responses": {"200": {"description": "ok"}}}}`
	}
	data := `{"openapi": "3.0.3", "info": {"title": "t", "version": "1"}, "paths": {"/a": ` + get("list") + `, "/b": ` + get("list") + `, "/c": ` + get("other") + `}}`
	derived, err := Derive([]byte(data), scoped("GET /b", "other"), "")
	if err != nil {
		t.Fatal(err)
	}
	subset := derived.Subset
	if text := string(subset); strings.Contains(text, `"list"`) || !strings.Contains(text, `"/b"`) || !strings.Contains(text, `"other"`) || strings.Contains(text, `"/a"`) {
		t.Errorf("the subset is %s", text)
	}
	if again, err := Derive(subset, scoped("GET /b", "other"), ""); err != nil || string(again.Subset) != string(subset) {
		t.Errorf("the subset of the subset is %+v, %v", again, err)
	}
	if _, err := Derive([]byte(strings.Replace(data, `"other"`, `"GET /a"`, 1)), scoped("GET /b"), ""); err == nil || !strings.Contains(err.Error(), "GET /a and GET /c have one id, GET /a") {
		t.Errorf("an id that is the method and path of another gives %v", err)
	}
}

// A specification can have no form for its errors. Then nothing is asked of it.
func TestDeriveWithoutAnEnvelope(t *testing.T) {
	data := []byte(`{"openapi": "3.0.3", "info": {"title": "t", "version": "1"}, "paths": {"/a": {"get": {"operationId": "a/get", "responses": {"200": {"description": "ok"}}}}}}`)
	if _, err := Derive(data, scoped("a/get"), ""); err != nil {
		t.Error(err)
	}
	if _, err := Derive(data, scoped("a/get"), envelope); err == nil || !strings.Contains(err.Error(), "the schema of the error envelope") {
		t.Errorf("an envelope that is not there: %v", err)
	}
}

// References that lead back to themselves are an error, and no loop.
func TestDeriveOfALoop(t *testing.T) {
	data := []byte(`{"openapi": "3.0.3", "info": {"title": "t", "version": "1"}, "paths": {"/a/{b}": {"get": {"operationId": "a/get", "parameters": [{"$ref": "#/components/parameters/A"}], "responses": {"200": {"description": "ok"}}}}},
 "components": {"parameters": {"A": {"$ref": "#/components/parameters/B"}, "B": {"$ref": "#/components/parameters/A"}}}}`)
	done := make(chan error, 1)
	go func() { _, err := Derive(data, scoped("a/get"), ""); done <- err }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "leads back to itself") {
			t.Errorf("got %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("it does not end")
	}
}

// A refusal says what to do next.
func TestWhatIsLikeIt(t *testing.T) {
	d := &openAPI{operations: map[string]operation{}}
	for _, id := range []string{"users.user.ListUser", "users.user.GetUser", "orgs/list-members", "orgs/get", "teams/list", "GET /a"} {
		d.operations[id] = operation{}
	}
	for id, want := range map[string]string{
		"user.ListUser": "users.user.ListUser", "orgs/listMembers": "orgs/list-members", "org/get": "orgs/get", "teams.lists": "teams/list", "something/else": "", "a": "", "": "",
	} {
		if got := strings.Join(d.near(id), " "); got != want {
			t.Errorf("%s: got %q, want %q", id, got, want)
		}
	}
	if got := (&UnknownOperationError{ID: "x", Near: []string{"a", "b"}}).Error(); got != "x is not in the specification. Like it are a, b" {
		t.Errorf("got %s", got)
	}
	for _, page := range []string{"<!DOCTYPE html>\n<html>", "\n  <html lang=en>", "<HTML>"} {
		if _, err := document([]byte(page)); err == nil || !strings.Contains(err.Error(), "this is a web page and no specification") {
			t.Errorf("%q: %v", page, err)
		}
	}
}
