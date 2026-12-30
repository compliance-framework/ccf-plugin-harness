package specs

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu"
)

// errorsLike is a specification whose errors have a schema, given in YAML.
func errorsLike(schema, more string) string {
	return `
openapi: 3.0.3
info: { title: t, version: "1" }
paths:
  /a: { get: { operationId: a, responses: { 200: { description: ok }, 400: { $ref: "#/components/responses/bad" } } } }
  /b: { get: { operationId: b, responses: { 200: { description: ok, content: { application/json: { schema: { $ref: "#/components/schemas/thing" } } } } } } }
components:
  responses: { bad: { description: no, content: { application/problem+json; charset=utf-8: { schema: { $ref: "#/components/schemas/problem" } } } } }
  schemas:
    thing: { type: object }
    problem: ` + schema + "\n" + more
}

func TestProposeTheFormOfErrors(t *testing.T) {
	github, err := refemu.Contract.ReadFile("spec/rest.json")
	if err != nil {
		t.Fatal(err)
	}
	made := errorsLike(`{ type: object, properties: { title: { type: string }, detail: { type: string }, status: { type: integer }, code: { type: string }, type: { type: string }, docs: { type: string } } }`, "")
	const plain = `{"code":"{{.Status}}","detail":"{{.Message}}","docs":"{{.DocsURL}}","status":"{{.Status}}","title":"{{.Message}}"}`
	const problem = "#/components/schemas/problem"
	for name, tc := range map[string]struct {
		data   string
		op     string
		schema string
		want   string // the template
		note   string
	}{
		"GitHub":                 {string(github), "orgs/get", "#/components/schemas/basic-error", `{"documentation_url":"{{.DocsURL}}","message":"{{.Message}}","status":"{{.Status}}"}`, ""},
		"behind a reference":     {made, "a", problem, plain, ""},
		"of another operation":   {made, "b", problem, plain, ""},
		"a vendor that has none": {strings.Replace(made, "400:", "302:", 1), "a", "", "null", "gives its errors no schema"},
		"a list of texts that is required": {errorsLike(`{ type: object, required: [errors], properties: { errors: { type: array, items: { type: string } } } }`, ""), "a", problem,
			`{"errors":["{{.Message}}"]}`, ""},
		"a collection": {errorsLike(`{ type: object, properties: { errorMessages: { type: array, items: { type: string } }, errors: { type: object, additionalProperties: { type: string } }, status: { type: integer } } }`, ""), "a", problem,
			`{"errorMessages":["{{.Message}}"],"status":"{{.Status}}"}`, ""},
		"an object in the object": {errorsLike(`{ type: object, properties: { error: { type: object, required: [code, message], properties: { code: { type: integer }, message: { type: string }, errors: { type: array, items: { type: string } } } } } }`, ""), "a", problem,
			`{"error":{"code":"{{.Status}}","errors":["{{.Message}}"],"message":"{{.Message}}"}}`, ""},
		"names of the vendor's own": {errorsLike(`{ type: object, properties: { errorCode: { type: string }, errorSummary: { type: string }, errorId: { type: string }, errorCauses: { type: array, items: { type: object, properties: { errorSummary: { type: string } } } } } }`, ""), "a", problem,
			`{"errorCauses":[{"errorSummary":"{{.Message}}"}],"errorSummary":"{{.Message}}"}`, ""},
		"a list as a whole":           {errorsLike(`{ type: array, items: { type: object, properties: { message: { type: string } } } }`, ""), "a", problem, `[{"message":"{{.Message}}"}]`, ""},
		"what has to be made up":      {errorsLike(`{ type: object, required: [kind, level, extra, retry, when], properties: { kind: { type: string, enum: [bad, worse] }, level: { type: integer }, extra: { type: object }, retry: { type: boolean }, when: { type: array, items: { type: object } }, message: { type: string } } }`, ""), "a", problem, `{"extra":{},"kind":"bad","level":"{{.Status}}","message":"{{.Message}}","retry":false,"when":[]}`, "some of its values are made up"},
		"no word of a message":        {errorsLike(`{ type: object, required: [level], properties: { level: { type: integer } } }`, ""), "a", problem, `{"level":"{{.Status}}"}`, "no field of it looks like a message"},
		"a choice":                    {errorsLike(`{ oneOf: [{ $ref: "#/components/schemas/one" }, { type: string }] }`, "    one: { type: object, properties: { message: { type: string } } }\n"), "a", problem, `{"message":"{{.Message}}"}`, ""},
		"causes that are errors":      {errorsLike(`{ type: object, required: [message], properties: { message: { type: string }, causes: { type: array, items: { $ref: "#/components/schemas/problem" } } } }`, ""), "a", problem, "deep", ""},
		"nothing that can be filled":  {errorsLike(`{ type: object, properties: { x: { type: string } } }`, ""), "a", "", "null", "#/components/schemas/problem, and no template could be made for it"},
		"a form that nothing fits in": {errorsLike(`{ type: object, required: [at], properties: { at: { type: string, pattern: "^[0-9]{4}$" } } }`, ""), "a", "", "null", "#/components/schemas/problem, and no template could be made for it"},
	} {
		all, err := Propose([]byte(tc.data), scoped(tc.op))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		got := all.Errors
		template, err := json.Marshal(got.Template)
		if err != nil {
			t.Fatal(err)
		}
		if tc.want == "deep" && strings.Count(string(template), "{{.Message}}") > 1 {
			tc.want = string(template)
		}
		if got.Schema != tc.schema || string(template) != tc.want || (got.Note == "") != (tc.note == "") || !strings.Contains(got.Note, tc.note) {
			t.Errorf("%s: got %s with\n     %s\nwant %s, %s", name, got.Schema, template, tc.want, got.Note)
		}
	}
}

func TestProposeKeysAndPaths(t *testing.T) {
	text := strings.Replace(errorsLike("{ type: object }", "  securitySchemes: { key: { type: apiKey, in: header, name: X-Key }, second: { type: apiKey, in: cookie, name: sid } }\n"),
		"paths:", "servers: [{ url: https://api.vendor.invalid/v2 }]\nsecurity: [{ key: [] }]\npaths:", 1)
	got, err := Propose([]byte(text), scoped("a", "b"))
	if err != nil || !slices.Equal(got.Keys, []string{"X-Key"}) || got.KeyElsewhere != "" || !slices.Equal(got.Paths, []string{"/v2/a", "/v2/b"}) {
		t.Errorf("got %+v, %v", got, err)
	}
	if got, err = Propose([]byte(strings.Replace(text, "security: [{ key: [] }]", "security: [{ second: [] }]", 1)), scoped("a")); err != nil || got.Keys != nil || got.KeyElsewhere != "in the cookie sid" {
		t.Errorf("got %+v, %v", got, err)
	}
	// The operations name another way, and the document has keys: those that it asks for, or all of them.
	other := strings.Replace(strings.Replace(text, "get: { operationId: a,", "get: { operationId: a, security: [{ token: [] }],", 1), "securitySchemes: {", "securitySchemes: { token: { type: oauth2, flows: {} }, third: { type: apiKey, in: query, name: k },", 1)
	for security, want := range map[string][]string{"key: []": {"X-Key"}, "key: [], third: []": {contract.InQuery("k"), "X-Key"}, "token: []": {contract.InQuery("k"), "X-Key"}} {
		got, err := Propose([]byte(strings.Replace(other, "\nsecurity: [{ key: [] }]", "\nsecurity: [{ "+security+" }]", 1)), scoped("a"))
		slices.Sort(want)
		if err != nil || got.Keys != nil || !slices.Equal(got.DeclaredKeys, want) {
			t.Errorf("%s: got %+v, %v", security, got, err)
		}
	}
	if _, err = Propose([]byte(text), scoped("none")); err == nil {
		t.Error("an operation that is not there")
	}
}
