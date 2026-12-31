package openapi

import (
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu"
	"github.com/compliance-framework/ccf-plugin-harness/specs"
)

// folder makes a contract folder of the specification in testdata/things.yaml, after some changes of its
// text. Its scope has every operation but things/delete.
func folder(t *testing.T, changes ...string) *contract.Folder {
	t.Helper()
	data, err := os.ReadFile("testdata/things.yaml")
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for i := 0; i < len(changes); i += 2 {
		if !strings.Contains(text, changes[i]) {
			t.Fatalf("%q is not in the specification", changes[i])
		}
		text = strings.Replace(text, changes[i], changes[i+1], 1)
	}
	f := &contract.Folder{
		Scope: &contract.Scope{Auth: []string{"pat", "github-app"}, Requests: contract.ScopeRequests{TokenExchange: map[string]string{"github-app": "tokens/create"}}},
		Config: &contract.Config{
			ErrorEnvelope:    contract.ErrorEnvelope{Schema: "#/components/schemas/error", Template: map[string]any{"message": "{{.Message}}"}},
			UndeclaredParams: []contract.UndeclaredParam{{Op: "things/list", Name: "preview"}},
		},
		Specs: map[string]*contract.Spec{},
	}
	for _, id := range []string{"things/list", "things/get", "things/create", "things/search", "tokens/create"} {
		f.Scope.Operations = append(f.Scope.Operations, contract.ScopeOperation{ID: id, Spec: "rest", Pagination: contract.PaginationNone})
	}
	d, err := specs.Derive([]byte(text), f.Scope.Operations, f.Config.ErrorEnvelope.Schema)
	if err != nil {
		t.Fatal(err)
	}
	index, err := contract.ParseIndex("index.json", d.Index)
	if err != nil {
		t.Fatal(err)
	}
	f.Specs["rest"] = &contract.Spec{LockedSpec: contract.LockedSpec{ID: "rest", Format: d.Format, UncheckedPatterns: d.UncheckedPatterns}, Index: index, SubsetData: d.Subset}
	return f
}

func newCodec(t *testing.T, f *contract.Folder) *Codec {
	t.Helper()
	c, err := New(f, "rest")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// request reads "METHOD /path?query" and headers such as "X-Name: value".
func request(line, body string, headers ...string) *codec.Request {
	method, target, _ := strings.Cut(line, " ")
	path, query, _ := strings.Cut(target, "?")
	h := http.Header{"Authorization": {"Bearer emu_x"}}
	if body != "" {
		h.Set("Content-Type", "application/json")
	}
	for _, line := range headers {
		name, value, _ := strings.Cut(line, ":")
		if value = strings.TrimSpace(value); value == "" {
			h.Del(name)
		} else {
			h.Set(name, value)
		}
	}
	return &codec.Request{Method: method, Base: "http://127.0.0.1:1", Path: path, RawQuery: query, Header: h, Body: []byte(body)}
}

func text(list []codec.Finding) string {
	var out []string
	for _, f := range list {
		out = append(out, fmt.Sprintf("%s %s %s", f.Kind, f.At, f.Rule))
	}
	return strings.Join(out, "; ")
}

const marker = "Planted-Marker"

func TestCheckRequest(t *testing.T) {
	c := newCodec(t, folder(t))
	const search, create = "GET /things/search?q=x", "POST /things"
	version := "X-Version: 2"
	seen := map[string]bool{}
	for _, tc := range []struct {
		name string
		req  *codec.Request
		want string
	}{
		{"a list", request("GET /things?per_page=10&state=open&tags=a&tags=b", ""), ""},
		{"a word for a list of anything", request("GET /things?approvers=None", ""), ""},
		{"a list of anything", request("GET /things?approvers=1&approvers=2&reviewers=1&reviewers=2", ""), ""},
		{"a list of anything with one", request("GET /things?reviewers=1&teams=a&teams=2", ""), ""},
		{"a parameter with a colon", request("GET /things/a%2Fb", ""), ""},
		{"no value for a required parameter", request("GET /things/search", "", version), "req.param-missing query/q is missing"},
		{"a value outside the enum", request("GET /things?state="+marker, ""), "req.param-invalid query/state enum: one of open, closed"},
		{"a text for a number", request("GET /things?per_page="+marker, ""), "req.param-invalid query/per_page type"},
		{"a number below the minimum", request("GET /things?per_page=0", ""), "req.param-invalid query/per_page minimum: 1"},
		{"a value against the pattern", request("GET /things/"+marker, ""), "req.param-invalid path/id pattern: ^[a-z/]+$"},
		{"a value against the format", request("GET /things?since="+marker, ""), "req.param-invalid query/since format: date-time"},
		{"an empty value", request("GET /things?per_page=", ""), "req.param-invalid query/per_page is empty"},
		{"two faults", request("GET /things?per_page=0&state=x", ""), "req.param-invalid query/per_page minimum: 1; req.param-invalid query/state enum: one of open, closed"},
		{"a query that is not encoded", request("GET /things?state=%zz", ""), "req.param-invalid query is not encoded as a query"},
		{"a parameter that is not declared", request("GET /things?colour="+marker, ""), "req.param-undeclared query/colour is not declared"},
		{"one that harness.yaml allows", request("GET /things?preview=1", ""), ""},
		{"the same on another operation", request(search+"&preview=1", "", version), "req.param-undeclared query/preview is not declared"},
		{"a deep object", request(search+"&filter[state]=open", "", version), ""},
		{"a deep object with a wrong value", request(search+"&filter[state]="+marker, "", version), "req.param-invalid query/filter enum: one of open, closed"},
		{"an object that is spread out", request(search+"&min=1&max=2", "", version), ""},
		{"a header that is required", request(search, ""), "req.header-missing header/X-Version is missing"},
		{"a header with a wrong value", request(search, "", "X-Version: "+marker), "req.param-invalid header/X-Version type"},
		{"no credential", request("GET /things", "", "Authorization:"), "req.auth-shape header/authorization is missing"},
		{"another scheme", request("GET /things", "", "Authorization: Basic "+marker), "req.auth-shape header/authorization has a scheme that none of the plan's kinds of auth has"},
		{"a token on the exchange", request("POST /tokens", "", "Authorization: Bearer "+marker), "req.auth-shape header/authorization not a JWT"},

		{"a body", request(create, `{"name": "a", "owner": {"login": "b"}}`), ""},
		{"a body with its charset", request(create, `{"name": "a"}`, "Content-Type: application/json; charset=utf-8"), ""},
		{"no body", request(create, ""), "req.body-invalid body is missing"},
		{"null for a required body", request(create, "null"), "req.body-invalid body nullable"},
		{"null for an optional body", request("POST /tokens", "null", "Authorization: Bearer e30.e30.eA"), "req.auth-shape header/authorization alg is not RS256"},
		{"a body where none is declared", request("GET /things", `{"a": 1}`), "req.body-field-undeclared body the operation takes no body"},
		{"no media type", request(create, `{"name": "a"}`, "Content-Type:"), "req.content-type header/content-type is missing"},
		{"a media type that is not declared", request(create, `<a/>`, "Content-Type: text/xml"), "req.content-type header/content-type is not declared"},
		{"a media type that is none", request(create, `{}`, "Content-Type: "+marker+" x"), "req.content-type header/content-type is not a media type"},
		{"a text of a declared type", request(create, "a,b", "Content-Type: text/csv"), ""},
		{"a body that is not JSON", request(create, `{"name": `+marker), "req.body-invalid body is not JSON"},
		{"two values in a body", request(create, `{"name": "a"} {}`), "req.body-invalid body is not JSON"},
		{"a field of the wrong type", request(create, `{"name": ["`+marker+`"]}`), "req.body-invalid /name type: string"},
		{"a field that is missing", request(create, `{}`), "req.body-invalid /name required"},
		{"a field that only an answer has", request(create, `{"name": "a", "id": 3}`), "req.body-invalid /id readOnly"},
		{"a field that is not declared", request(create, `{"name": "a", "colour": "`+marker+`"}`), "req.body-field-undeclared /colour is not declared"},
		{"a nested one", request(create, `{"name": "a", "owner": {"login": "b", "a/b": 1}}`), "req.body-field-undeclared /owner/a~1b is not declared"},
		{"one that another part of an allOf forbids", request(create, `{"name": "a", "closed_part": {"b": 1}}`), "req.body-invalid /closed_part properties"},
		{"one in a closed schema", request(create, `{"name": "a", "closed": {"x": 1}}`), "req.body-field-undeclared /closed/x is not declared"},
	} {
		m := c.Identify(tc.req)
		if m.Status != codec.Scoped {
			t.Errorf("%s: not scoped: %+v", tc.name, m)
			continue
		}
		before := tc.req.Header.Clone()
		got := c.CheckRequest(tc.req, m)
		if text(got) != tc.want {
			t.Errorf("%s:\n got %s\nwant %s", tc.name, text(got), tc.want)
		}
		if strings.Contains(text(got), marker) {
			t.Errorf("%s: a finding holds the value: %s", tc.name, text(got))
		}
		if !slices.EqualFunc([]http.Header{before}, []http.Header{tc.req.Header}, func(a, b http.Header) bool { return fmt.Sprint(a) == fmt.Sprint(b) }) {
			t.Errorf("%s: the check changed the request", tc.name)
		}
		for _, f := range got {
			seen[f.Kind] = true
		}
	}
	for _, kind := range contract.FindingKinds() {
		graphql := kind == contract.ReqQueryInvalid || kind == contract.ReqVariableInvalid
		if strings.HasPrefix(kind, "req.") && !graphql && !seen[kind] {
			t.Errorf("no case gives %s", kind)
		}
	}
}

// OpenAPI 3.1 goes through another validator of the library.
func TestOpenAPI31(t *testing.T) {
	c := newCodec(t, folder(t, "openapi: 3.0.3", "openapi: 3.1.0", "type: string, enum: [a, b], nullable: true", "type: [string, 'null'], enum: [a, b, null]"))
	for body, want := range map[string]string{
		`{"name": "a", "kind": null, "uuid": "0123abcd-0000-0000-0000-000000000000"}`: "",
		`{"name": ["` + marker + `"]}`:           "req.body-invalid /name type: string",
		`{"kind": "a"}`:                          "req.body-invalid /name required",
		`{"name": "a", "kind": "x"}`:             "req.body-invalid /kind enum: one of a, b, null",
		`{"name": "a", "uuid": "x"}`:             "req.body-invalid /uuid format: uuid",
		`{"name": "a", "colour": "x"}`:           "req.body-field-undeclared /colour is not declared",
		`{"name": "a", "closed": {"x": 1}}`:      "req.body-field-undeclared /closed/x is not declared",
		`{"name": "a", "closed_part": {"b": 1}}`: "req.body-invalid /closed_part properties",
	} {
		req := request("POST /things", body)
		if got := text(c.CheckRequest(req, c.Identify(req))); got != want {
			t.Errorf("%s: got %q, want %q", body, got, want)
		}
	}
	req := request("GET /things?state=x", "")
	if got := text(c.CheckRequest(req, c.Identify(req))); got != "req.param-invalid query/state enum: one of open, closed" {
		t.Errorf("a parameter: got %q", got)
	}
}

func TestIdentify(t *testing.T) {
	c := newCodec(t, folder(t))
	for line, want := range map[string]codec.Match{
		"GET /things/ab":    {Op: "things/get", Status: codec.Scoped},
		"DELETE /things/ab": {Op: "things/delete", Status: codec.Unscoped},
		"PATCH /things/ab":  {},
		"GET /other":        {},
	} {
		got := c.Identify(request(line, ""))
		if got.Op != want.Op || got.Status != want.Status {
			t.Errorf("%s: got %+v, want %+v", line, got, want)
		}
	}
}

func TestReferenceContract(t *testing.T) {
	f, err := contract.Open(refemu.Contract)
	if err != nil {
		t.Fatal(err)
	}
	c := newCodec(t, f)
	for line, want := range map[string]string{
		"GET /orgs/example-org":                                         "",
		"GET /orgs/example-org/teams?per_page=500":                      "", // the limit is in the prose only
		"GET /orgs/example-org/members?role=owner":                      "req.param-invalid query/role enum: one of all, admin, member",
		"GET /repos/example-org/a/contents/.github/CODEOWNERS?ref=main": "",
		"GET /orgs/example-org/teams?per_page=x&page=2":                 "req.param-invalid query/per_page type",
	} {
		req := request(line, "")
		if got := text(c.CheckRequest(req, c.Identify(req))); got != want {
			t.Errorf("%s: got %q, want %q", line, got, want)
		}
	}
	for line, want := range map[string]codec.MatchStatus{
		"GET /orgs/example-org/hooks": codec.Unscoped,
		"GET /orgs/example-org/sso":   codec.Unknown,
	} {
		if got := c.Identify(request(line, "")); got.Status != want {
			t.Errorf("%s: got %+v, want status %d", line, got, want)
		}
	}
}

func TestNewRefuses(t *testing.T) {
	f := folder(t)
	if _, err := New(f, "web"); err == nil || !strings.Contains(err.Error(), "no OpenAPI specification web") {
		t.Errorf("got %v", err)
	}
	f.Scope.Operations = append(f.Scope.Operations, contract.ScopeOperation{ID: "things/delete", Spec: "rest"})
	if _, err := New(f, "rest"); err == nil || !strings.Contains(err.Error(), "does not have things/delete, which is in the scope") {
		t.Errorf("got %v", err)
	}
}
