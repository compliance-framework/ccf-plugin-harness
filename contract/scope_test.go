package contract

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixture[T any](t *testing.T, parse func(string, []byte) (*T, error), name string) *T {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata/good", name))
	if err != nil {
		t.Fatal(err)
	}
	v, err := parse(name, data)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestIndexHas(t *testing.T) {
	rest, graphql := fixture(t, ParseIndex, "rest.index.json"), fixture(t, ParseIndex, "graphql.index.json")
	for _, tc := range []struct {
		index  *Index
		op     string
		fields []string
		lacks  string
	}{
		{rest, "orgs/get", nil, ""},
		{rest, "GET /status", nil, ""},
		{rest, "orgs/sso", nil, "orgs/sso"},
		{rest, "Query.organization", nil, "Query.organization"},
		{graphql, "Query.organization", nil, ""},
		{graphql, "Query.organization", []string{"Organization.ipAllowListEntries"}, ""},
		{graphql, "Query.organization", []string{"Organization.sso"}, "Organization.sso"},
		{graphql, "Query.enterprise", nil, "Query.enterprise"},
		{graphql, "Mutation.organization", nil, "Mutation.organization"},
		{graphql, "orgs/get", nil, "orgs/get"},
	} {
		what, ok := tc.index.Has(ScopeOperation{ID: tc.op, Fields: tc.fields})
		if ok != (tc.lacks == "") || !ok && what != tc.lacks {
			t.Errorf("%s %v: got %q, %v, want %q", tc.op, tc.fields, what, ok, tc.lacks)
		}
	}
}

func TestEnvelopeBody(t *testing.T) {
	config := fixture(t, ParseConfig, "harness.yaml")
	got, err := config.ErrorEnvelope.Body(404, `Not "Found"`, "https://example.com/a?b&c")
	want := `{
  "documentation_url": "https://example.com/a?b&c",
  "message": "Not \"Found\"",
  "status": "404"
}
`
	if err != nil || string(got) != want {
		t.Errorf("got %s, %v", got, err)
	}
}

func TestEnvelopeOfASpecification(t *testing.T) {
	const head = "apiVersion: harness.ccf.dev/v1alpha1\nkind: HarnessConfig\nrequiredResponseHeaders: []\nundeclaredParams: []\nroutes: [{ spec: a, hosts: [a.example.com], prefix: /a }, { spec: b, hosts: [b.example.com], prefix: /b }]\n"
	const own, all = `errorEnvelopes: { b: { schema: "#/components/schemas/own", template: { title: "{{.Message}}" } } }`, `errorEnvelope: { schema: "#/components/schemas/all", template: { message: "{{.Message}}" } }`
	for text, want := range map[string][2]string{ // the schema of a and of b
		own + "\n" + all: {"#/components/schemas/all", "#/components/schemas/own"},
		"errorEnvelopes: { b: { none: true } }\n" + all: {"#/components/schemas/all", ""},
		all: {"#/components/schemas/all", "#/components/schemas/all"},
		"errorEnvelopes: { a: { none: true }, b: { none: true } }": {"", ""},
	} {
		c, err := ParseConfig("harness.yaml", []byte(head+text))
		if err != nil {
			t.Errorf("%s: %v", text, err)
			continue
		}
		for i, spec := range []string{"a", "b"} {
			if e, ok := c.Envelope(spec); e.Schema != want[i] || ok != (want[i] != "") {
				t.Errorf("%s: %s has %+v, %v", text, spec, e, ok)
			}
			body, err := c.ErrorBody(spec, 404, "no", "")
			field := "message"
			if strings.HasSuffix(want[i], "/own") {
				field = "title"
			}
			if err != nil || !strings.Contains(string(body), `"`+field+`": "no"`) {
				t.Errorf("%s: %s writes %s, %v", text, spec, body, err)
			}
		}
	}
}
