package specs

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

const shopURL = "https://example.com/shop.graphql"

// shop makes an emulator's folder for the made-up schema, pinned for one operation.
func shop(t *testing.T, envelope string, fields ...string) (*Tool, *contract.Scope, error) {
	t.Helper()
	tool, s, _ := emulator(t, web{shopURL: string(testdata(t, "shop.graphql")), "https://example.com/LICENSE": mit})
	write(t, tool.Dir, "harness.yaml", `{apiVersion: harness.ccf.dev/v1alpha1, kind: HarnessConfig, routes: [{spec: graphql, hosts: [api.example.com], path: /graphql}],
 `+envelope+`, requiredResponseHeaders: [], undeclaredParams: []}`)
	s.Operations = []contract.ScopeOperation{{ID: "Query.shop", Spec: "graphql", Use: contract.UseRead, Docs: "https://example.com", Pagination: contract.PaginationNone, Fields: fields, Errors: []int{401}}}
	saveScope(t, tool, s)
	return tool, s, tool.Pin(context.Background(), s, &Source{Spec: "graphql", URL: shopURL, Version: "1", Licence: "MIT", LicenceText: "https://example.com/LICENSE"})
}

func saveScope(t *testing.T, tool *Tool, s *contract.Scope) {
	t.Helper()
	data, err := contract.JSON(s)
	if err != nil {
		t.Fatal(err)
	}
	write(t, tool.Dir, "scope.json", string(data))
}

const textOnly = `errorEnvelopes: { graphql: { template: { message: "{{.Message}}" } } }`

func TestPinASchema(t *testing.T) {
	tool, s, err := shop(t, textOnly, "Shop.goods")
	if err != nil {
		t.Fatal(err)
	}
	files := contents(t, tool.Dir)
	if !strings.Contains(files["spec.lock"], "transforms:\n      - "+stripDeprecated) || !strings.Contains(files["spec/graphql.graphql"], "type GoodConnection") || files["spec/graphql.licence.txt"] == "" {
		t.Errorf("got %v", files)
	}
	if err := tool.Verify(context.Background(), true); err != nil {
		t.Error(err)
	}
	for name, change := range map[string]func(){
		"another field":   func() { s.Operations[0].Fields = []string{"Shop.people"} },
		"one field less":  func() { s.Operations[0].Fields = nil },
		"one field more":  func() { s.Operations[0].Fields = []string{"Shop.goods", "Shop.owner"} },
		"another query":   func() { s.Operations[0].ID, s.Operations[0].Fields = "Query.node", nil },
		"no field at all": func() { s.Operations[0].Fields = []string{"Shop.none"} },
	} {
		old := s.Operations[0]
		change()
		saveScope(t, tool, s)
		if err := tool.Verify(context.Background(), false); err == nil || !strings.Contains(err.Error(), "scope") {
			t.Errorf("%s: got %v", name, err)
		}
		s.Operations[0] = old
	}
	// A subset that somebody edited together with its hash does not pass, although it is a schema.
	saveScope(t, tool, s)
	edited := strings.Replace(files["spec/graphql.graphql"], "totalCount: Int!", "totalCount: Int", 1)
	write(t, tool.Dir, "spec/graphql.graphql", edited)
	write(t, tool.Dir, "spec.lock", strings.Replace(files["spec.lock"], contract.Sum([]byte(files["spec/graphql.graphql"])), contract.Sum([]byte(edited)), 1))
	isMismatch(t, "an edited subset", tool.Verify(context.Background(), true), "spec/graphql.graphql: the pinned specification gives a file with the SHA-256")
}

// The errors of GraphQL's transport have a template and no schema, and those of OpenAPI need one.
func TestTheEnvelopeOfASchema(t *testing.T) {
	for envelope, want := range map[string]string{
		textOnly: "",
		`errorEnvelopes: { graphql: { none: true } }`:                                                                  "",
		`errorEnvelope: { schema: "#/components/schemas/error", template: { message: "{{.Message}}" } }`:               "",
		`errorEnvelopes: { graphql: { schema: "#/components/schemas/error", template: { message: "{{.Message}}" } } }`: "errorEnvelopes.graphql: a GraphQL specification has no such schema",
	} {
		if _, _, err := shop(t, envelope); (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v", envelope, err)
		}
	}
	tool, s, _ := emulator(t, web{raw(oldCommit): string(testdata(t, "example.json"))}, "orgs/get")
	write(t, tool.Dir, "harness.yaml", `{apiVersion: harness.ccf.dev/v1alpha1, kind: HarnessConfig, routes: [{spec: rest, hosts: [api.example.com], prefix: /}],
 errorEnvelopes: { rest: { template: { message: "{{.Message}}" } } }, requiredResponseHeaders: [], undeclaredParams: []}`)
	if err := tool.Pin(context.Background(), s, rest(oldCommit, "MIT")); err == nil || !strings.Contains(err.Error(), "errorEnvelopes.rest: schema is missing") {
		t.Errorf("got %v", err)
	}
}

func TestCheckAPlanWithASchema(t *testing.T) {
	d := &Downloader{Transport: web{orgsURL: string(testdata(t, "orgs.yaml")), shopURL: string(testdata(t, "shop.graphql"))}}
	for name, tc := range map[string]struct {
		change func(*contract.ManifestOperation, *contract.ManifestSpec)
		want   string
	}{
		"as it is":                           {func(*contract.ManifestOperation, *contract.ManifestSpec) {}, ""},
		"a query that is not there":          {func(op *contract.ManifestOperation, _ *contract.ManifestSpec) { op.ID = "Query.none" }, "operation Query.none: is not in the specification graphql"},
		"a field that is not there":          {func(op *contract.ManifestOperation, _ *contract.ManifestSpec) { op.Fields = []string{"Shop.none"} }, "operation Query.shop: Shop.none: is not in the specification graphql"},
		"an error without its documentation": {func(op *contract.ManifestOperation, _ *contract.ManifestSpec) { op.ErrorDocs = "" }, "operation Query.shop: the specification does not list the error 401"},
		"another format": {func(_ *contract.ManifestOperation, s *contract.ManifestSpec) {
			s.URL, s.SHA256 = orgsURL, contract.Sum(testdata(t, "orgs.yaml"))
		}, "has the format openapi, and the plan says graphql"},
	} {
		p := checkable(t)
		p.Vendor.Specs = append(p.Vendor.Specs, contract.ManifestSpec{ID: "graphql", Format: contract.FormatGraphQL, URL: shopURL, SHA256: contract.Sum(testdata(t, "shop.graphql"))})
		p.Emulator.Operations = append(p.Emulator.Operations, contract.ManifestOperation{ScopeOperation: contract.ScopeOperation{ID: "Query.shop", Spec: "graphql", Fields: []string{"Shop.goods"}, Errors: []int{401}}, ErrorDocs: "https://example.com"})
		tc.change(&p.Emulator.Operations[len(p.Emulator.Operations)-1], &p.Vendor.Specs[len(p.Vendor.Specs)-1])
		isMismatch(t, name, d.CheckPlan(context.Background(), p, nothing), tc.want)
	}
}

// A schema says nothing of pages but for connections, so nothing could check another kind.
func TestTheKindOfPagesOfASchema(t *testing.T) {
	tool, s, err := shop(t, textOnly, "Shop.goods")
	if err != nil {
		t.Fatal(err)
	}
	for kind, right := range map[string]bool{contract.PaginationNone: true, contract.PaginationConnection: true, contract.PaginationPage: false, contract.PaginationCursor: false, contract.PaginationLink: false} {
		s.Operations[0].Pagination = kind
		saveScope(t, tool, s)
		_, err := contract.Open(os.DirFS(tool.Dir))
		if (err == nil) != right || err != nil && !strings.Contains(err.Error(), "Query.shop has the pagination "+kind+", and the harness knows the pages of GraphQL by connections with first and after alone: write pagination: none") {
			t.Errorf("%s: %v", kind, err)
		}
	}
}
