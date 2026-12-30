// Package madeup makes the contract folder of a vendor that does not exist, for tests of what the reference
// emulator's vendor does not do.
package madeup

import (
	"bytes"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/specs"
)

// Vendor is what a folder is made of.
type Vendor struct {
	Spec       string                    // OpenAPI, as YAML
	GraphQL    string                    // a schema; a vendor can have both, or one of the two
	Operations []contract.ScopeOperation // Use, Docs and Pagination have a default, and the id tells the Spec
	Auth       []string
	Exchange   map[string]string
	Faults     []string
	Config     string // of harness.yaml, after its first two lines; {} gives a route and no envelope
	More       string // of harness.yaml, beside the default of Config
	Baseline   string // the state of the baseline, as YAML; empty: none
}

type answer []byte

func (a answer) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Request: r, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(a))}, nil
}

// Folder writes the folder, and gives its path. It is an error of the test when the harness refuses it.
func Folder(t testing.TB, v Vendor) string {
	t.Helper()
	dir := t.TempDir()
	if err := Write(t, dir, v); err != nil {
		t.Fatal(err)
	}
	return dir
}

// Write is Folder for a place that is there, and gives what the harness says of it.
func Write(t testing.TB, dir string, v Vendor) error {
	t.Helper()
	scope := &contract.Scope{APIVersion: "harness.ccf.dev/v1alpha1", Kind: "EmulatorScope", Plugin: "plugin-madeup",
		Manifest: contract.ScopeSource{Commit: "1111111111111111111111111111111111111111", SHA256: contract.Sum(nil)},
		Auth:     v.Auth, Faults: v.Faults, Requests: contract.ScopeRequests{TokenExchange: v.Exchange}, Operations: []contract.ScopeOperation{}}
	if scope.Auth == nil {
		scope.Auth = []string{contract.AuthBearer}
	}
	if scope.Faults == nil {
		scope.Faults = []string{}
	}
	for _, op := range v.Operations {
		if op.Spec = "rest"; contract.IsGraphQL(op.ID) {
			op.Spec = "graphql"
		}
		if op.Use == "" {
			op.Use = contract.UseRead
		}
		if op.Docs == "" {
			op.Docs = "https://vendor.invalid/docs"
		}
		if op.Pagination == "" {
			op.Pagination = contract.PaginationNone
		}
		if op.Errors == nil {
			op.Errors = []int{}
		}
		scope.Operations = append(scope.Operations, op)
	}
	data, err := contract.JSON(scope)
	if err != nil {
		t.Fatal(err)
	}
	if v.Config == "" {
		routes, envelopes := []string{}, []string{}
		if v.Spec != "" {
			routes, envelopes = append(routes, "{ spec: rest, hosts: [api.vendor.invalid], prefix: / }"), append(envelopes, "rest: { none: true }")
		}
		if v.GraphQL != "" {
			routes, envelopes = append(routes, "{ spec: graphql, hosts: [api.vendor.invalid], path: /graphql }"), append(envelopes, `graphql: { template: { message: "{{.Message}}" } }`)
		}
		v.Config = "routes: [" + strings.Join(routes, ", ") + "]\nerrorEnvelopes: { " + strings.Join(envelopes, ", ") + " }\n" + v.More
	}
	config := "apiVersion: harness.ccf.dev/v1alpha1\nkind: HarnessConfig\n" + v.Config
	var given map[string]any
	if err := yaml.Unmarshal([]byte(config), &given); err != nil {
		t.Fatal(err)
	}
	for _, list := range []string{"requiredResponseHeaders", "undeclaredParams"} {
		if given[list] == nil {
			config += list + ": []\n"
		}
	}
	if v.Baseline == "" {
		v.Baseline = "{}"
	}
	for name, text := range map[string]string{
		contract.ScopeFile: string(data), contract.ConfigFile: config,
		"scenarios/baseline.yaml": "apiVersion: harness.ccf.dev/v1alpha1\nkind: Scenario\nmetadata: { name: baseline, description: Made up }\nclock: \"2026-01-15T12:00:00Z\"\nstate: " + v.Baseline + "\n",
	} {
		name = filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, spec := range []struct{ id, text string }{{"rest", v.Spec}, {"graphql", v.GraphQL}} {
		if spec.text == "" {
			continue
		}
		tool := &specs.Tool{Dir: dir, Download: &specs.Downloader{Transport: answer(spec.text)}, Note: func(string) {}}
		if err := tool.Pin(t.Context(), scope, &specs.Source{Spec: spec.id, URL: "https://vendor.invalid/" + spec.id, Version: "1", Licence: "unstated", NotVendored: true}); err != nil {
			return err
		}
	}
	return nil
}
