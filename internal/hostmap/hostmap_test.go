package hostmap

import (
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu"
)

func TestRoutes(t *testing.T) {
	folder, err := contract.Open(refemu.Contract)
	if err != nil {
		t.Fatal(err)
	}
	folder.Config.Routes = []contract.Route{
		{Spec: "rest", Hosts: []string{"api.example.com"}, Prefix: "/"},
		{Spec: "rest", Hosts: []string{"uploads.example.com"}, Prefix: "/", EndpointPrefix: "/uploads"},
		{Spec: "rest", Hosts: []string{"api.example.com"}, Prefix: "/rest/v3"},
		{Spec: "rest", Hosts: []string{"api.example.com"}, Path: "/graphql"},
		{Spec: "rest", Hosts: []string{"old.example.com"}, Prefix: "/", EndpointPrefix: "/old", BasePath: "/v2"},
	}
	m, err := New(folder)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ host, path, route, vendorPath string }{
		{"", "/orgs/a", "api.example.com /", "/orgs/a"},
		{"", "/", "api.example.com /", "/"},
		{"", "/rest/v3/x", "api.example.com /rest/v3", "/rest/v3/x"},
		{"", "/rest/v33/x", "api.example.com /", "/rest/v33/x"},
		{"", "/graphql", "api.example.com /graphql", "/graphql"},
		{"", "/graphql/", "api.example.com /graphql", "/graphql/"},
		{"", "/graphql/x", "api.example.com /", "/graphql/x"},
		{"", "/uploads/a", "uploads.example.com /", "/a"},
		{"", "/uploads", "uploads.example.com /", "/"},
		{"uploads.example.com", "/a", "uploads.example.com /", "/a"},
		{"uploads.example.com", "/uploads/a", "uploads.example.com /", "/uploads/a"},
		{"api.example.com", "/uploads/a", "api.example.com /", "/uploads/a"},
		{"other.example.com", "/a", "", "/a"},
		{"old.example.com", "/v2/a", "old.example.com /", "/a"},
		{"old.example.com", "/v2", "old.example.com /", "/"},
		{"old.example.com", "/v22/a", "", "/v22/a"},
		{"old.example.com", "/a", "", "/a"},
		{"", "/old/v2/a", "old.example.com /", "/a"},
	} {
		r, path := m.Find(tc.host, tc.path)
		got := ""
		if r != nil {
			got = r.Hosts[0] + " " + r.Prefix + r.Path
		}
		if got != tc.route || path != tc.vendorPath {
			t.Errorf("%q %s: got %q with %s, want %q with %s", tc.host, tc.path, got, path, tc.route, tc.vendorPath)
		}
	}
	for _, tc := range []struct{ host, path, want string }{
		{"", "/api/graphql", "GraphQL has the path /graphql in harness.yaml"}, {"api.example.com", "/v2/GraphQL", "GraphQL has the path /graphql in harness.yaml"},
		{"", "/graphql", ""}, {"", "/orgs/none", ""}, {"old.example.com", "/api/graphql", ""},
	} {
		if got := m.Near(tc.host, codec.Request{Method: "POST", Path: tc.path}); got != tc.want {
			t.Errorf("near %q %s: got %q, want %q", tc.host, tc.path, got, tc.want)
		}
	}
	if !m.Mapped("api.example.com") || m.Mapped("example.com") {
		t.Error("the mapped hosts are wrong")
	}
}
