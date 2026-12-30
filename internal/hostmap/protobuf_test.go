package hostmap

import (
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refgrpc"
)

// A protobuf specification has no prefix: its codec says which paths are its own, before every prefix has its turn.
func TestRoutesOfProtobuf(t *testing.T) {
	folder, err := contract.Open(refemu.Contract)
	if err != nil {
		t.Fatal(err)
	}
	depot, err := contract.Open(refgrpc.Contract)
	if err != nil {
		t.Fatal(err)
	}
	folder.Specs["depot"] = depot.Specs["depot"]
	rest := contract.Route{Spec: "rest", Hosts: []string{"api.example.com"}, Prefix: "/"}
	exact := contract.Route{Spec: "rest", Hosts: []string{"auth.example.com"}, Path: "/token"}
	for _, tc := range []struct{ prefix, host, method, path, spec, vendorPath string }{
		{"", "", "POST", "/depot.v1.Depot/GetCrate", "depot", "/depot.v1.Depot/GetCrate"},
		{"", "", "POST", "/depot.v1.Depot/Nothing", "depot", "/depot.v1.Depot/Nothing"},
		{"", "", "GET", "/v1/depots/north/crates", "depot", "/v1/depots/north/crates"},
		{"", "", "POST", "/v1/depots/north/crates", "rest", "/v1/depots/north/crates"},
		{"", "", "GET", "/orgs/a", "rest", "/orgs/a"},
		{"", "", "POST", "/token", "rest", "/token"},
		{"", "depot.example.com", "GET", "/v1/depots/north/crates", "depot", "/v1/depots/north/crates"},
		{"", "depot.example.com", "GET", "/orgs/a", "", "/orgs/a"},
		{"", "api.example.com", "POST", "/depot.v1.Depot/GetCrate", "rest", "/depot.v1.Depot/GetCrate"},
		{"/depot", "", "GET", "/depot/v1/depots/north/crates", "depot", "/v1/depots/north/crates"},
		{"/depot", "", "GET", "/v1/depots/north/crates", "rest", "/v1/depots/north/crates"},
		{"/depot", "", "POST", "/depot.v1.Depot/GetCrate", "depot", "/depot.v1.Depot/GetCrate"},       // a gRPC client cannot put it before
		{"/depot", "", "POST", "/depot/depot.v1.Depot/GetCrate", "depot", "/depot.v1.Depot/GetCrate"}, // the proxy tells it to the emulator so
		{"/depot", "depot.example.com", "GET", "/v1/depots/north/crates", "depot", "/v1/depots/north/crates"},
	} {
		folder.Config.Routes = []contract.Route{rest, {Spec: "depot", Hosts: []string{"depot.example.com"}, EndpointPrefix: tc.prefix}, exact}
		m, err := New(folder)
		if err != nil {
			t.Fatal(err)
		}
		r, path := m.FindCall(tc.host, tc.method, tc.path)
		spec := ""
		if r != nil {
			spec = r.Spec
		}
		if spec != tc.spec || path != tc.vendorPath {
			t.Errorf("with %q, %q %s %s: got %s and %s, want %s and %s", tc.prefix, tc.host, tc.method, tc.path, spec, path, tc.spec, tc.vendorPath)
		}
	}
}
