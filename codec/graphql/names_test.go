package graphql

import (
	"fmt"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// The names of the schema are told from those that the client made up, and what an operation is served at is known.
func TestNames(t *testing.T) {
	c := standard(t)
	for want, tc := range map[string]struct {
		body   string
		status int
	}{
		"[/operationName /query /variables /variables/filter /variables/filter/text] 2": {`{"query": "x", "operationName": "x", "variables": {"mine": {"filter": 1}, "filter": {"text": "x", "mine": 1}}}`, 0},
		"[/data /data/shop /data/shop/name] 1":                                          {`{"data": {"mine": {"name": "x"}, "shop": {"name": "x"}}}`, 200},
		"[/errors /errors/locations /errors/locations/line /errors/message] 1":          {`{"errors": [{"message": "x", "locations": [{"line": 1}], "mine": 1}]}`, 200},
	} {
		names, others := codec.Fields([]byte(tc.body), c.Names("Query.shop", tc.status))
		if got := fmt.Sprint(names, others); got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	}
	for want, routes := range map[string][]contract.Route{"": nil, "/graphql": {{Spec: "rest", Path: "/x"}, {Spec: "graphql", Path: "/graphql"}, {Spec: "graphql", Path: "/other"}}, "/v2/": {{Spec: "graphql", Prefix: "/v2/"}}} {
		folder := folderOf(t, schemaOfTheShop(t), op("Query.shop"))
		folder.Config.Routes = routes
		served, err := New(folder, "graphql")
		if err != nil {
			t.Fatal(err)
		}
		if m := served.Identify(post(`{ shop(name: "a") { id } }`)); m.Path != want || m.Op != "Query.shop" {
			t.Errorf("got %+v, want the path %q", m, want)
		}
	}
}
