package specs

import (
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/protospec"
)

// What stands in harness.yaml by itself for a service that follows Google's rules, and for one that does not.
func TestProposeProtobuf(t *testing.T) {
	resource, err := os.ReadFile("../internal/refgrpc/proto/google/api/resource.proto")
	if err != nil {
		t.Fatal(err)
	}
	data, err := protospec.Join([]protospec.File{{Path: "shop/v1/shop.proto", Text: `syntax = "proto3";
package shop.v1;
import "google/api/client.proto";
import "google/api/resource.proto";
import "google/protobuf/api.proto";
import "shop/v1/other.proto";
service Shop {
  option (google.api.default_host) = "Shop.example.com:443";
  rpc ListItems(Paged) returns (Items);
  rpc GetItem(Named) returns (HTTPItem);
  rpc ListOwn(OwnNames) returns (OwnPages);
  rpc ListTwice(Twice) returns (Items);
  rpc ListNumbers(Numbers) returns (Items);
  rpc GetCount(Named) returns (Count);
  rpc ListOthers(Paged) returns (Others);
  rpc GetShelf(Named) returns (Shelf);
  rpc GetAll(Named) returns (All);
  rpc ListEvents(Paged) returns (Events);
  rpc GetOdd(Named) returns (Odd__Box);
}
service Stock { rpc GetPlace(Named) returns (Place); }
message Named { string name = 1; }
message Paged { int32 page_size = 1; string page_token = 2; }
message Items { repeated HTTPItem items = 1; string next_page_token = 2; repeated Count counts = 3; }
message HTTPItem { string id = 1; string name = 2; }
message OwnNames { uint32 max_results = 1; string start_cursor = 2; string filter = 3; }
message OwnPages { repeated Place places = 1; string next_cursor = 2; string name = 3; }
message Twice { int32 page_size = 1; string first_token = 2; string second_token = 3; }
message Numbers { string page_size = 1; string page_token = 2; }
message Count { int32 count = 1; int32 name = 2; }
message Place { option (google.api.resource) = { type: "shop.example.com/Place" pattern: "places/{place}" name_field: "place_name" }; string name = 1; string place_name = 2; }
message Shelf { string name = 1; repeated HTTPItem items = 2; repeated Place places = 3; }
message All { repeated HTTPItem items = 1; }
message Events { repeated google.protobuf.Method methods = 1; string next_page_token = 2; }
message Odd__Box { string name = 1; }
message Others { repeated other.HTTPItem items = 1; string next_page_token = 2; }
`}, {Path: "shop/v1/other.proto", Text: "syntax = \"proto3\";\npackage other;\nmessage HTTPItem { string uid = 1; }\n"},
		{Path: "google/api/client.proto", Text: "syntax = \"proto3\";\npackage google.api;\nimport \"google/protobuf/descriptor.proto\";\nextend google.protobuf.ServiceOptions { string default_host = 1049; }\n"},
		{Path: "google/api/resource.proto", Text: string(resource)}})
	if err != nil {
		t.Fatal(err)
	}
	item := contract.Resource{Name: "http_item", Schema: "shop.v1.HTTPItem", Key: []string{"name"}}
	place := contract.Resource{Name: "place", Schema: "shop.v1.Place", Key: []string{"placeName"}}
	hosts := []string{"shop.example.com"}
	for name, tc := range map[string]struct {
		ops       []string // List... has pages
		use       contract.Use
		hosts     []string
		resources []contract.Resource
		pages     map[string]contract.PageParams
		notes     []string
	}{
		"by the rules":              {ops: []string{"Shop/ListItems", "Shop/GetItem"}, hosts: hosts, resources: []contract.Resource{item}},
		"without a host":            {ops: []string{"Stock/GetPlace"}, resources: []contract.Resource{place}},
		"names of its own":          {ops: []string{"Shop/ListOwn"}, hosts: hosts, resources: []contract.Resource{place}, pages: map[string]contract.PageParams{"shop.v1.Shop/ListOwn": {Cursor: "startCursor", Size: "maxResults", Next: "/nextCursor"}}},
		"two that it can be":        {ops: []string{"Shop/ListTwice"}, hosts: hosts, resources: []contract.Resource{item}, notes: []string{"shop.v1.Shop/ListTwice has pages, and its fields do not tell"}},
		"a size that is a text":     {ops: []string{"Shop/ListNumbers"}, hosts: hosts, resources: []contract.Resource{item}, notes: []string{"shop.v1.Shop/ListNumbers has pages, and its fields do not tell"}},
		"nothing tells them apart":  {ops: []string{"Shop/GetCount"}, hosts: hosts, notes: []string{"no message in the answer of shop.v1.Shop/GetCount has a field name, id or uid"}},
		"two of one name":           {ops: []string{"Shop/GetItem", "Shop/ListOthers"}, hosts: hosts, resources: []contract.Resource{item}, notes: []string{"shop.v1.HTTPItem and other.HTTPItem would both be the resource http_item"}},
		"an object with lists":      {ops: []string{"Shop/GetShelf"}, hosts: hosts, resources: []contract.Resource{{Name: "shelf", Schema: "shop.v1.Shelf", Key: []string{"name"}}}},
		"a list without pages":      {ops: []string{"Shop/GetAll"}, hosts: hosts, resources: []contract.Resource{item}},
		"one of protobuf's own":     {ops: []string{"Shop/ListEvents"}, hosts: hosts, notes: []string{"no message in the answer of shop.v1.Shop/ListEvents has a field name"}},
		"a name that is no label":   {ops: []string{"Shop/GetOdd"}, hosts: hosts, notes: []string{"shop.v1.Odd__Box gives no name that a resource can have"}},
		"one that nothing is about": {ops: []string{"Shop/ListItems"}, use: contract.UseSeed, hosts: hosts},
	} {
		var ops []contract.ScopeOperation
		for _, id := range tc.ops {
			op := contract.ScopeOperation{ID: "shop.v1." + id, Use: contract.UseRead, Pagination: contract.PaginationNone}
			if tc.use != "" {
				op.Use = tc.use
			}
			if strings.Contains(id, "/List") {
				op.Pagination = contract.PaginationCursor
			}
			ops = append(ops, op)
		}
		got, err := ProposeProtobuf(data, ops)
		if err != nil {
			t.Fatal(err)
		}
		if tc.pages == nil {
			tc.pages = map[string]contract.PageParams{}
		}
		if !slices.Equal(got.Hosts, tc.hosts) || !reflect.DeepEqual(got.Resources, tc.resources) || !reflect.DeepEqual(got.Pages, tc.pages) || len(got.Notes) != len(tc.notes) {
			t.Errorf("%s: got %+v", name, got)
			continue
		}
		for i, want := range tc.notes {
			if !strings.Contains(got.Notes[i], want) {
				t.Errorf("%s: got %q, want %q", name, got.Notes[i], want)
			}
		}
	}
	if _, err := ProposeProtobuf(data, []contract.ScopeOperation{{ID: "shop.v1.Shop/Burn"}}); err == nil || !strings.Contains(err.Error(), "shop.v1.Shop/Burn") {
		t.Errorf("a method that is not there: %v", err)
	}
	for name, want := range map[string]string{"ResourceSearchResult": "resource_search_result", "IAMPolicy": "iam_policy", "A": "a", "Move_Item": "move_item", "Sha256Sum": "sha256_sum"} {
		if got := labelOf(name); got != want {
			t.Errorf("%s: got %s, want %s", name, got, want)
		}
	}
}
