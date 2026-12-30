package protobuf

import (
	"strings"
	"testing"
)

func TestSelect(t *testing.T) {
	const list = "depot.v1.Depot/ListCrates"
	c, err := New(depot(t), "depot")
	if err != nil {
		t.Fatal(err)
	}
	grpc, err := c.Build(list, map[string]any{"parent": "depots/north", "pageSize": 5, "state": "STORED", "readMask": "name,state"})
	if err != nil {
		t.Fatal(err)
	}
	overREST := rest("GET /v1/depots/north/crates?pageSize=5&state=STORED&readMask=name,state", "")
	for _, tc := range []struct {
		want map[string]string
		fits bool
	}{
		{map[string]string{"parent": "depots/north"}, true},
		{map[string]string{"parent": "depots/south"}, false},
		{map[string]string{"parent": "depots/north", "pageSize": "5"}, true},
		{map[string]string{"parent": "depots/north", "page_size": "5"}, true}, // as the specification writes it
		{map[string]string{"parent": "depots/north", "pageSize": "6"}, false},
		{map[string]string{"state": "STORED", "readMask": "name,state"}, true},
		{map[string]string{"state": "1"}, true}, // an enum by its number
		{map[string]string{"state": "2"}, false},
		{map[string]string{"pageToken": ""}, true}, // a client cannot say that it left it out
		{map[string]string{"pageToken": "x"}, false},
		{map[string]string{"other": ""}, false},
	} {
		if got := c.Fits(list, grpc, c.Identify(grpc), tc.want); got != tc.fits {
			t.Errorf("gRPC with %v: got %v", tc.want, got)
		}
		if got := c.Fits(list, overREST, c.Identify(overREST), tc.want); got != tc.fits {
			t.Errorf("REST with %v: got %v", tc.want, got)
		}
	}
	broken := *grpc
	broken.Body = []byte("x")
	if c.Fits(list, &broken, c.Identify(&broken), map[string]string{"pageToken": ""}) {
		t.Error("a message that cannot be read fits")
	}
	if has, ok := c.Selects(list, "other"); ok || strings.Join(has, " ") != "parent pageSize pageToken state readMask" {
		t.Errorf("got %v, %v", has, ok)
	}
	// A message inside has its fields behind its name.
	event := c.operations["depot.v1.Depot/WatchCrates"].method.Output()
	if got := strings.Join(plainFields(event, true), " "); !strings.HasPrefix(got, "crate.name crate.state crate.sealed") || !strings.HasSuffix(got, " time") {
		t.Errorf("got %s", got)
	}
	for name, want := range map[string]string{"crate.name": "crate name", "crate": "", "crate.size.width": "crate size width", "time": "time", "time.seconds": "", "name": "", "crate.none": ""} {
		if got := strings.Join(jsonPath(event, name), " "); got != want {
			t.Errorf("%s: got %q, want %q", name, got, want)
		}
	}
}
