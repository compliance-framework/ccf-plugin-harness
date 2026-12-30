package protobuf

import (
	"maps"
	"net/http"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refgrpc"
)

const (
	getCrate = "depot.v1.Depot/GetCrate"
	list     = "depot.v1.Depot/ListCrates"
)

func depot(t testing.TB) *contract.Folder {
	t.Helper()
	folder, err := contract.Open(refgrpc.Contract)
	if err != nil {
		t.Fatal(err)
	}
	return folder
}

func TestIdentify(t *testing.T) {
	c, err := New(depot(t), "depot")
	if err != nil {
		t.Fatal(err)
	}
	for call, want := range map[string]struct {
		op     string
		status codec.MatchStatus
		stream string
		path   string
		params map[string]string
		owns   bool
	}{
		"POST /depot.v1.Depot/GetCrate":     {getCrate, codec.Scoped, "", "/depot.v1.Depot/GetCrate", nil, true},
		"POST /depot.v1.Depot/ListCrates":   {list, codec.Scoped, "", "/depot.v1.Depot/ListCrates", nil, true},
		"POST /depot.v1.Depot/WatchCrates":  {"depot.v1.Depot/WatchCrates", codec.Scoped, contract.StreamServer, "/depot.v1.Depot/WatchCrates", nil, true},
		"POST /depot.v1.Depot/Load":         {"depot.v1.Depot/Load", codec.Unscoped, contract.StreamClient, "/depot.v1.Depot/Load", nil, true},
		"GET /v1/depots/north/crates":       {list, codec.Scoped, "", "/v1/{parent=depots/*}/crates", map[string]string{"parent": "depots/north"}, true},
		"POST /v1/depots/north/crates":      {},
		"GET /v1/depots/north":              {},
		"POST /depot.v1.Depot/Other":        {owns: true},
		"POST /depot.v1.Depot/GetCrate/":    {owns: true},
		"POST depot.v1.Depot/GetCrate":      {owns: true},
		"POST /depot.v1.Other/GetCrate":     {},
		"POST /grpc.health.v1.Health/Check": {},
		"POST /":                            {},
	} {
		method, path, _ := strings.Cut(call, " ")
		m := c.Identify(&codec.Request{Method: method, Path: path})
		if m.Op != want.op || m.Status != want.status || m.Stream != want.stream || m.Path != want.path || !maps.Equal(m.Params, want.params) {
			t.Errorf("%s: got %+v", call, m)
		}
		if got := c.Owns(method, path); got != want.owns {
			t.Errorf("%s: owns it: %v", call, got)
		}
	}
}

// Of two forms that take one path the one that says more is meant, whatever their order is.
func TestTheMostSpecificRESTForm(t *testing.T) {
	folder := depot(t)
	index := *folder.Specs["depot"].Index
	form := func(id, path string) contract.IndexOperation {
		return contract.IndexOperation{ID: "depot.v1.Depot/" + id, Method: "POST", Path: "/depot.v1.Depot/" + id, REST: []contract.RESTForm{{Method: "GET", Path: path}}}
	}
	// ** can be empty, so the second takes the path of the list too.
	index.Operations = append([]contract.IndexOperation{form("Any", "/v1/{name=**}"), form("AnyCrate", "/v1/{name=depots/*/crates/**}")}, index.Operations...)
	folder.Specs["depot"].Index = &index
	c, err := New(folder, "depot")
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{"/v1/depots/north/crates": list, "/v1/depots/north": "depot.v1.Depot/Any", "/v1/depots/north/crates/a/b": "depot.v1.Depot/AnyCrate"} {
		if m := c.Identify(&codec.Request{Method: http.MethodGet, Path: path}); m.Op != want {
			t.Errorf("%s is %s", path, m.Op)
		}
	}
}

func TestPaging(t *testing.T) {
	folder := depot(t)
	c, err := New(folder, "depot")
	if err != nil {
		t.Fatal(err)
	}
	want := codec.Paging{Cursor: "pageToken", Size: "pageSize", Next: "/nextPageToken"}
	if got := c.Paging(list); got != want {
		t.Errorf("got %+v", got)
	}
	if c.Paging(getCrate) != (codec.Paging{}) || c.Paging("other") != (codec.Paging{}) {
		t.Error("an operation without pages has some")
	}
	for text, more := range map[string]bool{`{"nextPageToken": "2"}`: true, `{"crates": []}`: false, `{}`: false} {
		overGRPC, overREST := answer(fine, message(t, c, list, true, text)), restAnswer(http.StatusOK, text)
		if hasMore(c, list, overGRPC) != more || hasMore(c, list, overREST) != more {
			t.Errorf("%s: more: %v and %v", text, hasMore(c, list, overGRPC), hasMore(c, list, overREST))
		}
		if hasMore(c, getCrate, overREST) || hasMore(c, "other", overGRPC) {
			t.Errorf("%s: an operation without pages has more", text)
		}
	}
	if hasMore(c, list, answer(map[string]string{"Grpc-Status": "5"}, message(t, c, list, true, `{"nextPageToken": "2"}`))) {
		t.Error("an error has more")
	}
	for _, text := range []string{`{"error": {"code": 404, "status": "NOT_FOUND"}}`, `{"nextPageToken": 2`, `{"nextPageToken": "2", "other": 1}`} {
		if hasMore(c, list, restAnswer(http.StatusNotFound, text)) {
			t.Errorf("%s has more", text)
		}
	}
	for name, tc := range map[string]struct {
		pages contract.PageParams
		want  string
	}{
		"by the name in JSON": {contract.PageParams{Cursor: "pageToken", Size: "page_size", Next: "/next_page_token"}, ""},
		"no such cursor":      {contract.PageParams{Cursor: "token"}, "depot.v1.ListCratesRequest has no text token"},
		"a cursor of numbers": {contract.PageParams{Cursor: "page_size"}, "has no text page_size"},
		"no such size":        {contract.PageParams{Size: "max_results"}, "has no number max_results"},
		"a size of text":      {contract.PageParams{Size: "parent"}, "has no number parent"},
		"no way on":           {contract.PageParams{Next: "/crates"}, "depot.v1.ListCratesResponse has no text /crates"},
		"an offset":           {contract.PageParams{Offset: "page_size"}, "which has a cursor and a size"},
	} {
		folder.Config.Pages = map[string]contract.PageParams{list: tc.pages}
		if _, err := New(folder, "depot"); (err == nil) != (tc.want == "") || err != nil && !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want %q", name, err, tc.want)
		}
	}
}

func TestAFolderThatDoesNotAgree(t *testing.T) {
	for want, change := range map[string]func(*contract.Folder){
		"depot is no protobuf specification": func(f *contract.Folder) { f.Specs["depot"].Format = contract.FormatOpenAPI },
		"spec/depot.proto.txt: does not start with": func(f *contract.Folder) {
			f.Specs["depot"].SubsetData = []byte("{}")
		},
		"spec/depot.proto.txt: does not have depot.v1.Depot/Load, which is in the scope": func(f *contract.Folder) {
			f.Scope.Operations = append(f.Scope.Operations, contract.ScopeOperation{ID: "depot.v1.Depot/Load", Spec: "depot"})
		},
		"has depot.v1.Depot/ListCrates otherwise than spec/depot.index.json": func(f *contract.Folder) {
			for i := range f.Specs["depot"].Index.Operations {
				f.Specs["depot"].Index.Operations[i].REST = nil
			}
		},
	} {
		folder := depot(t)
		change(folder)
		if _, err := New(folder, "depot"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("got %v, want %s", err, want)
		}
	}
}

// hasMore asks for a next page. An answer of protobuf always tells it.
func hasMore(c *Codec, op string, resp *codec.Response) bool {
	more, told := c.More(op, nil, resp)
	if !told {
		panic("nobody tells whether " + op + " has a next page")
	}
	if next := c.Next(op, nil, resp); len(next) == 1 != more {
		panic(op + " does not give what leads to its next page")
	}
	return more
}
