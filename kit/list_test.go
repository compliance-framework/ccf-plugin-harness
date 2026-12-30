package kit

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/madeup"
)

// listVendor has lists inside an object: one with a cursor, which harness.yaml has a place for, and one with numbers.
func listVendor(next string) madeup.Vendor {
	list := func(op, param, kind string) string {
		return `
    get:
      operationId: ` + op + `
      parameters: [{ name: ` + param + `, in: query, schema: { type: ` + kind + ` } }, { name: limit, in: query, schema: { type: integer } }]
      responses: { "200": { description: ok, content: { application/json: { schema: { type: object } } } } }`
	}
	return madeup.Vendor{
		Spec:       "openapi: 3.0.3\ninfo: { title: t, version: \"1\" }\npaths:\n  /cursor:" + list("byCursor", "after", "string") + "\n  /number:" + list("byNumber", "page", "integer") + "\n",
		Operations: []contract.ScopeOperation{{ID: "byCursor", Pagination: contract.PaginationCursor}, {ID: "byNumber", Pagination: contract.PaginationPage}},
		More:       next,
	}
}

func TestListInAnObject(t *testing.T) {
	s, err := New(os.DirFS(madeup.Folder(t, listVendor("pages: { byCursor: { next: /meta/after } }\n"))))
	if err != nil {
		t.Fatal(err)
	}
	three := []int{1, 2, 3}
	s.Handle("byCursor", func(r *Request) (*Response, error) { return List(r, "/data/items", three, WithTotal("/meta/total")) })
	s.Handle("byNumber", func(r *Request) (*Response, error) { return List(r, "items", three[:0:0], WithTotal("total_count")) })
	get := func(target string) string {
		return strings.TrimSpace(send(t, s.Handler(), "GET "+target, "", ownToken(s)).Body.String())
	}

	var first struct {
		Data struct{ Items []int }
		Meta struct {
			Total int
			After string
		}
	}
	if err := json.Unmarshal([]byte(get("/cursor?limit=2")), &first); err != nil || len(first.Data.Items) != 2 || first.Meta.Total != 3 || first.Meta.After == "" {
		t.Errorf("got %+v, %v", first, err)
	}
	if got := get("/cursor?limit=2&after=" + first.Meta.After); got != `{"data":{"items":[3]},"meta":{"total":3}}` {
		t.Errorf("the last page is %s", got)
	}
	if got := get("/number"); got != `{"items":[],"total_count":0}` {
		t.Errorf("an empty list is %s", got)
	}
}

// Without a place for the cursor a client would take the first page for the whole list.
func TestListWithoutAWayOn(t *testing.T) {
	var logged strings.Builder
	s, err := New(os.DirFS(madeup.Folder(t, listVendor(""))), WithLog(func(line string) { logged.WriteString(line + "\n") }))
	if err != nil {
		t.Fatal(err)
	}
	s.Handle("byCursor", func(r *Request) (*Response, error) { return List(r, "items", []int{1, 2, 3}) })
	if w := send(t, s.Handler(), "GET /cursor?limit=2", "", ownToken(s)); w.Code != 500 {
		t.Errorf("got %d %s", w.Code, w.Body)
	}
	if want := "byCursor: nothing says where the answer has what leads to the next page: name it as next under pages in harness.yaml"; !strings.Contains(logged.String(), want) {
		t.Errorf("the log is %s", logged.String())
	}
	if w := send(t, s.Handler(), "GET /cursor", "", ownToken(s)); w.Code != 200 {
		t.Errorf("a list on one page: %d %s", w.Code, w.Body)
	}
	if _, err := List(&Request{operation: contract.ScopeOperation{ID: "Query.org"}}, "teams", []Object{}); err == nil || !strings.Contains(err.Error(), "gql.Connection") {
		t.Errorf("GraphQL: %v", err)
	}
}

// The total is that of the whole list on every page, whatever kind of number the message has for it.
func TestTheTotalOfMessages(t *testing.T) {
	for _, kind := range []string{"int32", "int64"} {
		proto, err := os.ReadFile("../internal/refgrpc/spec/depot.proto.txt")
		if err != nil {
			t.Fatal(err)
		}
		lock, err := os.ReadFile("../internal/refgrpc/spec.lock")
		if err != nil {
			t.Fatal(err)
		}
		with := strings.Replace(string(proto), "string next_page_token = 2;", "string next_page_token = 2;\n  "+kind+" total_size = 3;", 1)
		d := newDepot(t, map[string]string{"spec/depot.proto.txt": with, "spec.lock": strings.Replace(string(lock), contract.Sum(proto), contract.Sum([]byte(with)), 1)})
		d.Handle(listCrates, func(r *Request) (*Response, error) {
			return List(r, "crates", r.Store.List("crate", "depots/north"), WithTotal("totalSize"))
		})
		next := ""
		for range 2 {
			var got struct {
				Crates        []any
				TotalSize     any
				NextPageToken string
			}
			w := send(t, d.Handler(), "GET /v1/depots/north/crates?pageSize=2&pageToken="+next, "", ownToken(d.Server))
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || len(got.Crates) != 2 || fmt.Sprint(got.TotalSize) != "5" {
				t.Errorf("%s: %s, %v", kind, w.Body, err)
			}
			next = got.NextPageToken
		}
	}
}

func ownToken(s *Server) string { return "Authorization: Bearer " + s.Creds().Bearer }
