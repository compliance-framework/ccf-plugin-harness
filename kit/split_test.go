package kit

import (
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/codec/openapi"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/kit/gql"
	"github.com/compliance-framework/ccf-plugin-harness/kit/page"
)

// A list that fits on one page comes on three or more after a reset with splitPages, where the answer leads to the next page.
func TestCutThatIsSplit(t *testing.T) {
	number, cursor, offset, id := openapi.Paging{Page: "at", Size: "limit"}, openapi.Paging{Cursor: "at", Size: "limit"}, openapi.Paging{Offset: "at", Size: "limit"}, openapi.Paging{LastID: "at", ID: "id", Size: "limit"}
	for name, c := range map[string]struct {
		kind   string
		paging openapi.Paging
		items  int
		split  bool
		want   string // the sizes of the pages
	}{
		"a Link header":            {contract.PaginationLink, number, 5, true, "[2 2 1]"},
		"a Link header with an id": {contract.PaginationLink, id, 5, true, "[2 2 1]"},
		"a cursor":                 {contract.PaginationCursor, cursor, 5, true, "[2 2 1]"},
		"three items":              {contract.PaginationCursor, cursor, 3, true, "[1 1 1]"},
		"four items":               {contract.PaginationLink, number, 4, true, "[1 1 1 1]"},
		"six items":                {contract.PaginationLink, cursor, 6, true, "[2 2 2]"},
		"seven items":              {contract.PaginationCursor, cursor, 7, true, "[3 3 1]"},
		"two items":                {contract.PaginationCursor, cursor, 2, true, "[1 1]"},
		"one item":                 {contract.PaginationCursor, cursor, 1, true, "[1]"},
		"none":                     {contract.PaginationCursor, cursor, 0, true, "[0]"},
		"more than a page":         {contract.PaginationCursor, cursor, 12, true, "[10 2]"},
		"without splitPages":       {contract.PaginationCursor, cursor, 5, false, "[5]"},
		"the number of a page":     {contract.PaginationPage, number, 5, true, "[5]"}, // a short page can be the last for the client
		"an offset":                {contract.PaginationCursor, offset, 5, true, "[5]"},
		"the id of the last item":  {contract.PaginationCursor, id, 5, true, "[5]"},
	} {
		var items, seen []thing
		for i := range c.items {
			items = append(items, thing{i + 1})
		}
		r := &Request{Query: url.Values{"limit": {"10"}}, operation: contract.ScopeOperation{Pagination: c.kind}, paging: c.paging, server: &Server{cursors: page.NewCursors(), loaded: &loaded{split: c.split}}}
		var sizes []int
		for range 9 {
			got, err := Cut(r, items)
			if err != nil {
				t.Fatal(name, err)
			}
			sizes, seen = append(sizes, len(got.Items)), append(seen, got.Items...)
			if got.Next == "" {
				break
			}
			r.Query.Set("at", got.Next)
		}
		if got := fmt.Sprint(sizes); got != c.want || fmt.Sprint(seen) != fmt.Sprint(items) {
			t.Errorf("%s: pages of %s with %v, want %s", name, got, seen, c.want)
		}
	}
}

// The answer says that it was split, so that the proxy does not take the short page for a mistake; and no longer than asked.
func TestResetWithSplitPages(t *testing.T) {
	s := newServer(t, nil)
	s.Handle("teams/list", func(r *Request) (*Response, error) {
		resp, err := Page(r, r.Store.List("team", r.Path["org"]))
		if resp != nil && r.Query.Get("page") == "9" {
			resp.Header.Set(contract.SplitHeader, "of a handler")
		}
		return resp, err
	})
	h := s.Handler()
	for _, c := range []struct {
		reset, page string
		split       bool
	}{{"", "", false}, {`{"splitPages": true}`, "", true}, {`{"scenario": "baseline"}`, "", false}, {"", "&page=9", false}} {
		if w := send(t, h, "POST /_emu/reset", c.reset); w.Code != 204 {
			t.Fatal(w.Body)
		}
		w := send(t, h, "GET /orgs/example-org/teams?per_page=100"+c.page, "")
		if got := w.Header().Get(contract.SplitHeader); w.Code != 200 || (got == "true") != c.split || got != "" && !c.split || strings.Contains(w.Header().Get("Link"), `rel="next"`) != c.split {
			t.Errorf("after %q: %d, %q, %q", c.reset, w.Code, got, w.Header().Get("Link"))
		}
	}
}

func TestSplitConnection(t *testing.T) {
	list := []string{"a", "b", "c"}
	pages := func(items []string, args map[string]any) (out string) {
		for range 9 {
			whole, err := gql.Connection(items, args)
			if err != nil {
				t.Fatal(err)
			}
			got := splitConnection(whole, args).(map[string]any)
			info := got["pageInfo"].(map[string]any)
			out += fmt.Sprint(got["nodes"], len(got["edges"].([]any)), got["totalCount"])
			if info["hasNextPage"] != true {
				return out
			}
			args = map[string]any{"first": args["first"], "after": info["endCursor"]}
		}
		return out
	}
	for name, c := range map[string]struct {
		items []string
		args  map[string]any
		want  string
	}{
		"all on one page":  {list, map[string]any{"first": 10}, "[a] 1 3[b] 1 3[c] 1 3"},
		"more than a page": {list, map[string]any{"first": 1}, "[a] 1 3[b] 1 3[c] 1 3"},
		"two items":        {list[:2], map[string]any{"first": 10}, "[a] 1 2[b] 1 2"},
		"seven items":      {strings.Split("abcdefg", ""), map[string]any{"first": 10}, "[a b c] 3 7[d] 1 7[e] 1 7[f] 1 7[g] 1 7"},
		"one item":         {list[:1], map[string]any{"first": 10}, "[a] 1 1"},
		"from the end":     {list, map[string]any{"last": 10}, "[a b c] 3 3"},
	} {
		if got := pages(c.items, c.args); got != c.want {
			t.Errorf("%s: got %s, want %s", name, got, c.want)
		}
	}
	for _, other := range []any{nil, "text", map[string]any{"name": "a"}, []any{1, 2}} {
		if got := splitConnection(other, nil); fmt.Sprint(got) != fmt.Sprint(other) {
			t.Errorf("%v became %v", other, got)
		}
	}
}

// A list that the plugin stops reading on purpose comes as it is asked for: on short pages the plugin would see a part of it.
func TestAListWithStopsEarlyIsNotSplit(t *testing.T) {
	const why = "the newest only"
	for early, want := range map[string]int{"": 1, why: 3} {
		r := &Request{Query: url.Values{"limit": {"10"}}, operation: contract.ScopeOperation{Pagination: contract.PaginationLink, StopsEarly: early},
			paging: openapi.Paging{Page: "at", Size: "limit"}, server: &Server{cursors: page.NewCursors(), loaded: &loaded{split: true}}}
		got, err := Cut(r, []int{1, 2, 3})
		if err != nil {
			t.Fatal(err)
		}
		if len(got.Items) != want {
			t.Errorf("stopsEarly %q: %d items on the first page, want %d", early, len(got.Items), want)
		}
	}

	org := contract.ScopeOperation{ID: "Query.org", Pagination: contract.PaginationConnection, Fields: []string{"Org.teams"}}
	orgs := contract.ScopeOperation{ID: "Query.orgs", Pagination: contract.PaginationConnection}
	stops := orgs
	stops.StopsEarly = why
	const one, both = `{ org(login: "acme") { teams(first: 10) { nodes { name } } } }`, `{ org(login: "acme") { teams(first: 10) { nodes { name } } } orgs(first: 10) { nodes { login } } }`
	for name, c := range map[string]struct {
		orgs  contract.ScopeOperation
		query string
		teams int
	}{
		"no stopsEarly":                {orgs, both, 1},
		"another operation has it":     {stops, one, 1},
		"one of the document's has it": {stops, both, 4},
	} {
		s := graphServer(t, []contract.ScopeOperation{org, c.orgs})
		s.Field("Query.org", organization)
		s.Field("Org.teams", func(r *Request, parent Object, args map[string]any) (any, error) {
			return gql.Connection(r.Store.List("team", parent["login"].(string)), args)
		})
		s.Field("Query.orgs", func(r *Request, _ Object, args map[string]any) (any, error) {
			return gql.Connection(r.Store.List("org", ""), args)
		})
		h := s.Handler()
		if w := send(t, h, "POST /_emu/reset", `{"splitPages": true}`); w.Code != 204 {
			t.Fatal(w.Body)
		}
		answer, _ := graph(t, h, c.query, nil)
		if got := strings.Count(answer, `"name"`); got != c.teams {
			t.Errorf("%s: %d teams on the first page, want %d: %s", name, got, c.teams, answer)
		}
	}
}
