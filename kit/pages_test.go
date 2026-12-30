package kit

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/codec/openapi"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/madeup"
	"github.com/compliance-framework/ccf-plugin-harness/kit/page"
)

func TestPageByLink(t *testing.T) {
	s := newServer(t, nil)
	s.Handle("teams/list", func(r *Request) (*Response, error) { return Page(r, r.Store.List("team", r.Path["org"])) })
	s.Handle("orgs/list-members", func(r *Request) (*Response, error) { return Page(r, []Object(nil)) })
	h := s.Handler()
	get := func(target string) ([]map[string]any, http.Header) {
		t.Helper()
		w := send(t, h, "GET "+target, "")
		var list []map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || w.Code != 200 || list == nil {
			t.Fatalf("%s: %d %s, %v", target, w.Code, w.Body, err)
		}
		return list, w.Header()
	}
	var seen []string
	pages := 0
	for target := "/orgs/example-org/teams?per_page=2"; target != ""; pages++ {
		list, header := get(target)
		for _, team := range list {
			seen = append(seen, team["slug"].(string))
		}
		target = ""
		for link := range strings.SplitSeq(header.Get("Link"), ", ") {
			if next, ok := strings.CutSuffix(link, `>; rel="next"`); ok {
				target = strings.TrimPrefix(next, "<http://127.0.0.1:18090")
			}
		}
	}
	if pages != 2 || !slices.Equal(seen, []string{"team-1", "team-2", "team-3"}) {
		t.Errorf("%d pages with %v", pages, seen)
	}
	for target, want := range map[string]int{"/orgs/example-org/teams": 3, "/orgs/example-org/teams?per_page=2&page=9": 0, "/orgs/example-org/teams?page=0&per_page=0": 3,
		"/orgs/example-org/teams?page=9223372036854775807": 0, "/orgs/example-org/teams?page=4611686018427387905&per_page=2": 0, "/orgs/example-org/teams?per_page=9223372036854775807&page=2": 0,
		"/orgs/example-org/members": 0} {
		if list, header := get(target); len(list) != want || strings.Contains(header.Get("Link"), "next") {
			t.Errorf("%s: %d items with %q, want %d", target, len(list), header.Get("Link"), want)
		}
	}
	list, header := get("/orgs/example-org/teams?per_page=1")
	if len(list) != 1 || !strings.HasPrefix(header.Get("Link"), "<http://127.0.0.1:18090/orgs/example-org/teams?page=2&per_page=1>") {
		t.Errorf("got %q", header.Get("Link"))
	}
}

func TestCutByNumberAndCursor(t *testing.T) {
	items := []int{1, 2, 3, 4, 5}
	request := func(kind, param, value string) *Request {
		paging := openapi.Paging{Page: "page", Size: "limit", Max: 2}
		if kind == contract.PaginationCursor {
			paging.Page, paging.Cursor = "", "after"
		}
		return &Request{Query: url.Values{"limit": {"2"}, param: {value}}, operation: contract.ScopeOperation{Pagination: kind},
			paging: paging, server: &Server{cursors: page.NewCursors()}}
	}
	r := request(contract.PaginationPage, "page", "2")
	if got, err := Cut(r, items); err != nil || !slices.Equal(got.Items, []int{3, 4}) || got.Next != "3" || got.Total != 5 || got.Link != "" {
		t.Errorf("by number: %+v, %v", got, err)
	}
	r = request(contract.PaginationCursor, "after", "")
	var seen []int
	for {
		got, err := Cut(r, items)
		if err != nil {
			t.Fatal(err)
		}
		seen = append(seen, got.Items...)
		if got.Next == "" {
			break
		}
		r.Query.Set("after", got.Next)
	}
	if !slices.Equal(seen, items) {
		t.Errorf("by cursor: %v", seen)
	}
	r.Query.Set("after", "made-up")
	if _, err := Cut(r, items); err == nil || asStatus(err).status != 422 {
		t.Errorf("a cursor that was made up gives %v", err)
	}
	r.Query.Set("after", r.server.cursors.Write(9)) // the list was longer
	if _, err := Cut(r, items); err == nil || asStatus(err).status != 422 {
		t.Errorf("a cursor behind the end gives %v", err)
	}
	r.Query.Set("after", r.server.cursors.Write(4))
	r.Query.Set("limit", "9223372036854775807")
	r.paging.Max = 0
	if got, err := Cut(r, items); err != nil || !slices.Equal(got.Items, []int{5}) || got.Next != "" {
		t.Errorf("a large size: %+v, %v", got, err)
	}
	r = request(contract.PaginationNone, "page", "2")
	if got, _ := Cut(r, items); len(got.Items) != 5 {
		t.Errorf("without pages: %+v", got)
	}
	r = request(contract.PaginationPage, "limit", "500") // more than the specification allows
	if got, _ := Cut(r, items); len(got.Items) != 2 {
		t.Errorf("a size above the most: %+v", got)
	}
}

// thing is an item with an id.
type thing struct {
	ID any `json:"id"`
}

func things(ids ...any) []thing {
	var out []thing
	for _, id := range ids {
		out = append(out, thing{id})
	}
	return out
}

// The id of the last item is no offset. A number finds its place also when its item is gone, and a text does
// not.
func TestCutByTheLastID(t *testing.T) {
	const large = int64(9007199254740993) // which a float64 does not hold
	numbers, texts := things(30, large, 10, large-1, 20), things("c", "a", "b")
	for _, tc := range []struct {
		items []thing
		last  string
		want  []thing
		next  string
	}{
		{numbers, "", things(10, 20), "20"}, {numbers, "0", things(10, 20), "20"}, {numbers, "2", things(10, 20), "20"}, {numbers, "20", things(30, large-1), "9007199254740992"},
		{numbers, "15", things(20, 30), "30"}, {numbers, "9007199254740992", things(large), ""}, {numbers, "9007199254740993", nil, ""}, {numbers, "x", nil, "refused"}, {numbers, "1.5", nil, "refused"},
		{texts, "", things("c", "a"), "a"}, {texts, "a", things("b"), ""}, {texts, "b", nil, ""}, {texts, "z", nil, "refused"},
		{nil, "", nil, ""}, {nil, "4", nil, "refused"},
		{things(1, "a"), "", nil, "broken"}, {things(1, nil), "", nil, "broken"}, {things(1.5), "", nil, "broken"}, {things(""), "", nil, "broken"}, {things(1, 2, 1), "", nil, "broken"}, {things("a", "b", "a"), "b", nil, "broken"},
	} {
		r := &Request{Query: url.Values{"since": {tc.last}, "limit": {"2"}}, operation: contract.ScopeOperation{Pagination: contract.PaginationCursor},
			paging: openapi.Paging{Size: "limit", LastID: "since", ID: "id"}, server: &Server{cursors: page.NewCursors()}}
		got, err := Cut(r, tc.items)
		status := asStatus(err)
		switch {
		case tc.next == "refused":
			if status == nil || status.status != 422 {
				t.Errorf("%v after %q: %+v, %v", tc.items, tc.last, got, err)
			}
		case tc.next == "broken":
			if err == nil || status != nil {
				t.Errorf("%v after %q: %+v, %v", tc.items, tc.last, got, err)
			}
		case err != nil || !slices.EqualFunc(got.Items, tc.want, func(a, b thing) bool { return fmt.Sprint(a) == fmt.Sprint(b) }) || got.Next != tc.next || got.Total != len(tc.items):
			t.Errorf("%v after %q: %+v, %v", tc.items, tc.last, got, err)
		}
	}
	if fmt.Sprint(numbers) != fmt.Sprint(things(30, large, 10, large-1, 20)) {
		t.Errorf("the handler's own list has another order: %v", numbers)
	}
}

// A vendor can have two ways to a page. The request says which, and not both.
func TestCutWithTwoWays(t *testing.T) {
	cursors := page.NewCursors()
	for query, want := range map[string]string{
		"": "[1 2] 2", "page=2": "[3 4] 3", "page=1&after=": "[1 2] 2", "offset=0&page=2": "[3 4] 3", "after=" + cursors.Write(4): "[5] ", "offset=3": "[4 5] ",
		"page=1&after=" + cursors.Write(4): "[5] ", "page=2&after=" + cursors.Write(4): "refused", "page=2&offset=3": "refused", "page=x": "refused",
	} {
		values, err := url.ParseQuery(query)
		if err != nil {
			t.Fatal(err)
		}
		r := &Request{Query: values, operation: contract.ScopeOperation{Pagination: contract.PaginationLink}, paging: openapi.Paging{Page: "page", Cursor: "after", Offset: "offset", Default: 2}, server: &Server{cursors: cursors}}
		got, err := Cut(r, []int{1, 2, 3, 4, 5})
		text := fmt.Sprint(got.Items, " ", got.Next)
		if status := asStatus(err); status != nil && status.status == 422 {
			text = "refused"
		} else if err != nil {
			t.Error(err)
		}
		if text != want {
			t.Errorf("%q: got %s, want %s", query, text, want)
		}
	}
}

func TestCutByOffset(t *testing.T) {
	items := []int{1, 2, 3, 4, 5}
	for start, want := range map[string]struct {
		items []int
		next  string
	}{"": {[]int{1, 2}, "2"}, "0": {[]int{1, 2}, "2"}, "2": {[]int{3, 4}, "4"}, "3": {[]int{4, 5}, ""}, "9": {[]int{}, ""}, "-1": {nil, "refused"}, "x": {nil, "refused"}} {
		r := &Request{Query: url.Values{"startAt": {start}, "limit": {"2"}}, operation: contract.ScopeOperation{Pagination: contract.PaginationCursor},
			paging: openapi.Paging{Size: "limit", Offset: "startAt"}, server: &Server{cursors: page.NewCursors()}}
		got, err := Cut(r, items)
		if want.next == "refused" {
			if err == nil || asStatus(err).status != 422 {
				t.Errorf("%q: %+v, %v", start, got, err)
			}
			continue
		}
		if err != nil || !slices.Equal(got.Items, want.items) || got.Next != want.next {
			t.Errorf("%q: %+v, %v", start, got, err)
		}
	}
}

// renamed is the reference contract with other parameters of pages for one list.
func renamed(t *testing.T, params []any, pages string) map[string]string {
	t.Helper()
	files := withSpec(t, func(operation func(string) map[string]any) {
		op := operation("/orgs/{org}/teams")
		op["parameters"] = append([]any{object{"name": "org", "in": "path", "required": true, "schema": object{"type": "string"}}}, params...)
	})
	config := read(t, "harness.yaml")
	for key := range strings.Lines(pages) { // the new ones take the place of those that the file has
		name, _, _ := strings.Cut(key, ":")
		at := strings.Index(config, "\n"+name+":") + 1
		config = config[:at] + config[at+strings.Index(config[at:], "\n")+1:]
	}
	for _, one := range []string{"pages: { teams/list: { ", "pages: { orgs/list: { lastId: since }, teams/list: { "} {
		pages = strings.Replace(pages, "pages: { teams/list: { ", one, 1)
	}
	files["harness.yaml"] = config + pages
	return files
}

// A list that is cut says how to go on, or the emulator does not start.
func TestPagesUnderOtherNames(t *testing.T) {
	parameter := func(name, kind string) object {
		return object{"name": name, "in": "query", "schema": object{"type": kind, "default": 2}}
	}
	size := parameter("per_page", "integer")
	for name, tc := range map[string]struct {
		params []any
		pages  string
		link   string // of the first page
	}{
		"named":              {[]any{parameter("p", "integer"), size}, "pages: { teams/list: { page: p } }\n", `<http://127.0.0.1:18090/orgs/example-org/teams?p=2>; rel="next"`},
		"a cursor":           {[]any{object{"name": "after", "in": "query", "schema": object{"type": "string"}}, size}, "", `<http://127.0.0.1:18090/orgs/example-org/teams?after=`},
		"an offset":          {[]any{parameter("from", "integer"), size}, "pages: { teams/list: { offset: from } }\n", `<http://127.0.0.1:18090/orgs/example-org/teams?from=2>; rel="next"`},
		"a size by name":     {[]any{parameter("page", "integer"), parameter("n", "integer")}, "pages: { teams/list: { size: n } }\n", `<http://127.0.0.1:18090/orgs/example-org/teams?page=2>; rel="next"`},
		"an id":              {[]any{parameter("since", "integer"), size}, "pages: { teams/list: { lastId: since } }\n", `<http://127.0.0.1:18090/orgs/example-org/teams?since=`},
		"a text as an id":    {[]any{parameter("starting_after", "string"), size}, "pages: { teams/list: { lastId: starting_after, idField: slug } }\n", `<http://127.0.0.1:18090/orgs/example-org/teams?starting_after=team-2>; rel="next"`},
		"documented outside": {[]any{size}, "undeclaredParams: [{ op: teams/list, name: page, docs: \"https://example.com\" }]\n", `<http://127.0.0.1:18090/orgs/example-org/teams?page=2>; rel="next"`},
		"outside, and named": {[]any{size}, "undeclaredParams: [{ op: teams/list, name: pages, docs: \"https://example.com\" }]\npages: { teams/list: { page: pages } }\n", `<http://127.0.0.1:18090/orgs/example-org/teams?pages=2>; rel="next"`},
		"not named":          {[]any{parameter("p", "integer"), size}, "", ""},
		"a number":           {[]any{parameter("since", "integer"), size}, "", ""},
		"no cursor":          {[]any{parameter("since", "integer"), size}, "pages: { teams/list: { cursor: since } }\n", ""},
		"one that is not":    {[]any{parameter("page", "integer"), size}, "pages: { teams/list: { size: n } }\n", ""},
	} {
		s, err := New(contractWith(t, renamed(t, tc.params, tc.pages)))
		if tc.link == "" {
			if err == nil || !strings.HasPrefix(err.Error(), "teams/list: ") || !strings.Contains(err.Error(), "under pages in harness.yaml") {
				t.Errorf("%s: got %v", name, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		knownToken = s.Creds().Token
		s.Handle("teams/list", func(r *Request) (*Response, error) { return Page(r, r.Store.List("team", r.Path["org"])) })
		seen := 0
		w := send(t, s.Handler(), "GET /orgs/example-org/teams", "")
		if first := w.Header().Get("Link"); !strings.HasPrefix(first, tc.link) {
			t.Errorf("%s: %s", name, first)
		}
		for range 3 {
			var list []any
			if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
				t.Fatal(err)
			}
			seen += len(list)
			next, _, ok := strings.Cut(w.Header().Get("Link"), `>; rel="next"`)
			if !ok {
				break
			}
			w = send(t, s.Handler(), "GET "+strings.TrimPrefix(next, "<http://127.0.0.1:18090"), "")
		}
		if seen != 3 {
			t.Errorf("%s: %d teams on all pages", name, seen)
		}
	}
}

// A name that is wrong in pages, or left out, is told.
func TestWhatPagesSays(t *testing.T) {
	size := object{"name": "pagelen", "in": "query", "schema": object{"type": "integer"}}
	number := object{"name": "page", "in": "query", "schema": object{"type": "integer"}}
	files := renamed(t, []any{number, size}, "pages: { teams/list: { size: pagelen } }\n")
	files["harness.yaml"] = strings.Replace(files["harness.yaml"], "teams/list: { size", "teams/lst: { size", 1)
	if _, err := New(contractWith(t, files)); err == nil || err.Error() != "harness.yaml: pages has teams/lst, which is no operation of scope.json" {
		t.Errorf("got %v", err)
	}
	for pages, want := range map[string]string{"": "teams/list: no parameter is known for the size of a page", "pages: { teams/list: { size: pagelen } }\n": ""} {
		var lines []string
		if _, err := New(contractWith(t, renamed(t, []any{number, size}, pages)), WithLog(func(line string) { lines = append(lines, line) })); err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(lines, "\n"); !strings.HasPrefix(got, want) || want == "" && got != "" {
			t.Errorf("%q: the log has %q", pages, got)
		}
	}
}

// Some vendors count their pages from 0.
func TestCutFromPageZero(t *testing.T) {
	for query, want := range map[string]string{"": "[1 2] 1", "page=0": "[1 2] 1", "page=1": "[3 4] 2", "page=2": "[5] ", "page=3": "[] ", "page=-1": "[1 2] 1"} {
		q, err := url.ParseQuery(query)
		if err != nil {
			t.Fatal(err)
		}
		r := &Request{Query: q, base: "http://x", path: "/a", operation: contract.ScopeOperation{Pagination: contract.PaginationLink}, paging: openapi.Paging{Page: "page", FromZero: true, Default: 2}}
		got, err := Cut(r, []int{1, 2, 3, 4, 5})
		if err != nil || fmt.Sprint(got.Items, " ", got.Next) != want {
			t.Errorf("%q: got %+v, %v, want %s", query, got, err, want)
		}
		if last := `<http://x/a?page=2>; rel="last"`; query == "page=1" && !strings.Contains(got.Link, last) || strings.Contains(got.Link, "page=3") || strings.Contains(got.Link, "page=-1") && query != "page=-1" {
			t.Errorf("%q: the link is %s", query, got.Link)
		}
	}
}

// Every list of which nobody says how its pages are asked for is named at once.
func TestEveryListWithoutPagesIsNamed(t *testing.T) {
	const list = "{ get: { operationId: %s, parameters: [{ name: since, in: query, schema: { type: integer } }], responses: { \"200\": { description: ok } } } }"
	v := madeup.Vendor{Spec: "openapi: 3.0.3\ninfo: { title: t, version: \"1\" }\npaths: { /a: " + fmt.Sprintf(list, "listA") + ", /b: " + fmt.Sprintf(list, "listB") + " }\n",
		Operations: []contract.ScopeOperation{{ID: "listA", Pagination: contract.PaginationCursor}, {ID: "listB", Pagination: contract.PaginationCursor}},
		Config:     "routes: [{ spec: rest, hosts: [api.vendor.invalid], prefix: / }]\nerrorEnvelopes: { rest: { none: true } }\n", Baseline: "{}"}
	if err := CheckContract(os.DirFS(madeup.Folder(t, v))); err == nil || !strings.Contains(err.Error(), "listA: ") || !strings.Contains(err.Error(), "; listB: ") {
		t.Errorf("got %v", err)
	}
}
