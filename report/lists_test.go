package report

import (
	"cmp"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/codec/openapi"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu"
)

// call is a request for a page of teams, and its answer: a Link when it begins with link, and otherwise a body.
type call struct{ query, answer string }

// refused is an answer that is none.
const refused = "refused"

const base = "http://127.0.0.1:18080"

// restCodecs are those that restCodec made, which takes a while.
var restCodecs = map[string]*openapi.Codec{}

// restCodec is that of a contract with one more kind of pages.
func restCodec(t *testing.T, pagination string, names contract.PageParams) *openapi.Codec {
	t.Helper()
	key := fmt.Sprintf("%s %+v", pagination, names)
	if c := restCodecs[key]; c != nil {
		return c
	}
	f, err := contract.Open(refemu.Contract)
	if err != nil {
		t.Fatal(err)
	}
	for i := range f.Scope.Operations {
		if f.Scope.Operations[i].ID == "teams/list" {
			f.Scope.Operations[i].Pagination = pagination
		}
	}
	for _, name := range []string{"cursor", "offset", "starting_after"} {
		f.Config.UndeclaredParams = append(f.Config.UndeclaredParams, contract.UndeclaredParam{Op: "teams/list", Name: name, Docs: "https://example.com"})
	}
	f.Config.Pages = map[string]contract.PageParams{"teams/list": names}
	c, err := openapi.New(f, "rest")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.CheckPages("teams/list"); err != nil {
		t.Fatal(err)
	}
	restCodecs[key] = c
	return c
}

// teams plays calls of one operation through the codec of REST, as the proxy does, and gives what coverage.json has.
func teams(t *testing.T, pagination string, names contract.PageParams, calls ...call) contract.OperationCoverage {
	t.Helper()
	c := restCodec(t, pagination, names)
	w, dir := newWriter(t, func(o *Options) {
		o.Scope = &contract.Scope{Operations: []contract.ScopeOperation{{ID: "teams/list", Spec: "rest", Use: contract.UseRead, Pagination: pagination}}}
	})
	for _, one := range calls {
		path, query, _ := strings.Cut(one.query, "?")
		req := &codec.Request{Method: "GET", Base: base, Path: "/orgs/" + path + "/teams", RawQuery: query, Header: http.Header{}}
		e := exchange("teams/list", contract.OK)
		e.Request, e.Match = req, c.Identify(req)
		if e.Match.Op != "teams/list" {
			t.Fatalf("%s is %+v", one.query, e.Match)
		}
		e.Response = &codec.Response{Status: 200, Header: http.Header{}, Body: []byte(`[{"id": 1}]`)}
		if link, is := strings.CutPrefix(one.answer, "link "); is {
			e.Response.Header.Set("Link", "<"+strings.ReplaceAll(link, "BASE", base)+`>; rel="next"`)
		} else if one.answer == refused {
			e.Response.Status = 429
		} else if one.answer != "" {
			e.Response.Body = []byte(strings.ReplaceAll(one.answer, "BASE", base))
		}
		more, told := c.More("teams/list", req, e.Response)
		if e.More, e.Silent = more, !told; more {
			e.Next = c.Next("teams/list", req, e.Response)
		}
		add(t, w, e)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	coverage, err := read(dir, contract.CoverageFile, contract.ParseCoverageReport)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{contract.CoverageFile, contract.TranscriptFile} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "secretive") {
			t.Errorf("%s has a value: %s", name, data)
		}
	}
	return coverage.Operations[0]
}

// A request that has what an answer gave goes on with the list of that answer, whatever it says beside it. A client that does
// so with each of its lists passes, and one that leaves out one does not.
func TestWhichListARequestGoesOnWith(t *testing.T) {
	const link, cursor, number = contract.PaginationLink, contract.PaginationCursor, contract.PaginationPage
	here := func(query string) string { return "link BASE/orgs/a/teams?" + query }
	next := func(c string) string { return `{"items": [{"id": 1}], "next_cursor": "` + c + `"}` }
	const end = `{"items": [{"id": 1}], "next_cursor": null}`
	last := func(id string) string { return `{"items": [{"id": 1}, {"id": "` + id + `"}], "has_more": true}` }
	const lastOne = `{"items": [{"id": 1}], "has_more": false}`
	total := func(n int) string { return fmt.Sprintf(`{"items": [{"id": 1}], "total": %d}`, n) }
	snap := func(n int, id string) string {
		return fmt.Sprintf(`{"items": [{"id": 1}], "total": %d, "meta": {"snapshot": %q}}`, n, id)
	}
	for name, tc := range map[string]struct {
		pagination string
		names      contract.PageParams
		calls      []call
		read       bool
	}{
		"a link with defaults":     {link, contract.PageParams{}, []call{{"a", here("filter=all&page=2")}, {"a?filter=all&page=2", here("filter=all&page=3")}, {"a?filter=all&page=3", ""}}, true},
		"the same, not to its end": {link, contract.PageParams{}, []call{{"a", here("filter=all&page=2")}, {"a?filter=all&page=2", here("filter=all&page=3")}}, false},
		"a link with a snapshot, of two lists": {link, contract.PageParams{}, []call{{"a?role=x", here("role=x&s=secretive1&page=2")}, {"a?role=y", here("role=y&s=secretive2&page=2")},
			{"a?page=2&s=secretive1&role=x", ""}, {"a?role=y&s=secretive2&page=2", ""}}, true},
		"the same, one of the two":   {link, contract.PageParams{}, []call{{"a?role=x", here("role=x&s=1&page=2")}, {"a?role=y", here("role=y&s=2&page=2")}, {"a?page=2&s=1&role=x", ""}}, false},
		"a link that names no page":  {link, contract.PageParams{}, []call{{"a", here("session=secretive")}, {"a?session=secretive", ""}}, true},
		"the same, and nobody goes":  {link, contract.PageParams{}, []call{{"a", here("session=secretive")}, {"a?session=other", ""}}, false},
		"a link to another path":     {link, contract.PageParams{}, []call{{"a", "link BASE/orgs/7/teams?page=2"}, {"7?page=2", ""}}, true},
		"the page out of a link":     {link, contract.PageParams{}, []call{{"a?role=x", here("role=x&filter=all&page=2")}, {"a?role=x&page=2", ""}}, true},
		"a size that is added":       {link, contract.PageParams{}, []call{{"a?per_page=2", here("filter=all&page=2")}, {"a?filter=all&per_page=2&page=2", ""}}, true},
		"a time of another list":     {link, contract.PageParams{}, []call{{"a?since=2026-12-28T10:00:00Z", here("since=2026-12-28T10:00:00Z&page=2")}, {"a?since=2026-12-28T10:30:00Z&page=2", ""}}, false},
		"a page that was refused":    {link, contract.PageParams{}, []call{{"a", here("filter=all&page=2")}, {"a?filter=all&page=2", refused}, {"a?filter=all&page=2", here("filter=all&page=3")}, {"a?filter=all&page=3", ""}}, true},
		"refused, and then not on":   {link, contract.PageParams{}, []call{{"a", here("filter=all&page=2")}, {"a?filter=all&page=2", refused}, {"a?filter=all&page=2", here("filter=all&page=3")}}, false},
		"a time for each page":       {link, contract.PageParams{}, []call{{"a?since=2026-12-28T10:00:00Z", here("since=2026-12-28T10:00:00Z&page=2")}, {"a?since=2026-12-28T10:00:01Z&page=2", here("since=2026-12-28T10:00:01Z&page=3")}, {"a?since=2026-12-28T10:00:03Z&page=3", ""}}, true},
		"a time, and not to its end": {link, contract.PageParams{}, []call{{"a?since=2026-12-28T10:00:00Z", here("since=2026-12-28T10:00:00Z&page=2")}, {"a?since=2026-12-28T10:00:01Z&page=2", here("since=2026-12-28T10:00:01Z&page=3")}}, false},
		"two windows of time":        {link, contract.PageParams{}, []call{{"a?since=2026-12-28T10:00:00Z", here("since=2026-12-28T10:00:00Z&page=2")}, {"a?since=2026-12-28T11:00:00Z", here("since=2026-12-28T11:00:00Z&page=2")}, {"a?since=2026-12-28T11:00:00Z&page=2", ""}}, false},

		"a cursor alone":               {cursor, contract.PageParams{}, []call{{"a?role=x", next("secretive1")}, {"a?cursor=secretive1", next("c2")}, {"a?cursor=c2", end}}, true},
		"of one list of two":           {cursor, contract.PageParams{}, []call{{"a?role=x", next("c1")}, {"a?role=y", next("d1")}, {"a?cursor=c1", end}}, false},
		"of both":                      {cursor, contract.PageParams{}, []call{{"a?role=x", next("c1")}, {"a?role=y", next("d1")}, {"a?cursor=d1", end}, {"a?cursor=c1", end}}, true},
		"the same cursor, once":        {cursor, contract.PageParams{}, []call{{"a?role=x", next("2")}, {"a?role=y", next("2")}, {"a?cursor=2", end}}, false},
		"the same cursor, twice":       {cursor, contract.PageParams{}, []call{{"a?role=x", next("2")}, {"a?role=y", next("2")}, {"a?cursor=2", end}, {"a?cursor=2", end}}, true},
		"the same, refused and again":  {cursor, contract.PageParams{}, []call{{"a?role=x", next("2")}, {"a?role=y", next("2")}, {"a?cursor=2", refused}, {"a?cursor=2", end}}, false},
		"the same, and then the other": {cursor, contract.PageParams{}, []call{{"a?role=x", next("2")}, {"a?role=y", next("2")}, {"a?cursor=2", refused}, {"a?cursor=2", end}, {"a?cursor=2", end}}, true},
		"the same, with its filter":    {cursor, contract.PageParams{}, []call{{"a?role=x", next("2")}, {"a?role=y", next("2")}, {"a?cursor=2&role=x", end}, {"a?cursor=2&role=x", end}}, false},
		"the same, with both filters":  {cursor, contract.PageParams{}, []call{{"a?role=x", next("2")}, {"a?role=y", next("2")}, {"a?cursor=2&role=y", end}, {"a?cursor=2&role=x", end}}, true},
		"the same, and time that passes": {cursor, contract.PageParams{}, []call{{"a?role=x&since=2026-12-28T10:00:00Z", next("2")}, {"a?role=y&since=2026-12-28T10:00:01Z", next("2")},
			{"a?role=x&since=2026-12-28T10:00:02Z&cursor=2", end}, {"a?role=x&since=2026-12-28T10:00:03Z&cursor=2", end}}, false},
		"the same of another path":      {cursor, contract.PageParams{}, []call{{"a", next("2")}, {"b", next("2")}, {"b?cursor=2", end}}, false},
		"at the same time":              {cursor, contract.PageParams{}, []call{{"a?role=x", next("c1")}, {"a?role=y", next("d1")}, {"a?cursor=d1", next("d2")}, {"a?cursor=c1", next("c2")}, {"a?cursor=c2", end}, {"a?cursor=d2", end}}, true},
		"at the same time, one is cut":  {cursor, contract.PageParams{}, []call{{"a?role=x", next("c1")}, {"a?role=y", next("d1")}, {"a?cursor=d1", next("d2")}, {"a?cursor=c1", next("c2")}, {"a?cursor=c2", end}}, false},
		"a cursor with another filter":  {cursor, contract.PageParams{}, []call{{"a?since=1", next("c1")}, {"a?cursor=c1&since=2", end}}, true},
		"an address in the body":        {cursor, contract.PageParams{}, []call{{"a", `{"items": [{"id": 1}], "links": {"next": "BASE/orgs/a/teams?filter=all&cursor=c1"}}`}, {"a?cursor=c1&filter=all", `{"items": [{"id": 1}], "links": {"next": null}}`}}, true},
		"a path in the body":            {cursor, contract.PageParams{}, []call{{"a", `{"items": [{"id": 1}], "next": "/orgs/a/teams?filter=all&token=c1"}`}, {"a?token=c1&filter=all", `{"items": [{"id": 1}], "next": null}`}}, true},
		"the cursor of such an address": {cursor, contract.PageParams{}, []call{{"a?role=x", `{"items": [{"id": 1}], "next": "?filter=all&cursor=c1"}`}, {"a?role=z", end}, {"a?cursor=c1", `{"items": [{"id": 1}], "next": null}`}}, true},
		"a place in harness.yaml":       {cursor, contract.PageParams{Next: "/page/after"}, []call{{"a?role=x", `{"items": [{"id": 1}], "page": {"after": "c1"}}`}, {"a?role=y", `{"items": [{"id": 1}], "page": {"after": "d1"}}`}, {"a?cursor=c1", `{"items": [{"id": 1}], "page": {}}`}}, false},
		"such a place, and a filter":    {cursor, contract.PageParams{Next: "/page/after"}, []call{{"a?since=1", `{"items": [{"id": 1}], "page": {"after": "c1"}}`}, {"a?cursor=c1&since=2", `{"items": [{"id": 1}], "page": {}}`}}, true},
		"the same, beside no filter":    {cursor, contract.PageParams{}, []call{{"a", next("2")}, {"a?role=y", next("2")}, {"a?cursor=2", end}, {"a?cursor=2", end}}, true},
		"more, and nobody knows where":  {cursor, contract.PageParams{}, []call{{"a?role=x", `{"items": [{"id": 1}], "has_more": true}`}, {"a?role=y", `{"items": [{"id": 1}], "has_more": true}`}, {"a?cursor=c1", lastOne}}, false},
		"the same, refused, and again":  {cursor, contract.PageParams{}, []call{{"a?role=x", `{"items": [{"id": 1}], "has_more": true}`}, {"a?role=y", `{"items": [{"id": 1}], "has_more": true}`}, {"a?cursor=c1", refused}, {"a?cursor=c1", lastOne}}, false},
		"the same, of both":             {cursor, contract.PageParams{}, []call{{"a?role=x", `{"items": [{"id": 1}], "has_more": true}`}, {"a?role=y", `{"items": [{"id": 1}], "has_more": true}`}, {"a?cursor=c1", lastOne}, {"a?cursor=d1", lastOne}}, true},

		"the id of the last item":        {cursor, contract.PageParams{LastID: "starting_after"}, []call{{"a?role=x", last("i7")}, {"a?starting_after=i7", lastOne}}, true},
		"the id of one list of two":      {cursor, contract.PageParams{LastID: "starting_after"}, []call{{"a?role=x", last("i7")}, {"a?role=y", last("i8")}, {"a?starting_after=i7", lastOne}}, false},
		"a number of the page":           {number, contract.PageParams{Page: "page"}, []call{{"a?per_page=1", total(2)}, {"a?per_page=1&page=2", total(2)}}, true},
		"a number, of one list of two":   {number, contract.PageParams{Page: "page"}, []call{{"a?per_page=1&role=x", total(2)}, {"a?per_page=1&role=y", total(2)}, {"a?per_page=1&page=2&role=x", total(2)}}, false},
		"a number, and time that passes": {number, contract.PageParams{Page: "page"}, []call{{"a?per_page=1&since=1766916000", total(2)}, {"a?per_page=1&page=2&since=1766916002", total(2)}}, true},
		"a number and a snapshot":        {number, contract.PageParams{Page: "page"}, []call{{"a?per_page=1", snap(3, "s1")}, {"a?per_page=1&page=2&filter=s1", snap(3, "s2")}, {"a?per_page=1&page=3&filter=s2", snap(3, "s3")}}, true},
		"a snapshot, not to its end":     {number, contract.PageParams{Page: "page"}, []call{{"a?per_page=1", snap(3, "s1")}, {"a?per_page=1&page=2&filter=s1", snap(3, "s2")}}, false},
		"a snapshot of another list":     {number, contract.PageParams{Page: "page"}, []call{{"a?per_page=1", snap(2, "s1")}, {"a?per_page=1&role=x", snap(2, "s2")}, {"a?per_page=1&page=2&role=x&filter=s2", snap(2, "s2")}}, false},
		"a filter that nobody gave":      {number, contract.PageParams{Page: "page"}, []call{{"a?per_page=1", snap(2, "s1")}, {"a?per_page=1&page=2&filter=all", snap(2, "s1")}}, false},
		"a filter that is left out":      {number, contract.PageParams{Page: "page"}, []call{{"a?per_page=1&role=x", snap(2, "s1")}, {"a?per_page=1&page=2&filter=s1", snap(2, "s1")}}, false},
		"an offset":                      {number, contract.PageParams{Offset: "offset"}, []call{{"a", total(2)}, {"a?offset=1", total(2)}}, true},
		"an offset, not to the end":      {number, contract.PageParams{Offset: "offset"}, []call{{"a", total(3)}, {"a?offset=1", total(3)}}, false},
	} {
		t.Run(name, func(t *testing.T) {
			got := teams(t, tc.pagination, tc.names, tc.calls...)
			if read := len(got.NextUnasked) == 0; read != tc.read {
				t.Errorf("read to the end: %v, want %v", read, tc.read)
			}
			later := 0
			for i, c := range tc.calls {
				if i > 0 && c.answer != refused && !slices.Contains([]string{"a?role=y", "a?role=z", "b", "a?since=2026-12-28T11:00:00Z", "a?session=other", "a?per_page=1&role=x", "a?per_page=1&role=y", "a?role=y&since=2026-12-28T10:00:01Z"}, c.query) {
					later++
				}
			}
			if got.PagesFollowed != later {
				t.Errorf("%d pages after the first, want %d", got.PagesFollowed, later)
			}
		})
	}
}

// The lists of a run are counted by the names in their filters, and no value is told.
func TestListsRead(t *testing.T) {
	const end = `{"items": [], "next_cursor": null}`
	const more = `{"items": [{}], "next_cursor": "c"}`
	got := teams(t, contract.PaginationCursor, contract.PageParams{},
		call{"a", end}, call{"b", more}, call{"b", more}, call{"b?cursor=c", end}, // two paths are one here
		call{"a?role=secretive1", more}, call{"a?role=secretive1&cursor=c", end}, call{"a?role=secretive2", end}, call{"a?role=secretive2&per_page=5", end},
		call{"a?since=2026-12-28T10:00:00Z&role=x", end}, call{"a?since=2026-12-28T10:00:09Z&role=x", end}, call{"a?q=1", `[{}]`}, call{"a?z=1", refused})
	want := []contract.ListsRead{{List: "teams/list", Read: 1, Paged: 1}, {List: "teams/list", With: "role", Read: 2, Paged: 1}, {List: "teams/list", With: "role, since", Read: 1}}
	if !slices.Equal(got.Lists, want) {
		t.Errorf("got %+v", got.Lists)
	}
}

// graph is a request of GraphQL. body tells the object that it asks for, and which of two queries it is. asks are the pages after the first, and has the connections of its answer: a place, the
// cursor that the request had, and the one that the answer gives, or nothing on the last page.
type graph struct {
	body string
	asks []string
	has  [][3]string
	text string // of the query, when it is another one for the same object
}

// A connection in each of several objects has the same arguments, and its cursor tells whose it is.
func TestTheCursorsOfInnerLists(t *testing.T) {
	const teams = "teams"
	first := graph{body: teams, has: [][3]string{{"/0", "", "a1"}, {"/1", "", "b1"}, {"/2", "", ""}}}
	alike := graph{body: teams, has: [][3]string{{"/0", "", "1"}, {"/1", "", "1"}}}
	alikeOne := graph{body: teams, has: [][3]string{{"/0", "", "1"}}}
	one := func(body, cursor, next string) graph {
		if cursor == "" {
			return graph{body: body, has: [][3]string{{"/", "", next}}}
		}
		return graph{body: body, asks: []string{cursor}, has: [][3]string{{"/", cursor, next}}}
	}
	failed := func(body, cursor string) graph { return graph{body: body, asks: []string{cursor}} }
	short := func(body, next string) graph { return graph{body, nil, [][3]string{{"/", "", next}}, "short"} }
	for name, tc := range map[string]struct {
		calls []graph
		read  bool
	}{
		"each":                             {[]graph{first, one("a", "a1", ""), one("b", "b1", "")}, true},
		"one of two":                       {[]graph{first, one("a", "a1", "")}, false},
		"one of the next page of teams":    {[]graph{first, {body: "teams 2", has: [][3]string{{"/0", "", "c1"}}}, one("a", "a1", ""), one("b", "b1", "")}, false},
		"each of the next page of teams":   {[]graph{first, {body: "teams 2", has: [][3]string{{"/0", "", "c1"}}}, one("a", "a1", ""), one("b", "b1", ""), one("c", "c1", "")}, true},
		"each with a query, and one left":  {[]graph{one("team a", "", "a1"), one("team a", "a1", ""), one("team b", "", "b1")}, false},
		"the same in another order":        {[]graph{one("team a", "", "a1"), one("team b", "", "b1"), one("team b", "b1", "")}, false},
		"a short page of each before":      {[]graph{short("a", "1"), short("b", "1"), one("a", "", "a1"), one("a", "a1", ""), one("b", "", "")}, true},
		"the same, and one is left":        {[]graph{short("ta", "1"), short("tb", "1"), one("ta", "", "a1"), one("ta", "a1", ""), one("tb", "", "b1")}, false},
		"none":                             {[]graph{first}, false},
		"one not to its end":               {[]graph{first, one("a", "a1", "a2"), one("b", "b1", "")}, false},
		"each to its end":                  {[]graph{first, one("a", "a1", "a2"), one("b", "b1", ""), one("a", "a2", "")}, true},
		"with one cursor, once":            {[]graph{alike, one("a", "1", "")}, false},
		"with one cursor, sent twice":      {[]graph{alike, one("a", "1", ""), one("a", "1", "")}, false},
		"with one cursor, each":            {[]graph{alike, one("a", "1", ""), one("b", "1", "")}, true},
		"with one cursor, in one query":    {[]graph{alike, {body: "both", asks: []string{"1"}, has: [][3]string{{"/0", "1", ""}, {"/1", "1", ""}}}}, true},
		"an error, and again":              {[]graph{first, failed("a", "a1"), one("a", "a1", "a2"), one("b", "b1", ""), one("a", "a2", "")}, true},
		"an error, and not to its end":     {[]graph{first, failed("a", "a1"), one("a", "a1", "a2"), one("b", "b1", "")}, false},
		"the first query twice":            {[]graph{first, first, one("a", "a1", ""), one("b", "b1", "")}, true},
		"twice, with other cursors":        {[]graph{first, {body: teams, has: [][3]string{{"/0", "", "x1"}, {"/1", "", "y1"}}}, one("a", "x1", ""), one("b", "y1", "")}, true},
		"read again from the start":        {[]graph{first, {body: "a", has: [][3]string{{"/", "", "A1"}}}, one("a1", "A1", ""), {body: "b", has: [][3]string{{"/", "", ""}}}}, true},
		"again, and only the first page":   {[]graph{first, {body: "a", has: [][3]string{{"/", "", "A1"}}}}, false},
		"a query that gives no cursor":     {[]graph{{body: teams, has: [][3]string{{"/0", "", "none"}}}, one("a", "guess", "")}, true},
		"such a one, and nobody goes on":   {[]graph{{body: teams, has: [][3]string{{"/0", "", "none"}}}}, false},
		"another cursor for the same page": {[]graph{first, one("a", "a1", "a2"), one("a", "a1", "x2"), one("b", "b1", ""), one("a", "x2", "")}, true},
		"of two answers, one is left out":  {[]graph{alikeOne, {body: "teams 2", has: [][3]string{{"/0", "", "1"}, {"/1", "", "2"}}}, one("a", "1", ""), one("b", "1", "")}, false},
		"of two answers, each":             {[]graph{alikeOne, {body: "teams 2", has: [][3]string{{"/0", "", "1"}, {"/1", "", "2"}}}, one("a", "1", ""), one("b", "1", ""), one("c", "2", "")}, true},
		"a cursor that nobody gave, at it": {[]graph{first, one("a", "other", "")}, true},
	} {
		w, dir := newWriter(t, func(o *Options) {
			o.Scope.Operations = []contract.ScopeOperation{{ID: "Query.org", Spec: "graphql", Use: contract.UseRead}}
		})
		for _, call := range tc.calls {
			e := exchange("Query.org", contract.OK)
			e.Request, e.Match.Pages, e.Shown = &codec.Request{Method: "POST", Path: "/graphql", Body: []byte(call.body)}, nil, &codec.Shown{Ops: []string{"Query.org"}}
			for _, at := range call.asks {
				e.Match.NextPage, e.Match.Pages = true, append(e.Match.Pages, codec.Page{List: "Team.members", At: at, In: call.body})
			}
			if call.has == nil {
				e.Shown = &codec.Shown{Errors: 1}
			}
			for _, h := range call.has {
				one := codec.ShownPage{Op: "Query.org", Page: codec.Page{List: "Team.members", At: h[1], In: call.body}, Place: call.body + h[0], Query: cmp.Or(call.text, call.body[:1]), More: h[2] != "", Next: h[2]}
				if one.Next == "none" {
					one.Next = ""
				}
				e.Shown.Pages = append(e.Shown.Pages, one)
			}
			add(t, w, e)
		}
		coverage, err := read(dir, contract.CoverageFile, contract.ParseCoverageReport)
		if err != nil {
			t.Fatal(err)
		}
		if got := coverage.Operations[0].NextUnasked; (len(got) == 0) != tc.read {
			t.Errorf("%s: unread are %v", name, got)
		}
	}
}

// Two lists of one connection with other arguments can have the same cursor. Then the arguments tell which one goes on.
func TestOneCursorOfTwoArguments(t *testing.T) {
	for name, tc := range map[string]struct {
		asks []string
		read bool
	}{"each": {[]string{"open", "closed"}, true}, "the same twice": {[]string{"closed", "closed"}, false}, "in the other order": {[]string{"closed", "open"}, true}} {
		s := newLists()
		page := func(of, at string) codec.Page { return codec.Page{List: "Repo.issues", Of: of, At: at} }
		for _, of := range []string{"open", "closed"} {
			s.shown(nil, []codec.ShownPage{{Op: "Query.repo", Page: page(of, ""), Place: "/", More: true, Next: "1"}})
		}
		for _, of := range tc.asks {
			s.shown([]codec.Page{page(of, "1")}, []codec.ShownPage{{Op: "Query.repo", Page: page(of, "1"), Place: "/"}})
		}
		if got := s.unasked("Query.repo"); (len(got) == 0) != tc.read {
			t.Errorf("%s: unread are %v", name, got)
		}
	}
}
