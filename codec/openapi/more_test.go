package openapi

import (
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu"
)

// An answer says in many ways that there is a next page, and only what it says counts.
func TestMore(t *testing.T) {
	const link, page, cursor = contract.PaginationLink, contract.PaginationPage, contract.PaginationCursor
	number, offset, text := contract.PageParams{}, contract.PageParams{Offset: "page"}, contract.PageParams{Cursor: "team_type"}
	id := contract.PageParams{LastID: "per_page", IDField: "slug", Size: "page"}
	const leads = `Link: <http://127.0.0.1:1/x?page=2>; rel="next"`
	for name, tc := range map[string]struct {
		pagination  string
		own         contract.PageParams
		query, body string
		header      string
		want        string // yes, no, or ? when nothing says it
	}{
		"a link":                                {link, number, "", `[{}]`, leads, "yes"},
		"a link to another page":                {link, number, "", `[{}]`, `Link: <http://127.0.0.1:1/x?page=1>; rel="prev"`, "no"},
		"no link where one is told":             {link, number, "", `{"items": [{}], "total": 9, "has_more": true}`, "", "no"},
		"a link beside pages with a number":     {page, number, "", `[{}]`, leads, "yes"},
		"no pages in the plan":                  {contract.PaginationNone, contract.PageParams{}, "", `[{}]`, leads, "no"},
		"a cursor":                              {cursor, text, "", `{"items": [{}], "next_cursor": "c"}`, "", "yes"},
		"a cursor one level down":               {cursor, text, "", `{"items": [{}], "meta": {"nextPageToken": "c"}}`, "", "?"},
		"an empty cursor":                       {cursor, text, "", `{"items": [{}], "next_cursor": "", "meta": {"nextPageToken": null}}`, "", "no"},
		"where harness.yaml says it":            {cursor, contract.PageParams{Cursor: "team_type", Next: "/links/0/next"}, "", `{"items": [{}], "links": [{"next": "https://x.invalid?team_type=c"}]}`, "", "yes"},
		"nothing where harness.yaml says it":    {cursor, contract.PageParams{Cursor: "team_type", Next: "/links/next"}, "", `{"items": [{}], "next_cursor": "c", "has_more": true}`, "", "no"},
		"a word that there is more":             {cursor, id, "", `{"data": [{}], "has_more": true}`, "", "yes"},
		"a word that there is no more":          {page, number, "", `{"items": [{}], "total": 9, "hasMore": false}`, "", "no"},
		"a word that it is the last":            {page, number, "", `{"items": [{}], "total": 9, "isLast": true}`, "", "no"},
		"a word that it is not the last":        {page, number, "", `{"items": [{}], "isLast": false}`, "", "yes"},
		"a total":                               {page, number, "per_page=2", `{"items": [{}, {}], "total": 5}`, "", "yes"},
		"a total on the last page":              {page, number, "per_page=2&page=3", `{"items": [{}], "total": 5}`, "", "no"},
		"a total before the last page":          {page, number, "per_page=2&page=2", `{"items": [{}, {}], "meta": {"total_count": 5}}`, "", "?"},
		"a total and the size that is usual":    {page, number, "page=2", `{"items": [{}], "total": 31}`, "", "no"},
		"a total and an offset":                 {page, offset, "per_page=2&page=2", `{"items": [{}, {}], "total": 5}`, "", "yes"},
		"a total and an offset at the end":      {page, offset, "per_page=2&page=3", `{"items": [{}, {}], "total": 5}`, "", "no"},
		"a total beside an empty page":          {page, number, "", `{"items": [], "total": 5}`, "", "no"},
		"a total beside two lists":              {page, number, "", `{"items": [{}], "others": [{}], "total": 5}`, "", "?"},
		"a number that is no total":             {page, number, "", `{"items": [{}], "version": 5}`, "", "?"},
		"what is no JSON":                       {page, number, "", `x`, "", "?"},
		"a list alone, of which nobody says it": {page, number, "per_page=1", `[{}]`, "", "?"},
		"other links alone":                     {page, number, "", `[{}]`, `Link: <http://127.0.0.1:1/x?page=1>; rel="prev"`, "no"},
		"a cursor and no more":                  {cursor, text, "", `{"items": [{}], "next_cursor": "c", "has_more": false}`, "", "no"},
		"a list one level down":                 {cursor, text, "", `{"data": {"items": [{}], "next_cursor": "c"}}`, "", "yes"},
		"a cursor above the list":               {cursor, text, "", `{"data": {"items": [{}]}, "next_cursor": "c"}`, "", "yes"},
		"a cursor in another object":            {cursor, text, "", `{"items": [{}], "comments": {"next_cursor": "c", "has_more": true}}`, "", "?"},
		"two objects with a list":               {cursor, text, "", `{"a": {"items": [{}], "next_cursor": "c"}, "b": {"items": [{}]}}`, "", "?"},
		"a total in another object":             {page, number, "", `{"items": [{}], "total": 1, "usage": {"total": 100}}`, "", "no"},
		"an address":                            {cursor, text, "", `{"items": [{}], "next": "https://x.invalid?c=1"}`, "", "yes"},
		"an address under links":                {cursor, text, "", `{"items": [{}], "links": {"next": "https://x.invalid?c=1"}}`, "", "yes"},
		"an address under _links":               {cursor, text, "", `{"items": [{}], "_links": {"next": {"href": "https://x.invalid?c=1"}}}`, "", "yes"},
		"no address under links":                {cursor, text, "", `{"items": [{}], "links": {"next": null}}`, "", "no"},
		"links without a next one":              {cursor, text, "", `{"items": [{}], "links": {"self": "https://x.invalid"}}`, "", "?"},
		"an address, and meta says it ends":     {cursor, text, "", `{"items": [{}], "links": {"next": "https://x.invalid?c=1"}, "meta": {"has_more": false}}`, "", "no"},
		"a cursor, and meta says it ends":       {cursor, text, "", `{"items": [{}], "next_cursor": "c", "meta": {"has_more": false}}`, "", "no"},
		"a cursor, and meta says it goes on":    {cursor, text, "", `{"items": [{}], "next_cursor": "c", "meta": {"has_more": true}}`, "", "yes"},
		"a list in an object beside the list":   {cursor, text, "", `{"items": [{}], "comments": {"list": [{}], "next_cursor": "c"}}`, "", "?"},
		"an empty page before the end":          {page, offset, "page=2", `{"items": [], "total": 5}`, "", "no"},
		"no address, whatever meta says":        {cursor, text, "", `{"items": [{}], "links": {"next": null}, "meta": {"has_more": true}}`, "", "no"},
		"an object that is no address":          {cursor, text, "", `{"items": [{}], "next_page": {"size": 1}}`, "", "?"},
		"a word that is no text":                {cursor, text, "", `{"items": [{}], "next": true}`, "", "no"},
		"a total beside a cursor":               {cursor, text, "", `{"items": [{}], "total": 5}`, "", "?"},
	} {
		f, err := contract.Open(refemu.Contract)
		if err != nil {
			t.Fatal(err)
		}
		f.Config.Pages = map[string]contract.PageParams{"teams/list": tc.own}
		c := newCodec(t, f)
		c.operations["teams/list"].Pagination = tc.pagination
		if err := c.CheckPages("teams/list"); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		var headers []string
		if tc.header != "" {
			headers = []string{tc.header}
		}
		if got := said(c.More("teams/list", &codec.Request{RawQuery: tc.query}, answer(200, tc.body, headers...))); got != tc.want {
			t.Errorf("%s: got %s", name, got)
		}
	}
	f := folder(t) // of a list for which nobody says how many items a page has
	f.Config.UndeclaredParams = []contract.UndeclaredParam{{Op: "things/search", Name: "page", Docs: "https://example.com"}}
	c := newCodec(t, f)
	c.operations["things/search"].Pagination = page
	for query, want := range map[string]string{"": "yes", "page=2": "?", "page=2&limit=1": "yes"} {
		if got := said(c.More("things/search", &codec.Request{RawQuery: query}, answer(200, `{"items": [{}], "total": 9}`))); got != want {
			t.Errorf("%q: got %s", query, got)
		}
	}
	if said(c.More("none", &codec.Request{}, answer(200, `{"has_more": true}`))) != "no" {
		t.Error("an operation that is not in the scope has more")
	}
	// A field that the specification declares and that an answer lacks is how a vendor ends a list.
	for declared, body := range map[string]string{
		"next_cursor: { type: string }": `{"items": [{}]}`, "links: { type: object, properties: { next: { type: string } } }": `{"items": [{}], "links": {}}`,
		"_links: { type: object, properties: { next: { type: string } } }": `{"items": [{}], "_links": {}}`, "total_things: { type: integer }": `{"items": [{}]}`,
	} {
		f := folder(t, "required: [items]\n                properties: {", "required: [items]\n                properties: { "+declared+",")
		f.Config.UndeclaredParams = []contract.UndeclaredParam{{Op: "things/search", Name: "page", Docs: "https://example.com"}}
		c := newCodec(t, f)
		c.operations["things/search"].Pagination = page
		if got := said(c.More("things/search", &codec.Request{}, answer(200, body))); (got == "no") != strings.Contains(declared, "next") {
			t.Errorf("%s: got %s", declared, got)
		}
	}
}

func said(more, told bool) string {
	return map[[2]bool]string{{true, true}: "yes", {false, true}: "no", {false, false}: "?"}[[2]bool{more, told}]
}
