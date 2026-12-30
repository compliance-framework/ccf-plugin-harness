package openapi

import (
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu"
)

// What a parameter holds comes from harness.yaml or from a name that tells it. Nothing is guessed.
func TestPages(t *testing.T) {
	// The query of teams/list has the numbers per_page and page, and the text team_type.
	const list, link = "teams/list", contract.PaginationLink
	for name, tc := range map[string]struct {
		op, pagination string
		own            contract.PageParams
		undeclared     string
		want           Paging
		fails          string
	}{
		"a usual name":                          {list, link, contract.PageParams{}, "", Paging{Page: "page", Size: "per_page", Default: 30}, ""},
		"no pages":                              {list, contract.PaginationNone, contract.PageParams{}, "", Paging{}, ""},
		"an offset by its name":                 {list, link, contract.PageParams{Offset: "page"}, "", Paging{Offset: "page", Size: "per_page", Default: 30}, ""},
		"an id by its name":                     {list, link, contract.PageParams{LastID: "per_page", IDField: "slug", Size: "page"}, "", Paging{LastID: "per_page", ID: "slug", Size: "page", Default: 1}, ""},
		"a cursor by its name":                  {list, contract.PaginationCursor, contract.PageParams{Cursor: "team_type"}, "", Paging{Cursor: "team_type", Size: "per_page", Default: 30}, ""},
		"a number is no cursor":                 {list, link, contract.PageParams{Cursor: "page"}, "", Paging{}, "page is a number, so it is no cursor: it is an offset or a lastId"},
		"a name that is not there":              {list, link, contract.PageParams{Page: "p"}, "", Paging{}, "the specification does not have the parameter p,"},
		"a size that is not there":              {list, link, contract.PageParams{Size: "n"}, "", Paging{}, "the specification does not have the parameter n,"},
		"a kind that the scope does not have":   {list, contract.PaginationPage, contract.PageParams{Cursor: "team_type"}, "", Paging{}, "its pagination is page-param in the scope, which has no cursor"},
		"nothing tells":                         {"orgs/list", link, contract.PageParams{}, "", Paging{}, "its pagination is link-header, and nothing tells which parameter leads to a page and what it holds (its query has since, per_page). Name it as page (the number of the page), cursor (a text that the page before gave), lastId (the id of the last item before the page), offset (how many items come before the page), under pages in harness.yaml"},
		"a page number, and the scope: cursor":  {list, contract.PaginationCursor, contract.PageParams{}, "", Paging{}, "nothing tells"},
		"documented outside, a usual name":      {"orgs/list", link, contract.PageParams{}, "page", Paging{Page: "page", Size: "per_page", Default: 30}, ""},
		"documented outside, a name of its own": {"orgs/list", link, contract.PageParams{Page: "pages"}, "pages", Paging{Page: "pages", Size: "per_page", Default: 30}, ""},
	} {
		f, err := contract.Open(refemu.Contract)
		if err != nil {
			t.Fatal(err)
		}
		f.Config.Pages = map[string]contract.PageParams{tc.op: tc.own}
		if tc.undeclared != "" {
			f.Config.UndeclaredParams = []contract.UndeclaredParam{{Op: tc.op, Name: tc.undeclared, Docs: "https://example.com"}}
		}
		c := newCodec(t, f)
		c.operations[tc.op].Pagination = tc.pagination
		got, err := c.Paging(tc.op), c.CheckPages(tc.op)
		if tc.fails == "" && got != tc.want || tc.fails != "" && got.Name() != "" || (err == nil) != (tc.fails == "") || err != nil && (!strings.HasPrefix(err.Error(), tc.op+": ") || !strings.Contains(err.Error(), tc.fails)) {
			t.Errorf("%s: got %+v and %v, want %+v and %q", name, got, err, tc.want, tc.fails)
		}
	}
}

// A name that is usual for a text tells nothing when the parameter is a number, and the other way around.
func TestAUsualNameOfAnotherType(t *testing.T) {
	f, err := contract.Open(refemu.Contract)
	if err != nil {
		t.Fatal(err)
	}
	f.Config.Pages = nil
	c := newCodec(t, f)
	for _, tc := range []struct{ parameter, name, want string }{
		{"since", "cursor", ""}, {"since", "offset", "offset"}, {"since", "startAt", "startAt"}, {"since", "page_number", "page_number"}, {"since", "starting_after", ""},
	} {
		op := c.operations["orgs/list"]
		for _, p := range op.params {
			if p.Name == tc.parameter {
				p.Name = tc.name
			}
		}
		if got := c.Paging("orgs/list").Name(); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
		for _, p := range op.params {
			if p.Name == tc.name {
				p.Name = tc.parameter
			}
		}
	}
	op := c.operations["teams/list"]
	for _, p := range op.params {
		switch p.Name {
		case "page":
			p.Name = "elsewhere"
		case "team_type":
			p.Name = "page"
		}
	}
	if got := c.Paging("teams/list").Name(); got != "" {
		t.Errorf("a page that is a text: got %q", got)
	}
}

// Whether a later page was asked for is seen by every kind.
func TestLaterPages(t *testing.T) {
	for query, own := range map[string]contract.PageParams{
		"per_page=2": {Page: "per_page"}, "per_page=1": {LastID: "per_page"}, "page=1": {Offset: "page"}, "team_type=x": {Cursor: "team_type"}, "page=2": {}, "cursor=x": {},
	} {
		f, err := contract.Open(refemu.Contract)
		if err != nil {
			t.Fatal(err)
		}
		f.Config.Pages = map[string]contract.PageParams{"teams/list": own}
		c := newCodec(t, f)
		if m := c.Identify(&codec.Request{Method: "GET", Path: "/orgs/a/teams", RawQuery: query}); m.Op != "teams/list" || !m.NextPage {
			t.Errorf("%s with %+v: got %+v", query, own, m)
		}
	}
	c := newCodec(t, folder(t))
	op := &operation{ScopeOperation: contract.ScopeOperation{ID: "a", Pagination: contract.PaginationLink}}
	for _, query := range []string{"", "page=1", "page=0", "cursor=", "offset=0", "other=2"} {
		if c.nextPage(op, query) {
			t.Errorf("%q asks for a later page", query)
		}
	}
}

// The first page has the number that the specification shows, or the one that harness.yaml says.
func TestTheFirstPage(t *testing.T) {
	zero, one := 0, 1
	for name, tc := range map[string]struct {
		schema string
		first  *int
		want   int
	}{
		"a default of 0": {"{ type: integer, default: 0 }", nil, 0}, "a default of 1": {"{ type: integer, default: 1, minimum: 0 }", nil, 1},
		"at least 0": {"{ type: integer, minimum: 0 }", nil, 0}, "at least 1": {"{ type: integer, minimum: 1 }", nil, 1}, "nothing": {"{ type: integer }", nil, 1},
		"harness.yaml says 0": {"{ type: integer }", &zero, 0}, "harness.yaml says 1": {"{ type: integer, default: 0 }", &one, 1},
	} {
		f := folder(t, "- { name: page, in: query, schema: { type: integer } }", "- { name: page, in: query, schema: "+tc.schema+" }")
		f.Scope.Operations[0].Pagination = contract.PaginationPage
		if tc.first != nil {
			f.Config.Pages = map[string]contract.PageParams{"things/list": {Page: "page", First: tc.first}}
		}
		c := newCodec(t, f)
		if got := c.Paging("things/list").First(); got != tc.want {
			t.Errorf("%s: got %d", name, got)
		}
		if next := c.Identify(request(list+"?page=1", "")).NextPage; next != (tc.want == 0) {
			t.Errorf("%s: page 1 is one after the first: %v", name, next)
		}
	}
}
