package conformance

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/codec/openapi"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// Where a client without a library finds the next page.
func TestNextOf(t *testing.T) {
	t.Parallel()
	page, offset, cursor := openapi.Paging{Page: "page", Size: "size"}, openapi.Paging{Offset: "startAt", Size: "size"}, openapi.Paging{Cursor: "cursor", Size: "size"}
	zero, named, lastID := page, cursor, openapi.Paging{LastID: "since"}
	zero.FromZero, named.Next = true, "/meta/page/after"
	two := func(more string) string { return `{"items": [1, 2]` + more + `}` }
	for name, tc := range map[string]struct {
		paging openapi.Paging
		link   string
		body   string
		params map[string]any
		want   string
	}{
		"a link":                          {page, `<https://x.example.com/a?page=7>; rel="next"`, `[1]`, nil, "7"},
		"a link that has no next":         {page, `<https://x.example.com/a?page=7>; rel="last"`, two(""), map[string]any{"size": 2}, ""},
		"counting pages":                  {page, "", two(""), map[string]any{"size": json.Number("2")}, "2"},
		"counting pages, later":           {page, "", two(""), map[string]any{"size": 2, "page": "3"}, "4"},
		"counting pages from 0":           {zero, "", two(""), map[string]any{"size": 2}, "1"},
		"a page that is not full":         {page, "", two(""), map[string]any{"size": 3}, ""},
		"the last page, by the total":     {page, "", two(`, "total": 4`), map[string]any{"size": 2, "page": 2}, ""},
		"not the last page, by the total": {page, "", two(`, "total": 5`), map[string]any{"size": 2, "page": 2}, "3"},
		"the last from 0, by the total":   {zero, "", two(`, "total": 4`), map[string]any{"size": 2, "page": 1}, ""},
		"an offset":                       {offset, "", two(""), map[string]any{"size": 2, "startAt": 4}, "6"},
		"the last offset, by the total":   {offset, "", two(`, "total": 6`), map[string]any{"size": 2, "startAt": 4}, ""},
		"no size":                         {offset, "", two(""), nil, ""},
		"two lists":                       {offset, "", `{"a": [1, 2], "b": [1, 2]}`, map[string]any{"size": 2}, ""},
		"a cursor with a usual name":      {cursor, "", two(`, "next_cursor": "abc"`), nil, "abc"},
		"a cursor in an object":           {cursor, "", two(`, "response_metadata": {"nextPageToken": "abc"}`), nil, "abc"},
		"the last cursor":                 {cursor, "", two(`, "next_cursor": ""`), nil, ""},
		"a cursor nobody knows":           {cursor, "", two(`, "meta": {"page": {"after": "abc"}}`), nil, ""},
		"the same, by harness.yaml":       {named, "", two(`, "meta": {"page": {"after": "abc"}}`), nil, "abc"},
		"the last, by harness.yaml":       {named, "", two(`, "meta": {"page": {}}`), nil, ""},
		"null, by harness.yaml":           {named, "", two(`, "meta": {"page": {"after": null}}`), nil, ""},
		"an address, by harness.yaml":     {named, "", two(`, "meta": {"page": {"after": "https://x.example.com/a?cursor=a%2Fb&size=2"}}`), nil, "a/b"},
		"a number, by harness.yaml":       {named, "", two(`, "meta": {"page": {"after": 7}}`), nil, "7"},
		"the id of the last item":         {lastID, "", two(""), nil, ""},
		"no JSON":                         {cursor, "", `<html>`, nil, ""},
		"no pages":                        {openapi.Paging{}, "", two(""), nil, ""},
	} {
		h := http.Header{}
		if tc.link != "" {
			h.Set("Link", tc.link)
		}
		if tc.link == "" {
			if got := nextOf(contract.PaginationLink, tc.paging, "", h, []byte(tc.body), tc.params); got != "" {
				t.Errorf("%s, of a vendor with links: got %q", name, got)
			}
		}
		if got := nextOf(contract.PaginationPage, tc.paging, "", h, []byte(tc.body), tc.params); got != tc.want {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
}
