package openapi

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// The names that vendors give to the parameters of a list. A specification says of none of them what it
// is for.
var (
	sizeNames   = []string{"per_page", "page_size", "pageSize", "limit", "maxResults", "max_results", "count", "size"}
	pageNames   = []string{"page", "page_number", "pageNumber"}
	cursorNames = []string{"cursor", "after", "page_token", "pageToken", "next_token", "nextToken"}
	offsetNames = []string{"offset", "startAt"}
	idNames     = []string{"starting_after", "marker"} // vendors do not agree on what these hold
)

// nextPage tells whether a request asks for a page after the first.
func (c *Codec) nextPage(op *operation, rawQuery string) bool {
	if op.Pagination == contract.PaginationNone {
		return false
	}
	query, _ := url.ParseQuery(rawQuery) // what cannot be read is reported by the request's check
	paging := c.Paging(op.ID)
	for _, name := range append([]string{paging.Page}, pageNames...) {
		first := 1
		if name == paging.Page {
			first = paging.First()
		}
		if n, err := strconv.Atoi(query.Get(name)); err == nil && n > first {
			return true
		}
	}
	return slices.ContainsFunc(slices.Concat([]string{paging.Cursor, paging.LastID, paging.Offset}, cursorNames, offsetNames, idNames), func(name string) bool { return query.Get(name) != "" && query.Get(name) != "0" })
}

// checkPage checks what one page can show. That a page before the last lacks its link to the next cannot
// be seen here.
func (c *Codec) checkPage(f *findings, op *operation, req *codec.Request, resp *codec.Response) {
	if op.Pagination == contract.PaginationNone {
		return
	}
	size, hasSize := c.pageSize(op, req.RawQuery)
	items, isList := count(resp.Body)
	if hasSize && isList && items > size {
		f.add(contract.ResPagination, "body", "has more items than the page size")
	}
	if op.Pagination != contract.PaginationLink {
		return
	}
	links, err := parseLinks(resp.Header)
	if err != nil {
		f.add(contract.ResPagination, "header/link", err.Error())
		return
	}
	next, there := links["next"]
	if !there {
		return
	}
	if isList && (items == 0 || hasSize && items < size) || sameQuery(links["last"], req.RawQuery, c.Paging(op.ID)) {
		f.add(contract.ResPagination, "header/link", "next on the last page")
	}
	target, ok := strings.CutPrefix(next, req.Base)
	if !ok || !strings.HasPrefix(target, "/") {
		f.add(contract.ResPagination, "header/link", "next leads to another address")
		return
	}
	path, _, _ := strings.Cut(target, "?")
	if id, _, _ := c.router.find(req.Method, path); id != op.ID {
		f.add(contract.ResPagination, "header/link", "next leads to another operation")
	} else if sameQuery(next, req.RawQuery, c.Paging(op.ID)) {
		f.add(contract.ResPagination, "header/link", "next leads to the same page")
	}
}

// pageSize is the size a request asks for, or that the specification gives when it does not.
func (c *Codec) pageSize(op *operation, rawQuery string) (int, bool) {
	paging := c.Paging(op.ID)
	query, _ := url.ParseQuery(rawQuery)
	if n, err := strconv.Atoi(query.Get(paging.Size)); err == nil && paging.Size != "" {
		return n, true
	}
	return paging.Default, paging.Default > 0
}

// count gives the length of a list, or of the only list in an object.
func count(body []byte) (int, bool) {
	v, err := codec.Decode(body)
	if err != nil {
		return 0, false
	}
	switch v := v.(type) {
	case []any:
		return len(v), true
	case map[string]any:
		n, lists := 0, 0
		for _, value := range v {
			if list, ok := value.([]any); ok {
				n, lists = len(list), lists+1
			}
		}
		return n, lists == 1
	}
	return 0, false
}

// parseLinks reads a Link header: <address>; rel="next", <address>; rel="last".
func parseLinks(h http.Header) (map[string]string, error) {
	links := map[string]string{}
	values := h.Values("Link")
	if len(values) > 1 { // clients read the first only
		return nil, errors.New("is there more than once")
	}
	if len(values) == 0 {
		return links, nil
	}
	rest := values[0]
	for {
		target, after, ok := strings.Cut(strings.TrimSpace(rest), ">")
		if !ok || !strings.HasPrefix(target, "<") {
			return nil, errors.New("is not well formed")
		}
		if _, err := url.Parse(target[1:]); err != nil {
			return nil, errors.New("is not well formed")
		}
		// A comma inside a quoted parameter would end the link too early. No relation has one.
		params, more, found := strings.Cut(after, ",")
		rel := ""
		for param := range strings.SplitSeq(params, ";") {
			name, value, _ := strings.Cut(strings.TrimSpace(param), "=")
			if strings.EqualFold(name, "rel") {
				rel = strings.Trim(value, `"`)
			}
		}
		if rel == "" {
			return nil, errors.New("has a link without a rel")
		}
		for name := range strings.FieldsSeq(rel) {
			links[name] = target[1:]
		}
		if !found {
			return links, nil
		}
		rest = more
	}
}

// sameQuery tells whether an address asks for the page that a query asks for. A query that names no page
// asks for the first.
func sameQuery(address, rawQuery string, paging Paging) bool {
	u, err := url.Parse(address)
	return address != "" && err == nil && normal(u.RawQuery, paging) == normal(rawQuery, paging)
}

func normal(rawQuery string, paging Paging) string {
	q, _ := url.ParseQuery(rawQuery)
	for _, name := range append([]string{paging.Page}, pageNames...) {
		first := "1"
		if name == paging.Page {
			first = strconv.Itoa(paging.First())
		}
		if q.Get(name) == first {
			q.Del(name)
		}
	}
	return q.Encode()
}
