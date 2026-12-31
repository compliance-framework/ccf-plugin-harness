package openapi

import (
	"encoding/json"
	"errors"
	"maps"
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

// page tells which page of which list a request asks for. The list is the path, the body and all parameters that do not lead
// to a page, give its size or sign the client in.
func (c *Codec) page(op *operation, req *codec.Request) codec.Page {
	out := codec.Page{List: op.ID}
	if op.Pagination == contract.PaginationNone {
		return out
	}
	query, _ := url.ParseQuery(req.RawQuery) // what cannot be read is reported by the request's check
	list, _ := url.ParseQuery(req.RawQuery)
	paging, at, others := c.Paging(op.ID), url.Values{}, 0
	cursors := append([]string{paging.Cursor}, cursorNames...)
	for _, name := range slices.Concat([]string{paging.Page}, pageNames, cursors, []string{paging.LastID, paging.Offset}, offsetNames, idNames) {
		value := query.Get(name)
		first := value == "" || value == "0"
		if name == paging.Page || slices.Contains(pageNames, name) && name != paging.Offset && name != paging.LastID && name != paging.Cursor {
			start := 1
			if name == paging.Page {
				start = paging.First()
			}
			n, err := strconv.Atoi(value)
			first = err != nil || n <= start
		}
		if !first {
			if at.Set(name, value); !slices.Contains(cursors, name) {
				others++
			}
		}
		list.Del(name)
	}
	for name := range query {
		if name == paging.Size || codec.TakesParam(c.signIn, op.ID, name) {
			list.Del(name)
		}
	}
	body := req.Body
	if v, err := codec.Decode(body); err == nil {
		body, _ = json.Marshal(v) // the order of its fields says nothing
	}
	out.Of, out.Filter = codec.ListOf(req.Path, list, body), codec.ListOf("", list, body)
	names := slices.Sorted(maps.Keys(list))
	if len(body) > 0 {
		names = append(names, "a body")
	}
	out.Names = strings.Join(names, ", ")
	out.At, out.Loose = at.Encode(), len(at) > 0 && others == 0
	return out
}

// leads are what an answer can have given for an address: all of it, or the cursor in it, which a client can take out and send
// with parameters of its own. A number of a page is none: each list has a second page.
func (c *Codec) leads(op *operation, path, rawQuery string) []string {
	query, _ := url.ParseQuery(rawQuery)
	paging := c.Paging(op.ID)
	var cursors []string
	for _, name := range slices.Concat([]string{paging.Cursor, paging.LastID}, cursorNames, idNames) {
		if value := query.Get(name); value != "" && name != paging.Page && name != paging.Offset {
			cursors = append(cursors, cursorLead(path, value))
		}
	}
	for name := range query {
		if name == paging.Size || codec.TakesParam(c.signIn, op.ID, name) {
			query.Del(name)
		}
	}
	return append([]string{"address " + path + "?" + query.Encode()}, cursors...)
}

func cursorLead(path, value string) string { return "cursor " + path + "?" + value }

// Next implements codec.Pager.
func (c *Codec) Next(id string, req *codec.Request, resp *codec.Response) []string {
	op := c.operations[id]
	paging := c.Paging(id)
	if op == nil || paging.Name() == "" {
		return nil
	}
	var out []string
	address := func(text string) {
		here, err := url.Parse(req.Base + req.Path)
		if err != nil {
			return
		}
		next, err := here.Parse(text)
		if err != nil {
			return
		}
		base, _ := url.Parse(req.Base)
		out = append(out, c.leads(op, strings.TrimPrefix(next.EscapedPath(), strings.TrimSuffix(base.EscapedPath(), "/")), next.RawQuery)...)
	}
	links, _ := parseLinks(resp.Header)
	if links["next"] != "" {
		address(links["next"])
	}
	body, err := codec.Decode(resp.Body)
	if err != nil {
		return out
	}
	if name := paging.Name(); name == paging.Page || name == paging.Offset {
		out = told(out, body)
	}
	levels, _ := beside(body)
	var values []any
	if paging.Next != "" {
		values = append(values, at(body, paging.Next))
	}
	for _, level := range levels {
		values = append(values, level.nexts()...)
	}
	for _, v := range values {
		switch v := v.(type) {
		case json.Number:
			out = append(out, cursorLead(req.Path, v.String()))
		case string:
			if v == "" {
				continue
			}
			out = append(out, cursorLead(req.Path, v))
			if strings.HasPrefix(v, "/") || strings.HasPrefix(v, "?") || strings.Contains(v, "://") {
				address(v)
			}
		}
	}
	if last := lastItem(body, levels); paging.LastID != "" && last != nil {
		if texts := codec.Texts(last[paging.ID]); len(texts) == 1 {
			out = append(out, cursorLead(req.Path, texts[0]))
		}
	}
	return out
}

// told adds the values of an answer that are in no list.
func told(out []string, v any) []string {
	switch v := v.(type) {
	case map[string]any:
		for _, in := range v {
			out = told(out, in)
		}
	case json.Number:
		out = append(out, codec.Told+v.String())
	case string:
		if v != "" {
			out = append(out, codec.Told+v)
		}
	}
	return out
}

// lastItem is that of the list of an answer.
func lastItem(body any, levels []level) map[string]any {
	list, _ := body.([]any)
	for _, level := range levels {
		for _, name := range sortedKeys(level.fields) {
			if in, isList := level.fields[name].([]any); isList && list == nil {
				list = in
			}
		}
	}
	if len(list) == 0 {
		return nil
	}
	last, _ := list[len(list)-1].(map[string]any)
	return last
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
	short := hasSize && items < size && resp.Header.Get(contract.SplitHeader) == ""
	if isList && (items == 0 || short) || sameQuery(links["last"], req.RawQuery, c.Paging(op.ID)) {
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

// pageSize is the size a request asks for, or that the specification gives when it does not. One below 1 asks for none, as it does
// for the kit and for the APIs of Google, which give it their default.
func (c *Codec) pageSize(op *operation, rawQuery string) (int, bool) {
	paging := c.Paging(op.ID)
	query, _ := url.ParseQuery(rawQuery)
	if n, err := strconv.Atoi(query.Get(paging.Size)); err == nil && n > 0 && paging.Size != "" {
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
