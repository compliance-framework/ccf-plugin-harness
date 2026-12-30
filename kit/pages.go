package kit

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/codec/openapi"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/hostmap"
	"github.com/compliance-framework/ccf-plugin-harness/kit/page"
)

// Slice is one page of a list.
type Slice[T any] struct {
	Items []T
	Total int    // of the whole list
	Next  string // what the parameter holds that leads to the next page; empty on the last one
	Link  string // the Link header, for a vendor that has one
}

// Cut gives the page of a list that a request asks for, by what the operation's parameter holds: the number of
// a page, an offset, a cursor that the kit made, or the id of the last item that the client has. A list that
// has no pages is given whole. The size of a page is the client's, within what the specification says.
//
// With an id that is a number the list comes in the ascending order of the ids, and the page starts at the first
// that is larger, whether the id is still there or not. A vendor that lists the newest first, and goes on with
// smaller ids, is not served by this. With an id that is a text the list keeps its order. Two items with one id
// are an error of the emulator: the second would be on no page, and nobody could see that.
func Cut[T any](r *Request, items []T) (Slice[T], error) {
	out := Slice[T]{Items: items, Total: len(items)}
	if r.operation.Pagination == contract.PaginationNone {
		return out, nil
	}
	name, value, err := r.position()
	if err != nil {
		return out, err
	}
	size, refused := r.size(len(items)), Unprocessable(name, "invalid")
	if r.splits() && size >= len(items) && (r.operation.Pagination == contract.PaginationLink || name == r.paging.Cursor) {
		r.split, size = len(items) > 1 && r.operation.Pagination == contract.PaginationLink, third(len(items))
	}
	from := 0
	var ids []string
	switch paging := r.paging; {
	case name == paging.Page:
		number, err := strconv.Atoi(cmp.Or(value, strconv.Itoa(paging.First())))
		if err != nil {
			return out, refused
		}
		number = max(number-paging.First()+1, 1) // counted from 1, whatever the vendor does
		from, to, last := page.Window(len(items), number, size)
		out.Items = items[from:to]
		if number < last {
			out.Next = strconv.Itoa(number + paging.First())
		}
		if r.operation.Pagination == contract.PaginationLink {
			out.Link = page.Links(r.Address(), r.Query, name, number, last, paging.First())
		}
		return out, nil
	case name == paging.LastID:
		var ok bool
		if items, ids, from, ok, err = after(items, paging.ID, value); err != nil {
			return out, err
		} else if !ok {
			return out, refused
		}
	case value == "":
	case name == paging.Offset:
		if from, err = strconv.Atoi(value); err != nil || from < 0 {
			return out, refused
		}
		from = min(from, len(items))
	default:
		var ok bool
		if from, ok = r.server.cursors.Read(value); !ok || from > len(items) { // the list can have become shorter
			return out, refused
		}
	}
	to := min(from+size, len(items))
	out.Items = items[from:to]
	if to < len(items) {
		switch name {
		case r.paging.LastID:
			out.Next = ids[to-1]
		case r.paging.Offset:
			out.Next = strconv.Itoa(to)
		default:
			out.Next = r.server.cursors.Write(to)
		}
	}
	if r.operation.Pagination == contract.PaginationLink {
		out.Link = page.Next(r.Address(), r.Query, name, out.Next)
	}
	return out, nil
}

// splits tells whether the last reset asked for more pages in the place of one. Only an answer that leads to the next page can
// have fewer items than the client asked for: one that counts by itself, or that takes a short page for the last, would miss
// what is left out, and is right to do so. Neither has a list that the plugin stops reading on purpose, as stopsEarly in the
// plan says: it would see a part of what it asked for.
func (r *Request) splits() bool {
	return r.server != nil && r.server.loaded != nil && r.server.loaded.split && r.operation.StopsEarly == ""
}

// third is the largest size with which a list of three items or more has at least three pages, so that a client which asks for
// the next page once and never again is seen. Two items are on two pages, and one is on one.
func third(items int) int { return max((items-1)/2, 1) }

// param is what the request has for a parameter of pages: in the query, or in a field of its message.
func (r *Request) param(name string) string {
	if r.message == nil {
		return r.Query.Get(name)
	}
	switch v := r.Body[name].(type) {
	case string:
		return v
	case json.Number:
		return v.String()
	}
	return ""
}

// size is how many items the request wants on a page of a list with so many.
func (r *Request) size(items int) int {
	size, _ := strconv.Atoi(r.param(r.paging.Size)) // the request was checked
	if size < 1 {
		size = r.paging.Default
	}
	if r.paging.Max > 0 {
		size = min(size, r.paging.Max)
	}
	if size < 1 { // neither the client nor the specification says
		size = items
	}
	return min(size, max(items, 1))
}

// position tells which parameter leads to the page, and what it has. A vendor can have more than one, such as
// a number and a cursor; a request that wants two places at once is refused.
func (r *Request) position() (name, value string, err error) {
	for _, one := range []string{r.paging.Page, r.paging.Cursor, r.paging.LastID, r.paging.Offset} {
		text := r.param(one)
		if one == "" || text == "" || one == r.paging.Page && text == strconv.Itoa(r.paging.First()) || one == r.paging.Offset && text == "0" {
			continue // it stays at the start
		}
		if value != "" {
			return "", "", Unprocessable(one, "invalid")
		}
		name, value = one, text
	}
	return cmp.Or(name, r.paging.Name()), value, nil
}

// after finds the place behind the item with an id, and gives the ids of all items. ok is false for an id that
// no item can have. The list comes back in the order that the ids need.
func after[T any](items []T, field, id string) (list []T, ids []string, from int, ok bool, err error) {
	type entry struct {
		item T
		id   string
		n    int64
	}
	entries, numbers, seen := make([]entry, len(items)), 0, map[string]bool{}
	for i, item := range items {
		data, err := json.Marshal(item)
		if err != nil {
			return nil, nil, 0, false, err
		}
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.UseNumber()
		var fields map[string]any
		_ = dec.Decode(&fields) // one that is no object has no field
		entries[i] = entry{item: item}
		switch v := fields[field].(type) {
		case json.Number:
			numbers++
			entries[i].id = v.String()
			if entries[i].n, err = v.Int64(); err != nil {
				return nil, nil, 0, false, fmt.Errorf("the %s of an item is no whole number", field)
			}
		case string:
			entries[i].id = v
		}
		if entries[i].id == "" || numbers != 0 && numbers != i+1 {
			return nil, nil, 0, false, fmt.Errorf("the items of the list do not all have a %s of one type, which the page is found by", field)
		}
		if seen[entries[i].id] {
			return nil, nil, 0, false, fmt.Errorf("two items of the list have the same %s, so one of them would be on no page", field)
		}
		seen[entries[i].id] = true
	}
	if numbers > 0 {
		slices.SortStableFunc(entries, func(a, b entry) int { return cmp.Compare(a.n, b.n) })
	}
	for _, e := range entries {
		list, ids = append(list, e.item), append(ids, e.id)
	}
	switch {
	case id == "":
	case numbers > 0:
		last, err := strconv.ParseInt(id, 10, 64)
		if err != nil {
			return nil, nil, 0, false, nil
		}
		if from = slices.IndexFunc(entries, func(e entry) bool { return e.n > last }); from < 0 {
			from = len(entries)
		}
	default:
		if from = slices.Index(ids, id) + 1; from == 0 {
			return nil, nil, 0, false, nil
		}
	}
	return list, ids, from, true, nil
}

// checkPages refuses a contract with an operation whose lists the kit cannot cut. A list that is given in
// part, without a way to the rest, looks like the whole one.
func (w *world) checkPages() error {
	for _, id := range slices.Sorted(maps.Keys(w.folder.Config.Pages)) {
		if _, scoped := w.folder.Scope.Operation(id); !scoped {
			return fmt.Errorf("%s: pages has %s, which is no operation of %s", contract.ConfigFile, id, contract.ScopeFile)
		}
	}
	var unknown []string
	for _, op := range w.folder.Scope.Operations {
		i := slices.IndexFunc(w.routes, func(r hostmap.Route) bool { return r.Spec == op.Spec })
		if i < 0 {
			continue // no call leads to it
		}
		c, ok := w.routes[i].Codec.(pager)
		if !ok {
			continue
		}
		if err := c.CheckPages(op.ID); err != nil {
			unknown = append(unknown, err.Error())
			continue
		}
		if paging := c.Paging(op.ID); paging.Name() != "" && paging.Size == "" {
			w.notes = append(w.notes, fmt.Sprintf("%s: no parameter is known for the size of a page, so its whole list is one page. If the vendor has one, name it as size under pages in %s", op.ID, contract.ConfigFile))
		}
	}
	if len(unknown) > 0 {
		return errors.New(strings.Join(unknown, "; "))
	}
	return nil
}

// Page answers with the page of a list that a request asks for, as a JSON list. For an answer that has
// the list inside an object, use Cut.
func Page[T any](r *Request, items []T) (*Response, error) {
	slice, err := Cut(r, items)
	if err != nil {
		return nil, err
	}
	if slice.Items == nil {
		slice.Items = []T{}
	}
	resp := JSON(http.StatusOK, slice.Items)
	if slice.Link != "" {
		resp.Header.Set("Link", slice.Link)
	}
	return resp, nil
}

// pager is a codec that knows the parameters of pages.
type pager interface {
	Paging(id string) openapi.Paging
	CheckPages(id string) error
}
