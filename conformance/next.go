package conformance

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/codec/openapi"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/oas"
)

// nextOf finds what leads to the next page, as a client would that knows the vendor's documentation: where the answer
// says it, or by counting, for the number of a page and for an offset. It is empty on the last page.
func nextOf(pagination string, paging openapi.Paging, place string, h http.Header, body []byte, params map[string]any) string {
	next, said := saidNext(pagination, paging, h, body)
	if name := paging.Name(); said || name != paging.Page && name != paging.Offset {
		return next
	}
	return countedNext(paging, place, body, params)
}

// nextIn finds what leads on from an answer, whatever the binding makes of it.
func (d *driver[C]) nextIn(op contract.ScopeOperation, expect *contract.CaseExpect, page exchange) string {
	paging := d.pagingOf(op, expect)
	switch {
	case paging.Name() == "":
		return ""
	case d.graphs[op.Spec] != nil:
		return page.next[paging.Name()]
	case d.protos[op.Spec] != nil:
		v, _ := decoded(page.body) // what is no JSON has none
		return valueFor(paging.Name(), at(v, paging.Next))
	}
	asked := map[string]any{}
	for name := range page.query {
		asked[name] = page.query.Get(name)
	}
	next := nextOf(op.Pagination, paging, expect.At, page.header, page.body, asked)
	if next != "" || op.Pagination == contract.PaginationLink {
		return next
	}
	for _, l := range linksOf(page, expect) {
		if next := l.address.Query().Get(paging.Name()); next != "" {
			return next
		}
	}
	// A number can be told without the size of a page, where the answer says that there is more.
	items, _, err := itemsIn(page.body, expect)
	from, _ := strconv.Atoi(page.query.Get(paging.Name()))
	if more, _ := d.more(op, page); !more || err != nil {
		return ""
	} else if paging.Name() == paging.Offset {
		return strconv.Itoa(from + len(items))
	} else if paging.Name() == paging.Page {
		return strconv.Itoa(max(from, paging.First()) + 1)
	}
	return ""
}

// more asks the codec of a REST API whether an answer says that there is a page after it.
func (d *driver[C]) more(op contract.ScopeOperation, page exchange) (more, told bool) {
	return d.codecs[op.Spec].More(op.ID, &codec.Request{RawQuery: page.query.Encode()}, &codec.Response{Status: page.status, Header: page.header, Body: page.body})
}

// leadsOn tells whether there is a page after an answer: the answer says it, or it is full, so that a client that counts asks
// for one, or the binding gives what leads there, because the vendor's library knows a field that nothing here does. An answer
// that says that it is the last one is believed whatever the binding gives: a client that goes by it ends there.
func (d *driver[C]) leadsOn(op contract.ScopeOperation, expect *contract.CaseExpect, page exchange) bool {
	if d.codecs[op.Spec] == nil {
		return d.nextIn(op, expect, page) != ""
	}
	if more, told := d.more(op, page); told {
		return more
	}
	return d.nextIn(op, expect, page) != "" || len(linksOf(page, expect)) > 0 || page.given != ""
}

// saidNext finds it in the Link header, where harness.yaml says it, or for a cursor in a field with a usual name. said
// is false when nothing tells where an answer has it. A vendor with links has it nowhere else: a client that
// follows them ends at an answer without one, and so does this.
func saidNext(pagination string, paging openapi.Paging, h http.Header, body []byte) (next string, said bool) {
	name := paging.Name()
	if name == "" {
		return "", true
	}
	if link := h.Get("Link"); link != "" || pagination == contract.PaginationLink {
		return nextInLink(link, name), true
	}
	v, err := decoded(body)
	if err != nil {
		return "", true
	}
	if paging.Next != "" {
		return valueFor(name, at(v, paging.Next)), true
	}
	object, _ := v.(map[string]any)
	if name != paging.Cursor {
		return "", false
	}
	inside := []any{object}
	for _, key := range sortedKeys(object) {
		inside = append(inside, object[key])
	}
	for _, one := range inside {
		fields, _ := one.(map[string]any)
		for _, field := range openapi.NextFields() {
			if value := valueFor(name, fields[field]); value != "" {
				return value, true
			}
		}
	}
	return "", true
}

// countedNext counts the items, which are at place, or in the only list.
func countedNext(paging openapi.Paging, place string, body []byte, params map[string]any) string {
	name := paging.Name()
	v, err := decoded(body)
	if err != nil {
		return ""
	}
	items, beside, err := itemsOf(v, &contract.CaseExpect{At: place})
	size, _ := strconv.Atoi(Input{params: params, asked: &asked{}}.Query(paging.Size))
	if size == 0 {
		size = paging.Default
	}
	if err != nil || size == 0 || len(items) < size {
		return ""
	}
	have := paging.First()
	if name == paging.Offset {
		have = 0
	}
	if given := (Input{params: params, asked: &asked{}}).Query(name); given != "" {
		if have, err = strconv.Atoi(given); err != nil {
			return ""
		}
	}
	next, before := have+1, (have-paging.First())*size
	if name == paging.Offset {
		next, before = have+len(items), have
	}
	ends := false // or else a client asks for one more page, which is empty
	beside.each("", func(field string, value any) {
		total, err := strconv.Atoi(fmt.Sprint(value))
		ends = ends || isCount(field) && err == nil && before+len(items) >= total
	})
	if ends {
		return ""
	}
	return strconv.Itoa(next)
}

// at follows a JSON pointer; nil when there is nothing.
func at(v any, pointer string) any {
	for step := range strings.SplitSeq(strings.TrimPrefix(pointer, "/"), "/") {
		switch in := v.(type) {
		case map[string]any:
			v = in[oas.Unescape(step)]
		case []any:
			i, err := strconv.Atoi(step)
			if err != nil || i < 0 || i >= len(in) {
				return nil
			}
			v = in[i]
		default:
			return nil
		}
	}
	return v
}

// valueFor reads a value for a parameter: itself, or what an address has for it.
func valueFor(name string, v any) string {
	switch v := v.(type) {
	case json.Number:
		return v.String()
	case string:
		if _, query, isAddress := strings.Cut(v, "?"); isAddress {
			if q, err := url.ParseQuery(query); err == nil && q.Has(name) {
				return q.Get(name)
			}
		}
		return v
	}
	return ""
}

func sortedKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for key := range m {
		out = append(out, key)
	}
	slices.Sort(out)
	return out
}
