package openapi

import (
	"encoding/json"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/oas"
)

// The usual names of what an answer says of the pages after it.
var (
	nextFields = []string{"next_cursor", "nextCursor", "next_page_token", "nextPageToken", "next_token", "nextToken"} // the cursor of the next one
	// Other names of a field beside the list with the cursor or the address of the next page.
	nextPlaces = []string{"next", "next_page", "nextPage", "nextLink", "@odata.nextLink", "NextToken"}
	moreFields = []string{"more", "has_more", "hasMore", "has_next", "hasNext", "has_next_page", "hasNextPage"}
	lastFields = []string{"is_last", "isLast", "is_last_page", "isLastPage"}
	totals     = []string{"total", "total_count", "totalCount", "total_size", "totalSize", "total_results", "totalResults",
		"total_items", "totalItems", "total_records", "totalRecords", "total_elements", "totalElements"}
)

// NextFields are the usual names of the field that holds the cursor of the next page.
func NextFields() []string { return slices.Clone(nextFields) }

// IsTotal tells whether a field beside a list counts all objects, by the names that are usual.
func IsTotal(name string) bool { return slices.Contains(totals, name) }

// More implements codec.Pager. An answer says it with a link, where harness.yaml has it, or with a usual name beside the list
// or at links/next. A vendor with links has it nowhere else. What stands in another object can belong to anything, such as to
// a list inside of an item.
func (c *Codec) More(id string, req *codec.Request, resp *codec.Response) (more, told bool) {
	op := c.operations[id]
	paging := c.Paging(id)
	if op == nil || paging.Name() == "" {
		return false, true
	}
	links, _ := parseLinks(resp.Header) // one that cannot be read is reported by the check of the answer
	if links["next"] != "" || op.Pagination == contract.PaginationLink {
		return links["next"] != "", true
	}
	hasLinks := links["prev"]+links["first"]+links["last"] != "" // and no next one
	body, err := codec.Decode(resp.Body)
	if err != nil {
		return false, hasLinks
	}
	if paging.Next != "" {
		return leads(at(body, paging.Next)), true
	}
	levels, items := beside(body)
	for _, level := range levels {
		if more, told := level.says(); told {
			return more, true
		}
	}
	for _, level := range levels {
		if more, told := level.leads(); told {
			return more, true
		}
	}
	for _, level := range levels {
		for _, name := range totals {
			if more, told := c.isLess(op, req.RawQuery, items, level.fields[name]); told {
				return more, true
			}
		}
	}
	return false, hasLinks || c.lacksNext(id, resp, levels)
}

// level is an object on the way to the list of an answer, with its place.
type level struct {
	at     string
	fields map[string]any
}

// beside finds the objects that a list of an answer stands in, the nearest first, and how many items it has; -1 when it cannot
// be told which list that is.
func beside(body any) (levels []level, items int) {
	if list, isList := body.([]any); isList {
		return nil, len(list)
	}
	object, _ := body.(map[string]any)
	top := level{"", object}
	lists := func(in map[string]any) (n, items int) {
		for _, value := range in {
			if list, isList := value.([]any); isList {
				n, items = n+1, len(list)
			}
		}
		return n, items
	}
	n, items := lists(object)
	var inner []level
	if n == 0 {
		for _, name := range sortedKeys(object) {
			if in, _ := object[name].(map[string]any); in != nil {
				if of, count := lists(in); of > 0 {
					inner, n, items = append(inner, level{"/" + oas.Escape(name), in}), n+of, count
				}
			}
		}
	}
	if n != 1 {
		items = -1
	}
	if len(inner) == 1 {
		return []level{inner[0], top}, items
	}
	return []level{top}, items
}

// says looks for a word that there is more, or that this is the last page.
func (l level) says() (more, told bool) {
	for i, name := range slices.Concat(moreFields, lastFields) {
		if is, isBool := l.fields[name].(bool); isBool {
			return is == (i < len(moreFields)), true
		}
	}
	return false, false
}

// nexts are the values of the fields that can have the cursor or the address of the next page.
func (l level) nexts() (values []any) {
	look := func(in map[string]any, names ...string) {
		for _, name := range names {
			value, there := in[name]
			if address, isObject := value.(map[string]any); isObject { // as HAL has it, and others
				value, there = nil, false
				for _, of := range []string{"href", "uri", "url"} {
					if text, isText := address[of].(string); isText {
						value, there = text, true
					}
				}
			}
			if there {
				values = append(values, value)
			}
		}
	}
	look(l.fields, slices.Concat(nextFields, nextPlaces)...)
	for _, name := range []string{"links", "_links"} {
		if in, isObject := l.fields[name].(map[string]any); isObject {
			look(in, "next")
		}
	}
	return values
}

// leads looks for the cursor or the address of the next page. A field that is null or empty says that there is none.
func (l level) leads() (more, told bool) {
	for _, value := range l.nexts() {
		more, told = more || leads(value), true
	}
	if meta, _ := l.fields["meta"].(map[string]any); more && meta != nil {
		// The twin of links. Some vendors have an address on the last page too, and say here that it is the last one.
		if goesOn, says := (level{fields: meta}).says(); says {
			return goesOn, true
		}
	}
	return more, told
}

// lacksNext tells whether an answer lacks a field that says it and that the specification declares: then this is how the
// vendor ends a list.
func (c *Codec) lacksNext(id string, resp *codec.Response, levels []level) bool {
	_, lacks := c.Fields(id, resp)
	for _, level := range levels {
		for _, name := range slices.Concat(nextFields, nextPlaces, moreFields, lastFields) {
			if slices.Contains(lacks, level.at+"/"+oas.Escape(name)) {
				return true
			}
		}
		if slices.Contains(lacks, level.at+"/links/next") || slices.Contains(lacks, level.at+"/_links/next") {
			return true
		}
	}
	return false
}

// leads tells whether a value can lead to a page.
func leads(v any) bool {
	switch v := v.(type) {
	case string:
		return v != ""
	case json.Number:
		return v != "0"
	}
	return false
}

// isLess tells whether a page and those before it have less than all objects. told is false where nobody can tell.
func (c *Codec) isLess(op *operation, rawQuery string, items int, total any) (less, told bool) {
	number, _ := total.(json.Number)
	all, err := strconv.Atoi(number.String())
	if err != nil || items < 0 {
		return false, false
	}
	paging := c.Paging(op.ID)
	query, _ := url.ParseQuery(rawQuery)
	switch name := paging.Name(); name {
	case paging.Offset:
		before, _ := strconv.Atoi(query.Get(name))
		return items > 0 && before+items < all, true
	case paging.Page:
		page, err := strconv.Atoi(query.Get(name))
		if err != nil {
			page = paging.First()
		}
		size, known := c.pageSize(op, rawQuery)
		return items > 0 && (page-paging.First())*size+items < all, page == paging.First() || known
	}
	return false, false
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
