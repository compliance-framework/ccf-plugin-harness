package openapi

import (
	"strings"
	"testing"
)

func TestSelect(t *testing.T) {
	c := newCodec(t, folder(t))
	for _, tc := range []struct {
		op, call string
		want     map[string]string
		fits     bool
	}{
		{"things/list", "GET /things?per_page=5", map[string]string{"per_page": "5"}, true},
		{"things/list", "GET /things?per_page=05", map[string]string{"per_page": "5"}, false},
		{"things/list", "GET /things", map[string]string{"per_page": "5"}, false},
		// An object is spread over several keys of the query.
		{"things/search", "GET /things/search?filter[state]=open", map[string]string{"filter[state]": "open"}, true},
		{"things/search", "GET /things/search?filter%5Bstate%5D=open&limit=5", map[string]string{"filter[state]": "open", "limit": "6"}, false},
		{"things/search", "GET /things/search?min=3", map[string]string{"min": "3"}, true},
		{"things/get", "GET /things/a%2Fb", map[string]string{"id": "a/b"}, true},
		{"things/get", "GET /things/a", map[string]string{"id": "b"}, false},
		{"things/get", "GET /things/a?id=b", map[string]string{"id": "b"}, false},                      // the query has none of that name
		{"things/list", "GET /things?per_page=1&per_page=5", map[string]string{"per_page": "5"}, true}, // one of a list is enough
		{"things/list", "GET /things?other=5", map[string]string{"other": "5"}, false},                 // not in the specification
	} {
		req := request(tc.call, "")
		m := c.Identify(req)
		if m.Op != tc.op {
			t.Fatalf("%s is %q", tc.call, m.Op)
		}
		if got := c.Fits(tc.op, req, m, tc.want); got != tc.fits {
			t.Errorf("%s with %v: got %v", tc.call, tc.want, got)
		}
	}
	for name, want := range map[string]bool{"q": true, "limit": true, "filter[state]": true, "filter": false, "min": true, "range": false, "X-Version": false, "other": false} {
		has, got := c.Selects("things/search", name)
		if got != want || strings.Join(has, " ") != "q filter[...] limit max min" {
			t.Errorf("%s: got %v, and there are %v", name, got, has)
		}
	}
	if has, ok := c.Selects("none", "x"); ok || has != nil || c.Fits("none", request("GET /things", ""), c.Identify(request("GET /things", "")), nil) {
		t.Error("an operation that is not in the scope has parameters")
	}
}

// A list can come as one text, by the style of its parameter. The whole text fits, and each item does.
func TestSelectAnItemOfAList(t *testing.T) {
	const list, either = "schema: { type: array, items: { type: string } }", "schema: { oneOf: [{ type: string }, { type: array, items: { type: string } }] }"
	for title, tc := range map[string]struct {
		param, call string
		fits, not   []string
	}{
		"form":                       {"in: query, explode: false, " + list, "?limit=open,fixed", []string{"open", "fixed", "open,fixed"}, []string{"ope", "", "fixed,open"}},
		"form, all encoded":          {"in: query, explode: false, " + list, "?limit=open%2Cfixed", []string{"open", "fixed", "open,fixed"}, []string{"open%2Cfixed"}},
		"a separator in an item":     {"in: query, explode: false, " + list, "?limit=a%2Cb,c", []string{"a,b", "c", "a,b,c"}, []string{"a", "b"}},
		"form that is spread":        {"in: query, " + list, "?limit=a,b&limit=c", []string{"a,b", "c"}, []string{"a", "b"}},
		"pipes":                      {"in: query, style: pipeDelimited, explode: false, " + list, "?limit=a%7Cb", []string{"a", "b", "a|b"}, []string{"a%7Cb"}},
		"pipes as they are":          {"in: query, style: pipeDelimited, explode: false, " + list, "?limit=a|b%7Cc,d", []string{"a", "b|c,d"}, []string{"b", "d"}},
		"spaces":                     {"in: query, style: spaceDelimited, explode: false, " + list, "?limit=a%20b+c", []string{"a", "b", "c", "a b c"}, []string{"a b"}},
		"a text or a list":           {"in: query, explode: false, " + either, "?limit=a,b", []string{"a", "b", "a,b"}, nil},
		"a text that has a comma":    {"in: query, explode: false, schema: { type: string }", "?limit=a,b", []string{"a,b"}, []string{"a", "b"}},
		"in the path":                {"in: path, required: true, " + list, "/a%2Cb,c", []string{"a,b", "c", "a,b,c"}, []string{"a", "b"}},
		"in the path, with dots":     {"in: path, required: true, style: label, explode: true, " + list, "/.a.b", []string{"a", "b", ".a.b"}, []string{".a"}},
		"in the path, a label":       {"in: path, required: true, style: label, " + list, "/.a,b", []string{"a", "b"}, []string{".a"}},
		"a label, encoded at first":  {"in: path, required: true, style: label, " + list, "/%2Ea,b", []string{"a", "b", ".a,b"}, []string{".a"}},
		"in the path, a matrix":      {"in: path, required: true, style: matrix, " + list, "/;id=a,b", []string{"a", "b"}, []string{";id=a"}},
		"a matrix, encoded at first": {"in: path, required: true, style: matrix, " + list, "/%3Bid=a,b", []string{"a", "b", ";id=a,b"}, []string{";id=a", "id=a"}},
		"in the path, spread matrix": {"in: path, required: true, style: matrix, explode: true, " + list, "/;id=a;id=b", []string{"a", "b"}, []string{"id"}},
	} {
		op, name, call, was := "things/search", "limit", "GET /things/search", "{ name: limit, in: query, schema: { type: integer } }"
		if strings.HasPrefix(tc.param, "in: path") {
			op, name, call, was = "things/get", "id", "GET /things", `{ name: id, in: path, required: true, schema: { type: string, pattern: "^[a-z/]+$" } }`
		}
		c := newCodec(t, folder(t, was, "{ name: "+name+", "+tc.param+" }"))
		req := request(call+tc.call, "")
		m := c.Identify(req)
		if m.Op != op {
			t.Fatalf("%s: the operation is %q", title, m.Op)
		}
		for i, values := range [][]string{tc.fits, tc.not} {
			for _, value := range values {
				if got := c.Fits(op, req, m, map[string]string{name: value}); got != (i == 0) {
					t.Errorf("%s: %s with %q: got %v", title, tc.call, value, got)
				}
			}
		}
	}
}
