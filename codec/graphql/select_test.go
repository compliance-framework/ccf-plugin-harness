package graphql

import (
	"strings"
	"testing"
)

func TestSelect(t *testing.T) {
	c := standard(t)
	want := func(pairs ...string) map[string]string {
		out := map[string]string{}
		for _, p := range pairs {
			name, value, _ := strings.Cut(p, "=")
			out[name] = value
		}
		return out
	}
	for _, tc := range []struct {
		query string
		vars  []any
		want  map[string]string
		fits  bool
	}{
		{`{ shop(name: "a") { name } }`, nil, want("name=a"), true},
		{`{ shop(name: "b") { name } }`, nil, want("name=a"), false},
		{`{ shop(name: "a", country: NL) { name } }`, nil, want("name=a", "country=NL"), true},
		{`{ shop(name: "a") { name } }`, nil, want("name=a", "country=NL"), false},
		{`query($n: String!) { shop(name: $n) { name } }`, []any{"variables", vars(`{"n": "a"}`)}, want("name=a"), true},
		{`query($n: String!) { shop(name: $n) { name } }`, []any{"variables", vars(`{"n": "b"}`)}, want("name=a"), false},
		{`query($n: String = "a") { shop(name: $n) { name } }`, nil, want("name=a"), true},
		{`query($n: String!) { shop(name: $n) { name } }`, nil, want("name="), false}, // nothing is no empty text
		// One field of the document has to have all of it.
		{`{ a: shop(name: "a", country: NL) { name } b: shop(name: "b", country: BR) { name } }`, nil, want("name=b", "country=BR"), true},
		{`{ a: shop(name: "a", country: NL) { name } b: shop(name: "b", country: BR) { name } }`, nil, want("name=a", "country=BR"), false},
		// A field further down, also in a fragment.
		{`{ shop(name: "a") { goods(first: 2) { nodes { name } } } }`, nil, want("Shop.goods.first=2"), true},
		{`{ shop(name: "a") { goods(first: 2) { nodes { name } } } }`, nil, want("name=a", "Shop.goods.first=3"), false},
		{`{ shop(name: "a") { ...f } } fragment f on Shop { goods(first: 2) { nodes { name } } }`, nil, want("name=a", "Shop.goods.first=2"), true},
		{`{ shop(name: "a") { ...f } } fragment f on Shop { ...f goods(first: 2) { nodes { name } } }`, nil, want("Shop.goods.first=2"), true}, // no document that is valid, and nothing that hangs
		{`{ shop(name: "a") { ... on Shop { goods(first: 2) { nodes { name } } } } }`, nil, want("Shop.goods.first=2"), true},
		{`{ shop(name: "a") { goods(first: 2) { nodes { name } } } }`, nil, want("Shop.people.first=2"), false},
		{`{ shop(name: "a") { name } }`, nil, want("other=a"), false},
	} {
		req := post(tc.query, tc.vars...)
		if got := c.Fits("Query.shop", req, c.Identify(req), tc.want); got != tc.fits {
			t.Errorf("%s with %v: got %v", tc.query, tc.want, got)
		}
	}
	if req := raw("no document"); c.Fits("Query.shop", req, c.Identify(req), want("name=a")) {
		t.Error("what is no document fits")
	}
	for name, known := range map[string]bool{"name": true, "Shop.goods.first": true, "Shop.goods.order": false, "first": false, "goods": false} {
		if has, ok := c.Selects("Query.shop", name); ok != known {
			t.Errorf("%s: got %v, and there are %v", name, ok, has)
		}
	}
}
