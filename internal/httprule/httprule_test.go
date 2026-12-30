package httprule

import (
	"cmp"
	"maps"
	"slices"
	"testing"
)

func parse(t *testing.T, text string) *Template {
	t.Helper()
	out, err := Parse(text)
	if err != nil {
		t.Fatalf("%s: %v", text, err)
	}
	return out
}

func TestMatch(t *testing.T) {
	type vars = map[string]string
	for _, tc := range []struct {
		template, path string
		want           vars // nil: it does not fit
	}{
		{"/v1/assets", "/v1/assets", vars{}},
		{"/v1/assets", "/v1/assets/a", nil},
		{"/v1/assets", "/v1/asset", nil},
		{"/v1/{name}", "/v1/a%2Fb", vars{"name": "a/b"}},
		{"/v1/{name}", "/v1/", nil},
		{"/v1/{name}", "/v1/a/b", nil},
		{"/v1/{parent=depots/*}/crates", "/v1/depots/north/crates", vars{"parent": "depots/north"}},
		{"/v1/{parent=depots/*}/crates", "/v1/depots/a%2Fb/crates", vars{"parent": "depots/a%2Fb"}},
		{"/v1/{parent=depots/*}/crates", "/v1/other/north/crates", nil},
		{"/v1/{a.name=depots/*}/{b}", "/v1/depots/x/y", vars{"a.name": "depots/x", "b": "y"}},
		{"/v1/{scope=*/*}:search", "/v1/projects/p:search", vars{"scope": "projects/p"}},
		{"/v1/{scope=*/*}:search", "/v1/projects/p", nil},
		{"/v1/{scope=*/*}:search", "/v1/projects/p:other", nil},
		{"/v1/{name=**}", "/v1/a/b/c", vars{"name": "a/b/c"}},
		{"/v1/{name=**}", "/v1", vars{"name": ""}},
		{"/v1/{name=**}", "/v2/a", nil},
		{"/v1/{name=**}:get", "/v1/a/b:get", vars{"name": "a/b"}},
		{"/v1/{name}", "/v1/%zz", nil},
		{"/v1/{name=**}", "/v1/a/%zz", nil},
		{"/v1/assets", "v1/assets", nil},
	} {
		got, ok := parse(t, tc.template).Match(tc.path)
		if ok != (tc.want != nil) || !maps.Equal(got, tc.want) {
			t.Errorf("%s with %s: got %v, %v", tc.template, tc.path, got, ok)
		}
	}
}

func TestTakes(t *testing.T) {
	template := parse(t, "/v1/{parent=projects/*/locations/*}/{id}/{kind=fixed}/{rest=files/**}")
	if got := template.Variables(); !slices.Equal(got, []string{"parent", "id", "kind", "rest"}) {
		t.Errorf("got %q", got)
	}
	for _, tc := range []struct {
		name, value string
		want        bool
	}{
		{"parent", "projects/a/locations/b", true}, {"parent", "projects/a/locations/b/c", false}, {"parent", "projects/a/locations", false}, {"parent", "projects/a/locations/", false},
		{"parent", "projects/a/places/b", false}, {"id", "a", true}, {"id", "a/b", true}, {"kind", "fixed", true}, {"kind", "other", false},
		{"rest", "files/a/b", true}, {"rest", "file/a", false}, {"nothing", "a", false},
	} {
		if got := template.Takes(tc.name, tc.value); got != tc.want {
			t.Errorf("%s=%s: %v", tc.name, tc.value, got)
		}
	}
}

func TestTemplatesThatCannotBeRead(t *testing.T) {
	for _, text := range []string{"", "v1", "/", "/v1/", "/v1//a", "/v1/{a", "/v1/{}", "/v1/{a-b}", "/v1/{a}{b}", "/v1/{a}b", "/v1/{a=**}/b", "/v1/{a=}", "/v1/{a}/{a}", "/v1/a*", "/v1/a:", "/v1/{a}:b:c", "/v1/a b"} {
		if _, err := Parse(text); err == nil {
			t.Errorf("%q was read", text)
		}
	}
}

func TestOverlaps(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"/v1/{parent=depots/*}/crates", "/v1/{name=depots/*}/crates", true},
		{"/v1/{name=depots/*}", "/v1/{name=racks/*}", false},
		{"/v1/{name=depots/*}", "/v1/{name=*/*}", true},
		{"/v1/{name=**}", "/v1/depots/a/b", true},
		{"/v1/{name=**}", "/v1", true},
		{"/v1/{name=**}", "/v2/a", false},
		{"/v1/{name}", "/v1/a/b", false},
		{"/v1/{name=*/*}:search", "/v1/{scope=*/*}:search", true},
		{"/v1/{name=*/*}:search", "/v1/{scope=*/*}:list", false},
		{"/v1/{name=*/*}:search", "/v1/{scope=*/*}", true}, // projects/p:search is two segments too
		{"/v1/{name=*}:search", "/v1/assets", false},
		{"/v1/{name=**}", "/v1/{scope=*/*}:search", true},
	} {
		a, b := parse(t, tc.a), parse(t, tc.b)
		if a.Overlaps(b) != tc.want || b.Overlaps(a) != tc.want {
			t.Errorf("%s and %s: got %v and %v", tc.a, tc.b, a.Overlaps(b), b.Overlaps(a))
		}
	}
}

// Each of these takes all paths of the one before it.
func TestCompare(t *testing.T) {
	for _, chain := range [][]string{
		{"/v1/a/b/c", "/v1/{name=a/*/c}", "/v1/{name=a/*/*}", "/v1/{name=a/*/**}", "/v1/{name=a/**}", "/v1/{name=**}", "/{name=**}"},
		{"/v1/{name=a/*/b}", "/v1/{name=a/*/b/**}", "/v1/{name=a/*/*/**}"},
		{"/v1/{name=a/*}:get", "/v1/{name=a/*}", "/v1/{name=*/*}"},
	} {
		for i := range chain {
			for j := range chain {
				if got := parse(t, chain[i]).Compare(parse(t, chain[j])); got != cmp.Compare(i, j) {
					t.Errorf("%s and %s: %d", chain[i], chain[j], got)
				}
			}
		}
	}
}

func TestWithin(t *testing.T) {
	for _, tc := range []struct {
		a, b    string
		in, out bool // whether a lies within b, and b within a
	}{
		{"/v1/{name=a/*/b}", "/v1/{name=a/*/b/**}", true, false},
		{"/v1/{name=a/*/b/*}", "/v1/{name=a/*/b/**}", true, false},
		{"/v1/{name=a/*}", "/v1/{name=a/*/b/**}", false, false},
		{"/v1/{name=a/*}", "/v1/{other=a/*}", true, true},
		{"/v1/a/*", "/v1/*/*", true, false},
		{"/v1/a/*", "/v1/*/b", false, false},
		{"/v1/a/*", "/v1/a", false, false},
		{"/v1/a/**", "/v1/**", true, false},
		{"/v1/{name=a/*}:get", "/v1/{name=a/*}", true, false},
		{"/v1/{name=a/**}:get", "/v1/{name=a/**}", true, false},
		{"/v1/{name=a/**}:get", "/v1/{name=a/*}", false, false},
		{"/v1/{name=a/*}:get", "/v1/{name=a/*}:set", false, false},
		{"/v1/a:get", "/v1/a", false, false},
		{"/v1/a:get", "/v1/a/**", false, false},
	} {
		a, b := parse(t, tc.a), parse(t, tc.b)
		if a.Within(b) != tc.in || b.Within(a) != tc.out {
			t.Errorf("%s and %s: %v, %v", tc.a, tc.b, a.Within(b), b.Within(a))
		}
	}
}
