package codec

import (
	"slices"
	"testing"
)

func TestPlace(t *testing.T) {
	declared := map[string]bool{"teams": true, "a/b": true, "3": true}
	for at, want := range map[string]string{
		"/teams/0/name": "/teams/*/*", "/a~1b": "/a~1b", "/a~01b": "/*", "/3": "/3", "/": "/*", "": "", "body": "body", "query/x": "query/x", "header/link": "header/link",
		"body/variables/teams/0/name": "body/variables/teams/*/*", "body/variables/me": "body/variables/*", "body/query/3:14": "body/query/3:14", "body/query/shop(name:)": "body/query/shop(name:)", "body/query/shop(name:)/teams/me": "body/query/shop(name:)/teams/*",
	} {
		if got := Place(at, declared); got != want {
			t.Errorf("%q: got %q, want %q", at, got, want)
		}
	}
	if got := Place("/teams", nil); got != "/*" {
		t.Errorf("without a specification: %q", got)
	}
}

func TestFields(t *testing.T) {
	declared := map[string]bool{"a": true, "b": true, "x/y": true}
	for body, want := range map[string]struct {
		names  []string
		others int
	}{
		``:                              {nil, 0},
		`null`:                          {nil, 0},
		`"a"`:                           {nil, 0},
		`{"a": 1, "b": {"a": null}}`:    {[]string{"/a", "/b", "/b/a"}, 0},
		`[{"a": 1}, {"a": 2, "me": 3}]`: {[]string{"/a"}, 1},
		`{"me": {"a": 1, "you": 2}, "them": 1, "x/y": []}`: {[]string{"/x~1y"}, 2},
		`a=1&me=2&a=3`:               {[]string{"/a"}, 1},
		`some text of nobody's type`: {nil, 0},
		`{"a": 1} {"b": 2}`:          {nil, 0},
		`%zz=1`:                      {nil, 0},
	} {
		if names, others := Fields([]byte(body), declared); names == nil || !slices.Equal(names, want.names) || others != want.others {
			t.Errorf("%s: got %q and %d others, want %q and %d", body, names, others, want.names, want.others)
		}
	}
}
