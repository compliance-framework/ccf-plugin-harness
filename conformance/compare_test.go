package conformance

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/said"
)

func parsed(t *testing.T, text string) any {
	t.Helper()
	v, err := decoded([]byte(text))
	if err != nil {
		t.Fatalf("%s: %v", text, err)
	}
	return v
}

// What a library may make of an answer, and what it may not.
func TestSame(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		typed, raw string
		want       string // where they differ
		lacks      string
	}{
		{`{"a": 1}`, `{"a": 1}`, "", ""}, {`{"a": 1.0}`, `{"a": 1}`, "", ""}, {`{"a": 1}`, `{"a": 2}`, "/a", ""}, {`{"a": "1"}`, `{"a": 1}`, "/a", ""},
		{`{"a": 9007199254740993}`, `{"a": 9007199254740993}`, "", ""}, {`{"a": 9007199254740992}`, `{"a": 9007199254740993}`, "/a", ""},
		// Empty values are left out, or come of what is missing. They are not each other.
		{`{"a": ""}`, `{}`, "", ""}, {`{"a": 0}`, `{"a": null}`, "", ""}, {`{}`, `{"a": false}`, "", ""}, {`{"a": null}`, `{"a": []}`, "", ""}, {`{"a": {}}`, `{}`, "", ""},
		// A struct or a time that is no pointer, and was not there.
		{`{"a": {"b": "", "c": {"d": 0, "e": null}, "f": "0001-01-01T00:00:00Z"}}`, `{}`, "", ""}, {`{"a": {"b": ""}}`, `{"a": null}`, "", ""}, {`{"a": {"b": "x"}}`, `{}`, "/a", ""},
		{`{"a": {"b": ""}}`, `{"a": {"b": "x"}}`, "/a/b", ""}, {`{"a": {}}`, `{"a": {"b": false}}`, "", ""}, {`{"a": "0001-01-01T00:00:00Z"}`, `{"a": "x"}`, "/a", ""},
		{`{"a": false}`, `{"a": 0}`, "/a", ""}, {`{"a": ""}`, `{"a": 0}`, "/a", ""}, {`{"a": []}`, `{"a": {}}`, "/a", ""}, {`{"a": 0}`, `{"a": ""}`, "/a", ""}, {`{"a": {}}`, `{"a": false}`, "/a", ""},
		{`{}`, `{"a": "x"}`, "", "/a"}, {`{"a": "x"}`, `{}`, "/a", ""},
		{`{"a": "2026-01-15T12:00:00Z"}`, `{"a": "2026-01-15T13:00:00+01:00"}`, "", ""}, {`{"a": "2026-01-15T12:00:00Z"}`, `{"a": "2026-01-15T12:00:01Z"}`, "/a", ""},
		{`{"a": "2026-01-15T12:00:00Z"}`, `{"a": "soon"}`, "/a", ""}, {`{"a": "soon"}`, `{"a": "2026-01-15T12:00:00Z"}`, "/a", ""},
		{`[{"a": 1}]`, `[{"a": 1}, {"a": 2}]`, "the whole answer", ""}, {`[{"a": 1}, {"a": 2}]`, `[{"a": 1}]`, "the whole answer", ""}, {`{"l": [1]}`, `{"l": [1, 2]}`, "/l", ""}, {`[]`, `[1]`, "the whole answer", ""},
		{`[{"a": 1}, null]`, `[{"a": 1}, {"a": 2}]`, "item 2 of the list", ""}, {`{"l": [null]}`, `{"l": [{"a": 2}]}`, "/l", ""},
	} {
		var r reading
		if got := r.same("", parsed(t, tc.typed), parsed(t, tc.raw), nil); got != tc.want || strings.Join(r.lacks, " ") != tc.lacks {
			t.Errorf("%s of %s: %q without %q, want %q without %q", tc.typed, tc.raw, got, r.lacks, tc.want, tc.lacks)
		}
	}
}

func TestItemsOf(t *testing.T) {
	t.Parallel()
	list := &contract.CaseExpect{Resource: "x", Parent: "y"}
	for text, want := range map[string]struct {
		items  int
		beside int
		err    string
	}{
		`[1, 2]`: {2, 0, ""}, `{"total_count": 2, "teams": [1, 2]}`: {2, 1, ""}, `{"a": [], "b": []}`: {0, 0, "has 2 lists"}, `{"a": 1}`: {0, 0, "has 0 lists"}, `"x"`: {0, 0, "has 0 lists"},
	} {
		items, beside, err := itemsOf(parsed(t, text), list)
		if len(items) != want.items || len(beside) != want.beside || (err != nil) != (want.err != "") || err != nil && !strings.Contains(err.Error(), want.err) {
			t.Errorf("%s: %v, %v, %v", text, items, beside, err)
		}
	}
	if items, _, err := itemsOf(parsed(t, `{"a": [1, 2]}`), &contract.CaseExpect{Resource: "x", Key: "y"}); err != nil || len(items) != 1 {
		t.Errorf("one object: %v, %v", items, err)
	}
}

// What stands beside a nested place counts on every level.
func TestBesideAPlace(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ body, pointer, want string }{
		{`{"data": {"items": [1], "total_count": 104, "is_last": "never"}, "meta": 1}`, "/data/items", `{"data":{"is_last":"never","total_count":104},"meta":1}`},
		{`{"items": [1], "a/b": 2}`, "/items", `{"a/b":2}`},
		{`{"a/b": {"c": [1], "d": 2}}`, "/a~1b/c", `{"a/b":{"d":2}}`},
		{`{"results": [{"x": 1}, {"items": [], "total": 3}]}`, "/results/1/items", `{"results":{"0":{"x":1},"1":{"total":3}}}`},
		{`{"a": 1}`, "/b/c", `{"a":1}`},
		{`[1]`, "/b", `{"0":1}`},
	} {
		if got, err := json.Marshal(without(parsed(t, tc.body), tc.pointer)); err != nil || string(got) != tc.want {
			t.Errorf("%s beside %s:\n got %s, %v\nwant %s", tc.body, tc.pointer, got, err, tc.want)
		}
	}
}

// The fields beside a list are compared with what cases.yaml says, and a total with what is there.
func TestCompareBeside(t *testing.T) {
	t.Parallel()
	const noted = ": beside the list, and not compared; fields of expect can give the value"
	for _, tc := range []struct {
		have  string
		want  map[string]any
		held  int
		fails string
		notes string
	}{
		{`{"total_count": 3}`, nil, 3, "", ""}, {`{"total_count": 99}`, nil, 1, "/total_count is not the number of objects, which is 1", ""},
		{`{"total_count": 99}`, map[string]any{"total_count": 99.0}, 1, "", ""},
		{`{"incomplete": false}`, map[string]any{"incomplete": false}, 1, "", ""}, {`{"incomplete": true}`, map[string]any{"incomplete": false}, 1, "/incomplete is not as expect has it", ""},
		{`{}`, map[string]any{"incomplete": false}, 1, "/incomplete is not as expect has it", ""},
		{`{"data": {"total_count": 99, "items": []}}`, nil, 1, "/data.total_count is not the number of objects, which is 1", ""}, {`{"data": {"total_count": 99, "items": []}}`, map[string]any{"data.total_count": 99.0}, 1, "", ""},
		// A field that is given says nothing of those beside it, on any level.
		{`{"meta": {"x": 1, "total_count": 77}}`, map[string]any{"meta.x": 1.0}, 2, "", "/meta.total_count" + noted},
		{`{"meta": {"x": 1, "page": {"a": 1, "b": 2}, "y": 3}}`, map[string]any{"meta.x": 1.0, "meta.page.a": 1.0}, 2, "", "/meta.page.b" + noted + "|/meta.y" + noted},
		{`{"data": {"items": [], "total": 5, "meta": {"x": 1, "z": 2}}, "meta": {"x": 1}}`, map[string]any{"data.meta.x": 1.0}, 5, "", "/data.meta.z" + noted + "|/meta" + noted},
		{`{"data": {"items": [], "total": 5, "meta": {"x": 1}}}`, map[string]any{"data.meta.x": 1.0}, 2, "/data.total is not the number of objects, which is 2", ""},
		{`{"data": {"items": [], "meta": {"x": 1}}}`, map[string]any{"data.meta.x": 2.0}, 2, "/data.meta.x is not as expect has it", ""},
		{`{"a.b": {"c": 1}, "a": {"b": {"d": 2}}}`, map[string]any{"a.b.c": 1.0, "a.b.d": 2.0}, 2, "", ""},
		{`{"etag": "x"}`, nil, 1, "", "/etag" + noted},
	} {
		o := &outcome{}
		have := without(parsed(t, tc.have), "/data/items")
		if got := o.compareBeside(have, have.takeAll(tc.want), tc.want, tc.held); said.Show(got, true) != tc.fails || said.Show(strings.Join(o.wary, "|"), true) != tc.notes {
			t.Errorf("%s with %v: %q and %q", tc.have, tc.want, got, o.wary)
		}
	}
}

// Of what stands beside the objects of several pages the first page counts, and a total is the same on each.
func TestMergeOfPages(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ first, later, want, changed string }{
		{`{"etag": "a", "data": {"at": 1}}`, `{"etag": "b", "data": {"at": 2}}`, `{"etag": "a", "data": {"at": 1}}`, ""},
		{`{"etag": "a"}`, `{"etag": "a", "data": {"total": 9}}`, `{"etag": "a", "data": {"total": 9}}`, ""},
		{`{"data": {"total": 3}}`, `{"data": {"total": 2}}`, "", "data.total"},
	} {
		have := without(parsed(t, tc.first), "/data/items")
		if got := have.merge(without(parsed(t, tc.later), "/data/items"), ""); got != tc.changed || tc.want != "" && !reflect.DeepEqual(have, without(parsed(t, tc.want), "/data/items")) {
			t.Errorf("%s and %s: got %v and %q", tc.first, tc.later, have, got)
		}
	}
}

// A number that is that of the page on every page, while the emulator holds more, is a mistake by a usual name, and is
// told by any other.
func TestCountsOfAPage(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		pages []string
		sizes []int
		of    []string
		fails string
		wary  int
	}{
		"count":                       {[]string{`{"count": 2}`, `{"count": 1}`}, []int{2, 1}, nil, "/count is the number of objects on each page, and the emulator holds 3", 0},
		"count of all":                {[]string{`{"count": 3}`, `{"count": 3}`}, []int{2, 1}, nil, "", 0},
		"count of a page, as written": {[]string{`{"count": 2}`, `{"count": 1}`}, []int{2, 1}, []string{"count"}, "", 0},
		"deeper":                      {[]string{`{"meta": {"page": {"total": 2}}}`, `{"meta": {"page": {"total": 1}}}`}, []int{2, 1}, nil, "/meta.page.total is the number", 0},
		"beside the total":            {[]string{`{"info": {"count": 2, "total_count": 3}}`, `{"info": {"count": 1, "total_count": 3}}`}, []int{2, 1}, nil, "", 0},
		"beside a wrong total":        {[]string{`{"info": {"count": 2, "total_count": 9}}`, `{"info": {"count": 1, "total_count": 9}}`}, []int{2, 1}, nil, "/info.count is the number", 0},
		"another name":                {[]string{`{"length": 2}`, `{"length": 1}`}, []int{2, 1}, nil, "", 1},
		"by chance on one page":       {[]string{`{"count": 2, "length": 2}`, `{"count": 2, "length": 2}`}, []int{2, 1}, nil, "", 0},
		"a text":                      {[]string{`{"count": "2"}`, `{"count": "1"}`}, []int{2, 1}, nil, "", 0},
	} {
		counts, o := pageCounts{}, &outcome{}
		var totals []string
		for i, page := range tc.pages {
			beside := without(parsed(t, page), "/items")
			counts.add(beside, tc.sizes[i], i == 0)
			totals = totalsIn(beside, 3)
		}
		if got := said.Show(o.ofPageOnly(counts, 3, tc.of, totals), true); (got == "") != (tc.fails == "") || !strings.HasPrefix(got, tc.fails) || len(o.wary) != tc.wary {
			t.Errorf("%s: %q, and %q", name, got, o.wary)
		}
	}
}

// What a report says of a place that a client library reads: a name that its type or the specification declares is
// shown, and the key of a map is data wherever it stands.
func TestNamesOfAType(t *testing.T) {
	t.Parallel()
	type base struct{ Kind string }
	type member struct {
		base
		Mail   string            `json:"mail,omitempty"`
		Next   *member           `json:"next"`
		Labels map[string]string `json:"labels"`
		Left   string            `json:"-"`
		Any    any               `json:"any"`
	}
	for _, tc := range []struct {
		value  any
		places map[string]string
	}{
		{[]*member{nil}, map[string]string{"/mail": "/mail", "/next/labels/a@b.example": "/next/labels/*", "/Kind": "/Kind", "/Left": "/*", "/teams": "/teams", "the whole answer": "the whole answer"}},
		{map[string]*member{"a@b.example": nil}, map[string]string{"/a@b.example": "/*", "/a@b.example/mail": "/*/mail"}},
		{map[string]string{"a@b.example": "admin"}, map[string]string{"/a@b.example": "/*", "/mail": "/*"}},
		{member{Any: map[string]any{"a@b.example": []any{struct{ Role string }{"x"}}}}, map[string]string{"/any/a@b.example/Role": "/any/*/Role"}},
		{member{}, map[string]string{"/any/a@b.example/Role": "/any/*/*"}},
		{nil, map[string]string{"/mail": "/*", "/teams/0": "/teams/*"}},
	} {
		known := names{"teams": true}
		for at, want := range tc.places {
			if got := said.Show(known.of(tc.value).pointer(at), false); got != want {
				t.Errorf("%T, %s: got %s, want %s", tc.value, at, got, want)
			}
		}
		if len(known) != 1 {
			t.Errorf("%T: the names of the specification have become %v", tc.value, known)
		}
	}
	if got := said.Show(names(nil).of(member{}).pointer("/mail/x"), false); got != "/mail/*" {
		t.Errorf("without a specification: %s", got)
	}
}

// Two parents can have a child each with the same key. An answer is about the child of this one when the request names its parent.
func TestWhoseChildAnAnswerIsAbout(t *testing.T) {
	t.Parallel()
	branch := &contract.Resource{Name: "branch", Key: []string{"name"}, Parent: "repo"}
	for name, tc := range map[string]struct {
		request string
		held    []string
		want    bool // tied, so that the other value is refused
	}{
		"its own":             {"/repos/a/branches/main", []string{"a/main", "b/main"}, true},
		"that of another":     {"/repos/b/branches/main", []string{"a/main", "b/main"}, false},
		"the only one":        {"/branches/main", []string{"a/main"}, true},
		"one with whole keys": {"/branches/main", []string{"main", "x/main"}, true},
	} {
		item, detail := parsed(t, `{"name": "main"}`).(map[string]any), parsed(t, `{"name": "main", "guarded": true}`).(map[string]any)
		held := map[string]map[string]any{}
		for _, key := range tc.held {
			held[key] = nil
		}
		other := another{op: "getBranch", root: detail, about: []string{"branch"}, request: []string{tc.request}}
		other.collect(detail, nil, false)
		r := reading{answers: &answers{others: []another{other}, held: state{"branch": held}, parent: "a", kinds: map[uintptr][]string{pointerOf(item): {"branch"}, pointerOf(detail): {"branch"}},
			resource: func(name string) *contract.Resource { return map[string]*contract.Resource{"branch": branch}[name] }}}
		if reason := r.same("", parsed(t, `[{"name": "main", "guarded": true}]`), []any{item}, nil); reason != "" || (len(r.apart) == 0) != tc.want {
			t.Errorf("%s: %q, and %d values without a tie", name, reason, len(r.apart))
		}
	}
}
