package report

import (
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// The plan can say why a plugin does not read a list to its end. That is a note then, and what it says of the rest stays.
func TestStopsEarly(t *testing.T) {
	const why = "newest first, until older than 90 days"
	more := func(e *Exchange) { e.More = true }
	page := func(e *Exchange) {
		e.Match.NextPage, e.Match.Pages = true, []codec.Page{{List: e.Match.Op, At: "2"}}
	}
	const stopped, needless = "list: a list was not read to its end, and the plan says why: " + why, "list: every list with a next page was read to its end, so stopsEarly in the plan was not needed here"
	for name, tc := range map[string]struct {
		why       string
		exchanges []Exchange
		note      string
		fails     string
	}{
		"it stops":             {why, []Exchange{exchange("list", contract.OK, more), exchange("other", contract.OK)}, stopped, ""},
		"later":                {why, []Exchange{exchange("list", contract.OK, more), exchange("list", contract.OK, more, page), exchange("other", contract.OK)}, stopped, ""},
		"the plan is silent":   {"", []Exchange{exchange("list", contract.OK, more), exchange("other", contract.OK)}, "a next page that no call asked for: list", "coverage: list, with use: read: an answer said that there is a next page"},
		"it reads all":         {why, []Exchange{exchange("list", contract.OK, more), exchange("list", contract.OK, page), exchange("other", contract.OK)}, needless, ""},
		"there was one page":   {why, []Exchange{exchange("list", contract.OK), exchange("other", contract.OK)}, "", ""},
		"another stops":        {why, []Exchange{exchange("list", contract.OK), exchange("other", contract.OK, more)}, "a next page that no call asked for: other", "coverage: other, with use: read: an answer said that there is a next page"},
		"nobody calls it":      {why, []Exchange{exchange("other", contract.OK)}, "", "coverage: list, with use: read, was never exercised"},
		"it breaks the answer": {why, []Exchange{exchange("list", contract.RequestViolation, finding(contract.ReqParamInvalid, "fail", "query/x", "enum")), exchange("list", contract.OK, more), exchange("other", contract.OK)}, stopped, "request-violation: list: "},
	} {
		w, dir := newWriter(t, func(o *Options) {
			o.Scope.Operations = []contract.ScopeOperation{{ID: "list", Spec: "rest", Use: contract.UseRead, StopsEarly: tc.why}, {ID: "other", Spec: "rest", Use: contract.UseRead}}
		})
		add(t, w, tc.exchanges...)
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		gate, err := NewGate("bar", "read")
		if err != nil {
			t.Fatal(err)
		}
		result, err := gate.Judge(dir)
		if err != nil {
			t.Fatal(err)
		}
		notes := slices.DeleteFunc(slices.Clone(result.Notes), func(n string) bool { return !strings.Contains(n, "list") && !strings.Contains(n, "next page") })
		if tc.note == "" && len(notes) > 0 || tc.note != "" && (len(notes) != 1 || !strings.HasPrefix(notes[0], tc.note)) {
			t.Errorf("%s: the notes are %q", name, notes)
		}
		if tc.fails == "" && len(result.Reasons) > 0 || tc.fails != "" && (len(result.Reasons) != 1 || !strings.HasPrefix(result.Reasons[0], tc.fails)) {
			t.Errorf("%s: the reasons are %q", name, result.Reasons)
		}
		together, err := gate.Together([]string{dir})
		if err != nil {
			t.Fatal(err)
		}
		if found := slices.ContainsFunc(together, func(one string) bool { return strings.Contains(one, "next page") }); found != strings.Contains(tc.fails, "next page") {
			t.Errorf("%s: together %q", name, together)
		}
	}
}
