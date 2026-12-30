package report

import (
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// One exchange of GraphQL can have several operations, and its status tells nothing of them: what the answer shows does.
func TestCoverageOfGraphQL(t *testing.T) {
	w, dir := newWriter(t, func(o *Options) {
		o.Scope.Operations = []contract.ScopeOperation{
			{ID: "Query.org", Spec: "graphql", Use: contract.UseRead, Fields: []string{"Org.teams", "Org.owner"}}, {ID: "Query.user", Spec: "graphql", Use: contract.UseRead},
			{ID: "a+b", Spec: "rest", Use: contract.UseRead}, // an id of OpenAPI can have a + in it
		}
	})
	shown := func(s codec.Shown) func(*Exchange) { return func(e *Exchange) { e.Shown = &s } }
	read := func() map[string]contract.OperationCoverage {
		t.Helper()
		c, err := read(dir, contract.CoverageFile, contract.ParseCoverageReport)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]contract.OperationCoverage{}
		for _, o := range c.Operations {
			out[o.Op] = o
		}
		return out
	}
	const both = "Query.org+Query.user"
	add(t, w,
		exchange(both, contract.OK, shown(codec.Shown{})), // an answer with errors, or with nothing in it
		exchange(both, contract.ResponseViolation, shown(codec.Shown{Ops: []string{"Query.org"}, Fields: []codec.ShownField{{Op: "Query.org", Field: "Org.owner"}}})),
		exchange(both, contract.OK, shown(codec.Shown{Ops: []string{"Query.org"}, Fields: []codec.ShownField{{Op: "Query.org", Field: "Org.teams"}, {Op: "Query.user", Field: "Org.owner"}}, Paged: []string{"Query.org"}})),
		exchange("a+b", contract.OK),
		exchange("", contract.UnknownOperation, func(e *Exchange) { e.Hint = "the schema has no Query.a" }),
		exchange("", contract.UnknownOperation, func(e *Exchange) { e.Hint = "the schema has no Query.b" }),
	)
	got := read()
	if o := got["Query.org"]; o.OK != 1 || o.Other != 2 || o.PagesFollowed != 1 || !slices.Equal(o.FieldsMissing, []string{"Org.owner"}) {
		t.Errorf("Query.org: %+v", o)
	}
	if o := got["Query.user"]; o.OK != 0 || o.Other != 3 || o.PagesFollowed != 0 {
		t.Errorf("Query.user: %+v", o)
	}
	if o := got["a+b"]; o.OK != 1 {
		t.Errorf("a+b: %+v", o)
	}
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
	if all := strings.Join(result.Reasons, "\n"); !strings.Contains(all, "coverage: Query.org, with use: read: no right answer had Org.owner, which the scope lists") || !strings.Contains(all, "coverage: Query.user, with use: read, was never exercised") || strings.Contains(all, "a+b") || strings.Count(all, "the schema has no Query.") != 2 {
		t.Errorf("got %q", result.Reasons)
	}
}

// An answer that says that there is more is a matter of the whole run: any call can ask for it, before or after, and also
// one that has no good answer.
func TestNextPagesThatNobodyAskedFor(t *testing.T) {
	more := func(e *Exchange) { e.More = true }
	// at is a page of the list that of names; page is one after the first, and the last.
	at := func(of, page string) func(*Exchange) {
		return func(e *Exchange) {
			e.Match.NextPage, e.Match.Pages = page != "", []codec.Page{{List: e.Match.Op, Of: of, At: page}}
		}
	}
	loose := func(of, page string) func(*Exchange) {
		return func(e *Exchange) { at(of, page)(e); e.Match.Pages[0].Loose = true }
	}
	page := at("", "9")
	lists := func(asked ...string) func(*Exchange) {
		return func(e *Exchange) {
			e.Match.NextPage, e.Match.Pages, e.Shown = true, nil, &codec.Shown{Ops: []string{e.Match.Op}}
			for _, list := range asked {
				name, of, _ := strings.Cut(list, "?")
				e.Match.Pages = append(e.Match.Pages, codec.Page{List: name, Of: of, At: "9"})
			}
		}
	}
	keepsSilent := func(e *Exchange) { e.Shown = &codec.Shown{Ops: []string{"Query.org"}, Silent: []string{"Query.org"}} }
	says := func(fields ...string) func(*Exchange) {
		return func(e *Exchange) {
			e.Shown = &codec.Shown{Ops: []string{"Query.org"}}
			for _, f := range fields {
				name, of, _ := strings.Cut(f, "?")
				e.Shown.Pages = append(e.Shown.Pages, codec.ShownPage{Op: "Query.org", Page: codec.Page{List: name, Of: of}, More: true})
			}
		}
	}
	silent := func(e *Exchange) { e.Silent = true }
	refused := func(e *Exchange) { e.Response.Status = 429 }
	gone := func(e *Exchange) { e.Verdict, e.Response, e.Error = "", nil, contract.DisconnectPlanned }
	const inner = "Query.org (Team.members)"
	unread := []string{"coverage: list, with use: read: an answer said that there is a next page, and no call of the run asked for it"}
	for name, tc := range map[string]struct {
		exchanges []Exchange
		cases     bool
		note      string // what it names, and after a ? what it says of operations for which nobody looked
		reasons   []string
	}{
		"nobody asked":             {[]Exchange{exchange("list", contract.OK, more)}, false, "list", []string{"coverage: list, with use: read: an answer said that there is a next page, and no call of the run asked for it"}},
		"the last page":            {[]Exchange{exchange("list", contract.OK)}, false, "", nil},
		"somebody asked":           {[]Exchange{exchange("list", contract.OK, more), exchange("list", contract.OK, page)}, false, "", nil},
		"asked, and not on":        {[]Exchange{exchange("list", contract.OK, more), exchange("list", contract.OK, more, page)}, false, "list", unread},
		"asked for all of three":   {[]Exchange{exchange("list", contract.OK, more), exchange("list", contract.OK, more, at("", "8")), exchange("list", contract.OK, page)}, false, "", nil},
		"three, in any order":      {[]Exchange{exchange("list", contract.OK, page), exchange("list", contract.OK, more, at("", "8")), exchange("list", contract.OK, more)}, false, "", nil},
		"asked of another path":    {[]Exchange{exchange("list", contract.OK, more, at("/a??", "")), exchange("list", contract.OK, more, at("/b??", "")), exchange("list", contract.OK, at("/a??", "2"))}, false, "list", unread},
		"asked of another filter":  {[]Exchange{exchange("list", contract.OK, more, at("/a?role=admin?", "")), exchange("list", contract.OK, more, at("/a?role=member?", "")), exchange("list", contract.OK, at("/a?role=admin?", "2"))}, false, "list", unread},
		"asked of both":            {[]Exchange{exchange("list", contract.OK, more, at("/a?role=admin?", "")), exchange("list", contract.OK, more, at("/a?role=member?", "")), exchange("list", contract.OK, at("/a?role=admin?", "2")), exchange("list", contract.OK, at("/a?role=member?", "2"))}, false, "", nil},
		"a cursor that says all":   {[]Exchange{exchange("list", contract.OK, more, at("/a?role=admin?", "")), exchange("list", contract.OK, more, loose("/a??", "2")), exchange("list", contract.OK, loose("/a??", "3"))}, false, "", nil},
		"such a one, and not on":   {[]Exchange{exchange("list", contract.OK, more, at("/a?role=admin?", "")), exchange("list", contract.OK, more, loose("/a??", "2"))}, false, "list", unread},
		"one of a list of its own": {[]Exchange{exchange("list", contract.OK, more, at("/a?role=admin?", "")), exchange("list", contract.OK, more, at("/a??", "")), exchange("list", contract.OK, loose("/a??", "2"))}, false, "list", unread},
		"one of another filter":    {[]Exchange{exchange("list", contract.OK, more, at("/a?role=admin?", "")), exchange("list", contract.OK, loose("/a?role=member?", "2"))}, false, "list", unread},
		"a page that says less":    {[]Exchange{exchange("list", contract.OK, more, at("/a?role=admin?", "")), exchange("list", contract.OK, at("/a??", "2"))}, false, "list", unread},
		"asked before":             {[]Exchange{exchange("list", contract.OK, page), exchange("list", contract.OK, more)}, false, "", nil},
		"asked, and refused":       {[]Exchange{exchange("list", contract.OK, more), exchange("list", contract.OK, page, refused)}, false, "", nil},
		"asked, and cut off":       {[]Exchange{exchange("list", contract.OK, more), exchange("list", "", page, gone)}, false, "", nil},
		"asked of another":         {[]Exchange{exchange("list", contract.OK, more), exchange("other", contract.OK, page)}, false, "list", []string{"coverage: list,"}},
		"an answer that is bad":    {[]Exchange{exchange("list", contract.ResponseViolation, more), exchange("list", contract.OK)}, false, "", nil},
		"an error":                 {[]Exchange{exchange("list", contract.OK, more, refused), exchange("list", contract.OK)}, false, "", nil},
		"a conformance suite":      {[]Exchange{exchange("list", contract.OK, more)}, true, "", nil},
		"a list in a list":         {[]Exchange{exchange("Query.org", contract.OK, says("Query.org", "Team.members")), exchange("Query.org", contract.OK, lists("Query.org"))}, false, inner, []string{"coverage: Query.org, with use: read: an answer said that there is a next page of Team.members, and no call"}},
		"asked of an inner list":   {[]Exchange{exchange("Query.org", contract.OK, says("Query.org")), exchange("Query.org", contract.OK, lists("Team.members"))}, false, "Query.org", []string{"coverage: Query.org,"}},
		"an inner one, filtered":   {[]Exchange{exchange("Query.org", contract.OK, says("Team.members?a", "Team.members?b")), exchange("Query.org", contract.OK, lists("Team.members?a"))}, false, inner, []string{"coverage: Query.org, with use: read: an answer said that there is a next page of Team.members, and no call"}},
		"asked by another query":   {[]Exchange{exchange("Query.org", contract.OK, says("Team.members")), exchange("Query.user", contract.OK, lists("Team.members"))}, false, "", nil},
		"nobody tells":             {[]Exchange{exchange("list", contract.OK, silent), exchange("Query.org", contract.OK, keepsSilent)}, false, "?list, Query.org", nil},
		"one answer tells":         {[]Exchange{exchange("list", contract.OK, silent), exchange("list", contract.OK)}, false, "", nil},
		"one of GraphQL tells":     {[]Exchange{exchange("Query.org", contract.OK, says()), exchange("Query.org", contract.OK, keepsSilent)}, false, "", nil},
		"asked all the same":       {[]Exchange{exchange("list", contract.OK, silent), exchange("list", contract.OK, silent, page)}, false, "", nil},
		"asked for one of two": {[]Exchange{exchange("Query.org", contract.OK, keepsSilent), exchange("Query.org", contract.OK, keepsSilent, func(e *Exchange) {
			e.Match.NextPage, e.Match.Pages = true, []codec.Page{{List: "Team.members", At: "9"}}
		})}, false, "", nil},
		"asked by two at once":    {[]Exchange{exchange("Query.org", contract.OK, keepsSilent), exchange("Query.org+Query.user", contract.OK, lists("Team.members"))}, false, "", nil},
		"an error that is silent": {[]Exchange{exchange("list", contract.OK, silent, refused), exchange("other", contract.OK)}, false, "", nil},
		"a silent suite":          {[]Exchange{exchange("list", contract.OK, silent)}, true, "", nil},
		"two of them":             {[]Exchange{exchange("Query.org", contract.OK, says("Team.members")), exchange("list", contract.OK, more)}, false, "list, " + inner, []string{"coverage: list,", "coverage: Query.org,"}},
	} {
		w, dir := newWriter(t, func(o *Options) {
			o.Cases = tc.cases
			o.Scope.Operations = nil
			for _, id := range []string{"list", "other", "Query.org", "Query.user"} {
				o.Scope.Operations = append(o.Scope.Operations, contract.ScopeOperation{ID: id, Spec: "rest", Use: contract.UseRead})
			}
		})
		add(t, w, tc.exchanges...)
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		for _, coverage := range []string{"none", "read", "all"} {
			gate, err := NewGate("none", coverage)
			if err != nil {
				t.Fatal(err)
			}
			result, err := gate.Judge(dir)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			note := ""
			for _, one := range result.Notes {
				if after, is := strings.CutPrefix(one, "a next page that no call asked for: "); is {
					names, rest, _ := strings.Cut(after, ". An answer said that there is more, so the client goes on with a part of the list, unless that is all it wants")
					note += names
					hint := map[string]string{"none": ". For harness run and harness report gate, --coverage read makes this a failure"} // or it is one already
					if rest != hint[coverage] {
						t.Errorf("%s, with --coverage %s: the note ends with %q", name, coverage, rest)
					}
				}
			}
			for _, one := range result.Notes {
				if after, is := strings.CutPrefix(one, "nobody looked for a next page: "); is {
					names, _, _ := strings.Cut(after, ". No call asked for one, and no answer said")
					note += "?" + names
				}
			}
			reasons := slices.DeleteFunc(slices.Clone(result.Reasons), func(r string) bool { return strings.Contains(r, "never exercised") })
			want := tc.reasons
			if coverage == "none" {
				want = nil
			}
			if note != tc.note || !slices.EqualFunc(reasons, want, strings.HasPrefix) {
				t.Errorf("%s, with --coverage %s: the note names %q, and the reasons are %q", name, coverage, note, reasons)
			}
		}
	}
}

// A fault is told as its author wrote it, and one that has the shape of a credential is not.
func TestTheNoteOnAFaultThatNeverHit(t *testing.T) {
	w, dir := newWriter(t)
	token := "ghp_" + strings.Repeat("a1B2", 9)
	if err := w.NeverHit([]contract.Fault{{Kind: "disconnect", Op: "*", After: 1}, {Kind: "status", Op: "list", Status: 403, Where: map[string]any{"b": "x\ny", "a": json.Number("100"), "c": token, "d": ""}}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	gate, err := NewGate("bar", "none")
	if err != nil {
		t.Fatal(err)
	}
	result, err := gate.Judge(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"a fault that never hit: disconnect for *, after 1 call", `a fault that never hit: status 403 for list, where a is 100, b is "x\ny", c is ` + Mask(token) + ` and d is ""`}
	if len(result.Reasons) > 0 || !slices.Equal(result.Notes, want) || strings.Contains(result.Notes[1], token) {
		t.Errorf("got %q and %q, want %q", result.Reasons, result.Notes, want)
	}
	if data, err := os.ReadFile(filepath.Join(dir, contract.CoverageFile)); err != nil || strings.Contains(string(data), token) {
		t.Errorf("%v, %s", err, data)
	}
}

// The note names the flag that finds the list: read leaves out one that only seeds.
func TestTheNoteOnANextPageNamesTheFlag(t *testing.T) {
	list := func(op string, use contract.Use) contract.OperationCoverage {
		return contract.OperationCoverage{Op: op, Use: use, NextUnasked: []string{op}}
	}
	for want, tc := range map[string]struct {
		lists []contract.OperationCoverage
		held  []contract.Use
	}{
		"--coverage read makes this a failure": {[]contract.OperationCoverage{list("a", contract.UseSeed), list("b", contract.UseRead)}, nil},
		"--coverage all makes this a failure":  {[]contract.OperationCoverage{list("a", contract.UseSeed), list("b", contract.UseRead)}, []contract.Use{contract.UseRead}},
		"unless that is all it wants":          {[]contract.OperationCoverage{list("a", contract.UseSeed), list("b", contract.UseRead)}, contract.Uses()},
	} {
		if got := unasked(&contract.CoverageReport{Operations: tc.lists}, tc.held); len(got) != 1 || !strings.HasSuffix(got[0], want) {
			t.Errorf("held to %v: got %q, want %q at its end", tc.held, got, want)
		}
	}
}

// Of a GraphQL operation only what the plan reads is told, because an answer has no more than its query asks for.
func TestWhatThePlanReadsOfGraphQL(t *testing.T) {
	w, dir := newWriter(t, func(o *Options) {
		o.Scope.Operations = []contract.ScopeOperation{{ID: "Query.org", Spec: "graphql", Use: contract.UseRead}, {ID: "Query.user", Spec: "graphql", Use: contract.UseRead}, {ID: "Query.none", Spec: "graphql", Use: contract.UseRead}}
		o.Reads = map[string][]string{"Query.org": {"/plan", "/teams/nodes/mfa", "/login"}, "Query.user": {"/login"}, "Query.none": {"/x"}}
	})
	has := func(places ...codec.ShownField) func(*Exchange) {
		return func(e *Exchange) { e.Shown = &codec.Shown{Ops: []string{"Query.org", "Query.user"}, Has: places} }
	}
	add(t, w,
		exchange("Query.org+Query.user", contract.OK, has(codec.ShownField{Op: "Query.org", Field: "/teams"}, codec.ShownField{Op: "Query.user", Field: "/plan"}, codec.ShownField{Op: "Query.user", Field: "/login"})),
		exchange("Query.org+Query.user", contract.OK, has(codec.ShownField{Op: "Query.org", Field: "/login"})),
		exchange("Query.none", contract.OK)) // of which nobody says what it shows
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	gate, err := NewGate("bar", "none")
	if err != nil {
		t.Fatal(err)
	}
	result, err := gate.Judge(dir)
	want := []string{"Query.org: the plan reads /plan, /teams/nodes/mfa, and no answer had it", "Query.none: the plan reads /x, and no answer had it",
		"an answer of GraphQL has only what the query asks for: no query asked for what the plan reads there, or it was null in every answer"}
	if err != nil || len(result.Reasons) > 0 || !slices.Equal(result.Notes, want) {
		t.Errorf("got %+v, %v", result, err)
	}
}

// A client that ends with nothing but errors, which GraphQL gives with the status 200, does not pass without a word.
func TestAnswersWithErrors(t *testing.T) {
	shown := func(ops ...string) *codec.Shown { return &codec.Shown{Ops: ops} }
	errs := &codec.Shown{Errors: 2}
	const last = "errors: the last answer of Query.org had 2 errors with the status 200 (record 2)"
	for name, tc := range map[string]struct {
		op      string
		answers []*codec.Shown
		change  func(*Exchange) // the last one
		failOn  string
		refused string
		fails   string
		note    string
	}{
		"right":                         {answers: []*codec.Shown{shown("Query.org"), shown("Query.org")}},
		"errors in the end":             {answers: []*codec.Shown{shown("Query.org"), errs}, fails: last, note: "Query.org: 1 of 2 answers"},
		"errors, and then an answer":    {answers: []*codec.Shown{errs, shown("Query.org")}, note: "Query.org: 1 of 2 answers"},
		"nothing but errors":            {answers: []*codec.Shown{errs, errs}, fails: last, note: "Query.org: 2 of 2 answers"},
		"a null":                        {answers: []*codec.Shown{shown("Query.org"), shown()}, note: "Query.org: 1 of 2 answers"},
		"with another operation":        {op: "Query.org+Query.user", answers: []*codec.Shown{shown("Query.org"), errs}, fails: last, note: "Query.org: 1 of 2 answers"},
		"errors that a fault asked for": {answers: []*codec.Shown{shown("Query.org"), errs}, change: func(e *Exchange) { e.Response.Header.Set(contract.FaultHeader, "query-error") }, note: "Query.org: 1 of 2 answers"},
		"a test that is about them":     {answers: []*codec.Shown{shown("Query.org"), errs}, refused: "Query.org", note: "Query.org: 1 of 2 answers"},
		"nothing fails":                 {answers: []*codec.Shown{shown("Query.org"), errs}, failOn: "none", note: "Query.org: 1 of 2 answers"},
		"a 401 in the end, of two": {op: "Query.org+Query.user", answers: []*codec.Shown{shown("Query.org", "Query.user"), shown()}, change: func(e *Exchange) { e.Response.Status = 401 },
			fails: "credential: the last call of Query.org was refused (status 401, record 2)", note: ""},
	} {
		w, _ := newWriter(t, func(o *Options) {
			o.Scope.Operations = []contract.ScopeOperation{{ID: "Query.org", Spec: "graphql", Use: contract.UseRead}, {ID: "Query.user", Spec: "graphql", Use: contract.UseRead}}
		})
		for i, one := range tc.answers {
			add(t, w, exchange(cmp.Or(tc.op, "Query.org"), contract.OK, func(e *Exchange) {
				e.Shown = one
				if i == len(tc.answers)-1 && tc.change != nil {
					tc.change(e)
				}
			}))
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		gate, err := NewGate(cmp.Or(tc.failOn, "bar"), "none")
		if err != nil {
			t.Fatal(err)
		}
		gate.ExpectRefused(tc.refused)
		got, err := gate.Judge(w.dir)
		if err != nil {
			t.Fatal(name, err)
		}
		if all := strings.Join(got.Reasons, "\n"); (all == "") != (tc.fails == "") || !strings.HasPrefix(all, tc.fails) {
			t.Errorf("%s: the gate says %q", name, all)
		}
		if all := strings.Join(got.Notes, "\n"); !strings.HasPrefix(all, tc.note) || (all == "") != (tc.note == "") {
			t.Errorf("%s: the notes are %q", name, all)
		}
	}
}

// An operation can stand alone in one document and beside another in the next: the last of all counts.
func TestTheLastAnswerOfAnOperation(t *testing.T) {
	coverage := &contract.CoverageReport{Operations: []contract.OperationCoverage{{Op: "Query.a"}, {Op: "Query.b"}, {Op: "a+b"}}}
	found := &tally{last: map[string]*contract.Record{"Query.a": {Seq: 2}, "Query.a+Query.b": {Seq: 5}, "Query.b": {Seq: 9}, "a+b": {Seq: 1}}}
	for range 20 { // a map has no order
		if a, b, c := found.lastOf("Query.a", coverage), found.lastOf("Query.b", coverage), found.lastOf("a+b", coverage); a.Seq != 5 || b.Seq != 9 || c.Seq != 1 {
			t.Fatalf("got %d, %d and %d", a.Seq, b.Seq, c.Seq)
		}
	}
	if found.lastOf("Query.c", coverage) != nil {
		t.Error("an operation that nobody called has a last answer")
	}
}

// A client can have thousands of lists, and what is unread is counted at each call.
func TestManyLists(t *testing.T) {
	s := newLists()
	const n = 20000
	start := time.Now()
	for i := range n {
		of := fmt.Sprint(i)
		s.turn("a", codec.Page{List: "a", Of: of}, nil, true, true, []string{"c" + of})
		if got := s.unasked("a"); !slices.Equal(got, []string{"a"}) {
			t.Fatalf("%d: %v", i, got)
		}
		s.turn("a", codec.Page{List: "a", Of: "other", At: "2"}, []string{"c" + of}, true, false, nil)
		if got := s.unasked("a"); got != nil {
			t.Fatalf("%d, read: %v", i, got)
		}
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("%d lists take %v", n, took)
	}
}
