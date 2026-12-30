package report

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// judge ends a run and judges it.
func judge(t *testing.T, w *Writer, failOn, coverage string) *Result {
	t.Helper()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	g, err := NewGate(failOn, coverage)
	if err != nil {
		t.Fatal(err)
	}
	r, err := g.Judge(w.dir)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestTokensOfARun(t *testing.T) {
	coverage := &contract.CoverageReport{Operations: []contract.OperationCoverage{{Op: "get"}, {Op: "token", Use: contract.UseAuth}}}
	for name, tc := range map[string]struct {
		lives []int // of the tokens; -1 is one that was refused
		want  string
	}{
		"one":                {[]int{60}, ""},
		"one, and a refusal": {[]int{-1, 60}, ""},
		"two":                {[]int{60, 60}, "token: 2 tokens for 1 calls, and each was good for 60 s."},
		"of two kinds":       {[]int{60, 1, 60}, "token: 3 tokens for 1 calls, and they were good for 1 s to 60 s."},
		"nobody says it":     {[]int{0, 0}, "token: 2 tokens for 1 calls."},
	} {
		found := &tally{tokens: map[string]tokens{}, operations: map[string]int{}, good: map[string]int{}, last: map[string]*contract.Record{}}
		found.add(&contract.Record{Op: "get", Verdict: contract.OK, Response: &contract.RecordedResponse{Status: 200}})
		found.operations[""] = 1 // an unknown one is no call of the plan
		for _, life := range tc.lives {
			r := &contract.Record{Op: "token", Verdict: contract.OK, Response: &contract.RecordedResponse{Status: 200}, GoodFor: life}
			if life < 0 {
				r.GoodFor, r.Response.Status = 0, 401
			}
			found.add(r)
		}
		if got := strings.Join(found.tokenNotes(coverage), "|"); (got == "") != (tc.want == "") || !strings.HasPrefix(got, tc.want) {
			t.Errorf("%s: got %q", name, got)
		}
	}
}

func TestGate(t *testing.T) {
	clean := []Exchange{exchange("orgs/get", contract.OK), exchange("orgs/list-members", contract.OK), exchange("teams/list", contract.OK)}
	with := func(more ...Exchange) []Exchange { return append(slices.Clone(clean), more...) }
	invalid := exchange("orgs/get", contract.RequestViolation, finding(contract.ReqParamInvalid, "fail", "query/a", "enum"))
	recorded := exchange("orgs/get", contract.OK, finding(contract.ResPagination, "record", "header/link", "next"))
	foreign := exchange("orgs/get", contract.RequestViolation, finding(contract.ReqForeignCredential, "fail", "header/authorization", "x"))
	refused := exchange("teams/list", contract.OK, func(e *Exchange) { e.Response.Status = 400 })
	for _, tc := range []struct {
		name             string
		run              []Exchange
		escape           bool
		failOn, coverage string
		want             []string // the start of each reason
	}{
		{"clean", clean, false, "bar", "none", nil},
		{"clean, with what the plugin reads", clean, false, "bar", "read", nil},
		{"the exchange and the write are missing", clean, false, "bar", "all", []string{"coverage: tokens/create, with use: auth", "coverage: orgs/update, with use: seed"}},
		{"everything exercised", with(exchange("tokens/create", contract.OK), exchange("orgs/update", contract.OK)), false, "bar", "all", nil},
		{"only errors, though the vendor's own", append(clean[:2:2], refused, exchange("teams/list", contract.OK, func(e *Exchange) { e.Response = nil })), false, "bar", "read", []string{"coverage: teams/list, with use: read"}},
		{"a read is missing", clean[:2], false, "bar", "read", []string{"coverage: teams/list, with use: read"}},
		{"the same, shown only", clean[:2], false, "bar", "none", nil},
		{"unknown", with(exchange("", contract.UnknownOperation)), false, "bar", "none", []string{"unknown-operation: GET api.github.com/, once"}},
		{"unscoped", with(exchange("orgs/hooks", contract.UnscopedOperation)), false, "bar", "none", []string{"unscoped-operation: orgs/hooks, once"}},
		{"no handler", with(exchange("teams/list", contract.NotImplemented)), false, "bar", "none", []string{"not-implemented: teams/list, once"}},
		{"a violation", with(invalid, invalid), false, "bar", "none", []string{"request-violation: orgs/get: req.param-invalid at query/a: enum, 2 times, first in record 4"}},
		{"a violation, recorded only", with(invalid), false, "none", "none", nil},
		{"a violation, by its kind", with(invalid), false, "req.param-invalid", "none", []string{"request-violation: orgs/get"}},
		{"a violation, by its verdict", with(invalid), false, "unknown-operation, request-violation", "none", []string{"request-violation: orgs/get"}},
		{"a violation that the list leaves out", with(invalid), false, "response-violation,req.auth-shape", "none", nil},
		{"what the bar records", with(recorded), false, "bar", "none", nil},
		{"what the bar records, asked for", with(recorded), false, "res.pagination", "none", []string{"response-violation: orgs/get: res.pagination"}},
		{"a foreign credential", with(foreign), false, "none", "none", []string{"request-violation: orgs/get: req.foreign-credential"}},
		{"a call that no operation has", with(exchange("", contract.UnknownOperation, finding(contract.ReqForeignCredential, "fail", "query/z", "x"))), false, "none", "none", []string{"request-violation: a call that no operation has: req.foreign-credential at query/z"}},
		{"a foreign credential under a list", with(foreign), false, "unknown-operation", "none", []string{"request-violation: orgs/get: req.foreign-credential"}},
		{"an escape", clean, true, "none", "none", []string{"run.escape: api.github.com:443, once"}},
	} {
		for level := range levelNames { // the gate is the same at every one
			w, _ := newWriter(t, at(level))
			add(t, w, tc.run...)
			if tc.escape {
				if err := w.Escape("CONNECT", "api.github.com:443", start, false); err != nil {
					t.Fatal(err)
				}
			}
			got := judge(t, w, tc.failOn, tc.coverage)
			escapes := 0
			if tc.escape {
				escapes = 1
			}
			if want := fmt.Sprintf("%d exchanges, and %d connections that missed the endpoint", len(tc.run), escapes); got.Summary != want {
				t.Errorf("%s: %s, want %s", tc.name, got.Summary, want)
			}
			if len(got.NotJudged) != 0 || !slices.EqualFunc(got.Reasons, tc.want, strings.HasPrefix) {
				t.Errorf("%s, %s: got %q %q, want %q", tc.name, level, got.Reasons, got.NotJudged, tc.want)
			}
		}
	}
}

// A program that reads a result gets each reason by its parts too.
func TestCausesOfAGate(t *testing.T) {
	w, _ := newWriter(t)
	add(t, w, exchange("orgs/get", contract.RequestViolation, finding(contract.ReqParamInvalid, "fail", "query/a", "enum")), exchange("teams/list", contract.NotImplemented),
		exchange("orgs/list-members", contract.OK, func(e *Exchange) { e.Response.Status = 401 }))
	if err := w.Escape("CONNECT", "api.github.com:443", start, false); err != nil {
		t.Fatal(err)
	}
	got := judge(t, w, "bar", "read")
	var parts []string
	for i, c := range got.Causes {
		parts = append(parts, fmt.Sprintf("%s %s %s %s %s %d", c.Word, c.Op, c.Verdict, c.Kind, c.Host, c.Seq))
		if c.Text != got.Reasons[i] {
			t.Errorf("the cause %q stands beside the reason %q", c.Text, got.Reasons[i])
		}
	}
	want := []string{"verdict teams/list not-implemented   2", "verdict orgs/get request-violation req.param-invalid  1", "escape    api.github.com:443 0", "token orgs/list-members    3",
		"not-exercised orgs/get    0", "not-exercised orgs/list-members    0", "not-exercised teams/list    0"}
	if len(got.Causes) != len(got.Reasons) || !slices.Equal(parts, want) {
		t.Errorf("got  %q\nwant %q", parts, want)
	}
}

func TestAnExchangeWithoutAVerdict(t *testing.T) {
	w, _ := newWriter(t)
	lost := func(e *Exchange) { e.Response, e.Error = nil, "emulator-unreachable" }
	add(t, w, exchange("orgs/get", "", lost), exchange("orgs/get", "", lost))
	if got := judge(t, w, "none", "none"); !slices.Equal(got.NotJudged, []string{"emulator-unreachable, 2 times"}) {
		t.Errorf("got %+v", got)
	}
}

// An exchange without an answer that is no fault does not keep a run from passing, exercises nothing, and hides
// no violation of the client.
func TestAnExchangeThatEndedRightly(t *testing.T) {
	violation := finding(contract.ReqParamInvalid, "fail", "query/a", "enum")
	for _, word := range []string{contract.ClientGone, contract.DisconnectPlanned} {
		ended := func(e *Exchange) { e.Response, e.Error = nil, word }
		for _, tc := range []struct {
			failOn, coverage string
			changes          []func(*Exchange)
			want             int
		}{
			{"bar", "none", nil, 0},
			{"bar", "read", nil, 3}, // the operation is not exercised
			{"bar", "none", []func(*Exchange){violation}, 1},
		} {
			w, _ := newWriter(t)
			add(t, w, exchange("orgs/get", "", append(tc.changes, ended)...))
			got := judge(t, w, tc.failOn, tc.coverage)
			if len(got.NotJudged) != 0 || len(got.Reasons) != tc.want {
				t.Errorf("%s, %+v: got %+v", word, tc, got)
			}
			if said := strings.Contains(got.Summary, "1 of the exchanges ended as client-gone"); said != (word == contract.ClientGone) {
				t.Errorf("%s: %s", word, got.Summary)
			}
		}
	}
}

// A test case that breaks the specification on purpose does not fail the run, and nothing else gets by.
func TestPlannedFindings(t *testing.T) {
	o := options()
	o.Cases = true
	o.Planned = func(r *contract.Record, f contract.Finding) bool {
		return r.Case == "a" && f.Kind == contract.ReqParamInvalid
	}
	inCase := func(id string) func(*Exchange) { return func(e *Exchange) { e.Case = id } }
	planned, other := finding(contract.ReqParamInvalid, "fail", "query/a", "enum"), finding(contract.ReqBodyInvalid, "fail", "body", "type")
	for want, changes := range map[string][]func(*Exchange){
		"": {inCase("a"), planned}, "req.body-invalid": {inCase("a"), planned, other}, "req.param-invalid": {inCase("b"), planned},
	} {
		w, err := New(filepath.Join(t.TempDir(), "out"), o)
		if err != nil {
			t.Fatal(err)
		}
		add(t, w, exchange("orgs/get", contract.RequestViolation, changes...))
		got := judge(t, w, "bar", "none").Reasons
		if (len(got) == 1) != (want != "") || want != "" && !strings.Contains(got[0], want) {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestNewGateRefuses(t *testing.T) {
	for want, args := range map[string][2]string{
		`"ok" is no verdict`:         {"ok", "none"},
		`"" is no verdict`:           {"", "none"},
		`"everything" is no verdict`: {"unknown-operation,everything", "none"},
		`"bar" is no verdict`:        {"bar,unknown-operation", "none"},
		`"some" is no coverage`:      {"bar", "some"},
	} {
		if _, err := NewGate(args[0], args[1]); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v: got %v, want %q", args, err, want)
		}
	}
}

// A report that is missing or damaged must not read as a clean run.
func TestJudgeRefusesADamagedRun(t *testing.T) {
	g, err := NewGate("bar", "none")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{contract.TranscriptFile, contract.GapReportFile, contract.ViolationsFile, contract.CoverageFile, contract.StateFile} {
		for _, damage := range []string{"", "{}\n", "\x00", "{\"complete\": true}\n"} {
			w, dir := newWriter(t)
			add(t, w, exchange("orgs/get", contract.OK))
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(dir, name)
			if damage == "" {
				err = os.Remove(file)
			} else {
				err = os.WriteFile(file, []byte(damage), 0o644)
			}
			if err != nil {
				t.Fatal(err)
			}
			if r, err := g.Judge(dir); err == nil {
				t.Errorf("%s with %q gives %+v", name, damage, r)
			}
		}
	}
}

// A folder can have the files of two runs, and a run can be killed between two writes. Neither is clean.
func TestJudgeRefusesReportsOfTwoRuns(t *testing.T) {
	g, err := NewGate("none", "none")
	if err != nil {
		t.Fatal(err)
	}
	ended := func(run func(w *Writer)) string {
		t.Helper()
		w, dir := newWriter(t)
		run(w)
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	escape := func(w *Writer) {
		if err := w.Escape("CONNECT", "example.com:443", start, true); err != nil {
			t.Fatal(err)
		}
	}
	missed := func(w *Writer) { // a mapped host, which is in no other report
		add(t, w, exchange("orgs/get", contract.OK))
		if err := w.Escape("CONNECT", "api.github.com:443", start, false); err != nil {
			t.Fatal(err)
		}
	}
	runs := map[string]func(w *Writer){
		"missed":         missed,
		"nothing":        func(*Writer) {},
		"clean":          func(w *Writer) { add(t, w, exchange("orgs/get", contract.OK)) },
		"clean, another": func(w *Writer) { add(t, w, exchange("teams/list", contract.OK)) },
		"a violation": func(w *Writer) {
			add(t, w, exchange("orgs/get", contract.RequestViolation, finding(contract.ReqParamInvalid, "fail", "query/a", "enum")))
		},
		"a foreign token": func(w *Writer) {
			add(t, w, exchange("orgs/get", contract.RequestViolation, finding(contract.ReqForeignCredential, "fail", "x", "x")))
		},
		"a gap":              func(w *Writer) { add(t, w, exchange("orgs/get", contract.NotImplemented)) },
		"an unknown call":    func(w *Writer) { add(t, w, exchange("", contract.UnknownOperation)) },
		"an escape":          func(w *Writer) { add(t, w, exchange("orgs/get", contract.OK)); escape(w) },
		"escape and unknown": func(w *Writer) { add(t, w, exchange("", contract.UnknownOperation)); escape(w) },
		"everything":         func(w *Writer) { mixedRun(t, w) },
	}
	for name, run := range runs {
		if _, err := g.Judge(ended(run)); err != nil {
			t.Errorf("%s, as it was written: %v", name, err)
		}
	}
	// Each report but the transcript is taken from another run, one at a time.
	for name, tc := range map[string]struct{ run, other, file string }{
		"a violation that is not reported": {"a violation", "clean", contract.ViolationsFile}, "a foreign token that is not": {"a foreign token", "clean", contract.ViolationsFile},
		"a gap that is not": {"a gap", "clean", contract.GapReportFile}, "an unknown call that is not": {"an unknown call", "clean", contract.GapReportFile},
		"a gap that was not": {"clean", "a gap", contract.GapReportFile}, "an escape that is not": {"an escape", "clean", contract.ViolationsFile},
		"coverage of another run": {"clean", "clean, another", contract.CoverageFile}, "the state of another run": {"everything", "clean", contract.StateFile},
		"an escape of a mapped host that is not": {"missed", "clean", contract.ViolationsFile}, "a state that knows of none": {"missed", "clean", contract.StateFile},
		"a transcript that was cut": {"clean", "nothing", contract.TranscriptFile},
	} {
		dir, other := ended(runs[tc.run]), ended(runs[tc.other])
		data, err := os.ReadFile(filepath.Join(other, tc.file))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, tc.file), data, 0o644); err != nil {
			t.Fatal(err)
		}
		if r, err := g.Judge(dir); err == nil || !strings.Contains(err.Error(), "the reports are not of one run") {
			t.Errorf("%s: got %+v, %v", name, r, err)
		}
	}
}

func TestARunThatDidNotEnd(t *testing.T) {
	g, err := NewGate("none", "none")
	if err != nil {
		t.Fatal(err)
	}
	w, dir := newWriter(t)
	add(t, w, exchange("orgs/get", contract.OK))
	if r, err := g.Judge(dir); err != nil || len(r.NotJudged) != 1 || !strings.Contains(r.NotJudged[0], "are not complete") {
		t.Errorf("got %+v, %v", r, err)
	}
}

func TestJudgeWantsAVerdictOrAnError(t *testing.T) {
	g, err := NewGate("none", "none")
	if err != nil {
		t.Fatal(err)
	}
	for name, changes := range map[string][2]string{"both": {`"error":""`, `"error":"emulator-timeout"`}, "none": {`"verdict":"ok"`, `"verdict":""`}} {
		w, dir := newWriter(t)
		add(t, w, exchange("orgs/get", contract.OK))
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(dir, contract.TranscriptFile)
		data, err := os.ReadFile(file)
		if err != nil || !strings.Contains(string(data), changes[0]) {
			t.Fatalf("%v, %s", err, data)
		}
		if err := os.WriteFile(file, []byte(strings.Replace(string(data), changes[0], changes[1], 1)), 0o644); err != nil {
			t.Fatal(err)
		}
		if r, err := g.Judge(dir); err == nil || !strings.Contains(err.Error(), "record 1: must have a verdict or an error") {
			t.Errorf("%s: got %+v, %v", name, r, err)
		}
	}
}

// A policy decides by the fields that the plan reads, so they stand before all others.
func TestTheFieldsOfThePlanStandFirst(t *testing.T) {
	got := unanswered(&contract.CoverageReport{Operations: []contract.OperationCoverage{
		{Op: "a", OK: 1, Unanswered: []string{"/x"}}, {Op: "b", OK: 1, Unanswered: []string{"/y", "/z"}, Read: []string{"/y"}},
	}})
	if want := []string{"b: the plan reads /y, and no answer had it", "a: declared, and in no answer: /x", "b: declared, and in no answer: /z"}; len(got) != 4 || !slices.Equal(got[:3], want) {
		t.Errorf("got %q", got)
	}
}

func TestRecords(t *testing.T) {
	w, dir := newWriter(t)
	add(t, w, exchange("orgs/get", contract.OK), exchange("teams/list", contract.OK))
	records, err := Records(dir)
	if err != nil || len(records) != 2 || records[1].Op != "teams/list" || records[1].Seq != 2 {
		t.Errorf("got %+v, %v", records, err)
	}
	if _, err := Records(t.TempDir()); err == nil {
		t.Error("a folder without a run has records")
	}
}

// A field that no answer had is named. One answer that has it is enough, and an error has nothing to say.
func TestFieldsInNoAnswer(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	o := options()
	o.Reads = map[string][]string{"orgs/get": {"/b", "/c/d", "/e/f", "/a"}}
	w, err := New(dir, o)
	if err != nil {
		t.Fatal(err)
	}
	many := make([]string, 30)
	for i := range many {
		many[i] = fmt.Sprintf("/z%02d", i)
	}
	add(t, w, exchange("orgs/get", contract.OK, func(e *Exchange) { e.Has, e.Lacks = []string{"/a"}, append([]string{"/b", "/c", "/e/*"}, many...) }))
	add(t, w, exchange("orgs/get", contract.OK, func(e *Exchange) { e.Has, e.Lacks = []string{"/z00"}, []string{"/a"} }))
	add(t, w, exchange("orgs/get", contract.OK, func(e *Exchange) { e.Response.Status, e.Has = 404, []string{"/b"} }))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	gate, err := NewGate("bar", "none")
	if err != nil {
		t.Fatal(err)
	}
	result, err := gate.Judge(dir)
	if err != nil || len(result.Reasons) > 0 || len(result.NotJudged) > 0 || len(result.Notes) != 3 {
		t.Fatalf("%+v, %v", result, err)
	}
	if want := "orgs/get: declared, and in no answer: /c, /e/*, /z01"; result.Notes[0] != "orgs/get: the plan reads /b, /c/d, /e/f, and no answer had it" || !strings.HasPrefix(result.Notes[1], want) || !strings.HasSuffix(result.Notes[1], "/z18 and 11 more in coverage.json") {
		t.Errorf("got %q", result.Notes)
	}
	coverage, err := read(dir, contract.CoverageFile, contract.ParseCoverageReport)
	if err != nil || len(coverage.Operations[0].Unanswered) != 32 {
		t.Errorf("the file has %+v, %v", coverage, err)
	}
	if got := unanswered(&contract.CoverageReport{Operations: []contract.OperationCoverage{{Op: "a", OK: 1}, {Op: "b", Unanswered: []string{"/a"}}}}); got != nil {
		t.Errorf("got %q", got)
	}
}

// A client that has no good token at the end shows nothing, whatever it did before.
func TestAClientWithoutAToken(t *testing.T) {
	status := func(code int) func(*Exchange) { return func(e *Exchange) { e.Response.Status = code } }
	fault := func(e *Exchange) { e.Response.Header.Set(contract.FaultHeader, "status") }
	gone := func(e *Exchange) { e.Response, e.Error, e.Verdict = nil, contract.ClientGone, "" }
	inCase := func(e *Exchange) { e.Case = "tokens/create/error/401" }
	token := func(changes ...func(*Exchange)) Exchange {
		return exchange("tokens/create", contract.OK, changes...)
	}
	call := func(changes ...func(*Exchange)) Exchange { return exchange("orgs/get", contract.OK, changes...) }
	for name, tc := range map[string]struct {
		exchanges []Exchange
		want      string // empty: the run passes
	}{
		"a token and a call":                {[]Exchange{token(), call()}, ""},
		"no call at all":                    {nil, ""},
		"refused":                           {[]Exchange{token(status(401))}, "token: the last call of tokens/create was refused (status 401, record 1)"},
		"refused after a good one":          {[]Exchange{token(), call(), token(status(400))}, "token: the last call of tokens/create was refused (status 400, record 3)"},
		"refused, and then a good one":      {[]Exchange{token(status(401)), token(), call()}, ""},
		"the emulator was slow":             {[]Exchange{token(gone)}, "token: the last call of tokens/create had no answer (client-gone, record 1)"},
		"not sent on":                       {[]Exchange{token(func(e *Exchange) { e.Verdict, e.Response = contract.RequestViolation, nil })}, "token: the last call of tokens/create was refused (request-violation, record 1)"},
		"a fault":                           {[]Exchange{token(status(503), fault)}, "token: the last call of tokens/create was refused (status 503, record 1)"},
		"a token that has run out":          {[]Exchange{token(), call(), call(status(401))}, "token: the last call of orgs/get was refused (status 401, record 3)"},
		"one that has run out, and another": {[]Exchange{token(), call(status(401)), token(), call()}, ""},
		"a 401 that somebody asked for":     {[]Exchange{token(), call(status(401), fault)}, ""},
		"another error":                     {[]Exchange{token(), call(status(404))}, ""},
		"a case of the suite":               {[]Exchange{token(status(401), inCase)}, ""},
	} {
		for level := range levelNames {
			w, _ := newWriter(t, at(level))
			add(t, w, tc.exchanges...)
			got := judge(t, w, "bar", "none")
			if tc.want == "" && len(got.Reasons) != 0 || tc.want != "" && (len(got.Reasons) != 1 || !strings.HasPrefix(got.Reasons[0], tc.want)) || len(got.NotJudged) != 0 {
				t.Errorf("%s: got %+v, want %q", name, got, tc.want)
			}
			w, _ = newWriter(t, at(level))
			add(t, w, tc.exchanges...)
			if got := judge(t, w, "none", "none"); len(got.Reasons) != 0 {
				t.Errorf("%s, with --fail-on none: %q", name, got.Reasons)
			}
		}
	}
	// Any client can set the header of a case.
	w, _ := newWriter(t)
	add(t, w, token(status(401), inCase))
	if got := judge(t, w, "bar", "none"); len(got.Reasons) != 1 {
		t.Errorf("a client that says it is a case: %q", got.Reasons)
	}
	// The same holds where nobody gives a token: two keys can be the wrong way round, and each is one of the emulator's.
	o := options()
	o.Scope.Operations = o.Scope.Operations[:1]
	var err error
	w, err = New(filepath.Join(t.TempDir(), "out"), o)
	if err != nil {
		t.Fatal(err)
	}
	add(t, w, call(), call(status(401)))
	if got := judge(t, w, "bar", "none"); len(got.Reasons) != 1 || !strings.HasPrefix(got.Reasons[0], "credential: the last call of orgs/get was refused (status 401, record 2): the client had no good credential") {
		t.Errorf("a plan with a fixed token: %q", got.Reasons)
	}
	for name, exchanges := range map[string][]Exchange{"a call that is right after it": {call(status(401)), call()}, "a 401 that somebody asked for": {call(status(401), fault)}, "a case": {call(status(401), inCase)}} {
		o.Cases = name == "a case"
		if w, err = New(filepath.Join(t.TempDir(), "out"), o); err != nil {
			t.Fatal(err)
		}
		add(t, w, exchanges...)
		if got := judge(t, w, "bar", "none"); len(got.Reasons) != 0 {
			t.Errorf("a fixed token, %s: %q", name, got.Reasons)
		}
	}
}

// What is forgiven leaves both lists, and the others keep their places.
func TestForgive(t *testing.T) {
	r := &Result{Reasons: []string{"errors: a", "b", "errors: c"}, Causes: []Cause{{Word: ByErrors, Text: "a"}, {Word: "other", Text: "b"}, {Word: ByErrors, Text: "c"}}}
	if got := r.Forgive(ByErrors); !slices.Equal(got, []string{"a", "c"}) || !slices.Equal(r.Reasons, []string{"b"}) || len(r.Causes) != 1 || r.Causes[0].Text != "b" {
		t.Errorf("got %q, and left is %+v", got, r)
	}
	if got := r.Forgive(ByErrors); len(got) > 0 || len(r.Reasons) != 1 {
		t.Errorf("got %q, and left is %+v", got, r)
	}
}
