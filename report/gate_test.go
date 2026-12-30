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
	for _, word := range []string{contract.ClientGone} {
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
