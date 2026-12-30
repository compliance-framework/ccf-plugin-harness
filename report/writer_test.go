package report

import (
	"flag"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

var update = flag.Bool("update", false, "write the golden files")

var start = time.Date(2026, 12, 22, 10, 0, 0, 123e6, time.UTC)

const (
	token  = "emu_TokenTokenTokenTokenTokenToken01"
	bearer = "emu_BearerBearerBearerBearerBearer02"
	actor  = "emu_ActorActorActorActorActorActor03"
)

func options() Options {
	limits := &contract.RateLimit{Status: 403}
	limits.Headers.Remaining = "X-RateLimit-Remaining"
	op := func(id string, use contract.Use) contract.ScopeOperation {
		return contract.ScopeOperation{ID: id, Spec: "rest", Use: use}
	}
	return Options{
		Scope: &contract.Scope{Operations: []contract.ScopeOperation{
			op("orgs/get", contract.UseRead), op("orgs/list-members", contract.UseRead), op("teams/list", contract.UseRead),
			op("tokens/create", contract.UseAuth), op("orgs/update", contract.UseSeed),
		}},
		Config: &contract.Config{RateLimit: limits},
		FailOn: "bar",
	}
}

func newWriter(t *testing.T, changes ...func(*Options)) (*Writer, string) {
	t.Helper()
	dir, o := filepath.Join(t.TempDir(), "out"), options()
	for _, change := range changes {
		change(&o)
	}
	w, err := New(dir, o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.Close() })
	return w, dir
}

// declared are the names that a specification has.
type declared []string

func (d declared) Names(string, int) map[string]bool {
	out := map[string]bool{}
	for _, name := range d {
		out[name] = true
	}
	return out
}

// exchange is one that ended with a verdict. Its changes make it another one.
func exchange(op string, verdict contract.Verdict, changes ...func(*Exchange)) Exchange {
	e := Exchange{
		Time: start, Duration: 4 * time.Millisecond, Mode: "endpoint", Spec: "rest", Host: "api.github.com", Verdict: verdict,
		Match: codec.Match{Op: op, Path: "/" + op + "/{id}", Status: codec.Scoped, Pages: []codec.Page{{List: op}}}, Names: declared{"login", "teams", "name"},
		Request:  &codec.Request{Method: "GET", Path: "/" + op, RawQuery: "per_page=2", Header: http.Header{"Accept": {"*/*"}, "Authorization": {"Bearer " + token}, "Cookie": {"a=b"}}},
		Auth:     contract.RecordedAuth{Kind: "pat", Scheme: "bearer", WellFormed: true},
		Response: &codec.Response{Status: 200, Header: http.Header{"Content-Type": {"application/json"}, "X-Ratelimit-Remaining": {"4999"}, "X-Other": {"x"}}, Body: []byte(`{"login": "example-org"}`)},
	}
	for _, c := range changes {
		c(&e)
	}
	return e
}

func finding(kind, level, at, rule string) func(*Exchange) {
	return func(e *Exchange) {
		e.Findings = append(e.Findings, contract.Finding{Kind: kind, Level: level, At: at, Rule: rule})
	}
}

func add(t *testing.T, w *Writer, exchanges ...Exchange) {
	t.Helper()
	for _, e := range exchanges {
		if err := w.Add(e); err != nil {
			t.Fatal(err)
		}
	}
}

// mixedRun has one of everything.
func mixedRun(t *testing.T, w *Writer) {
	t.Helper()
	unscoped := func(e *Exchange) { e.Match.Status = codec.Unscoped }
	path := func(p string) func(*Exchange) { return func(e *Exchange) { e.Request.Path = p } }
	next := func(e *Exchange) { e.Match.NextPage = true }
	gap := func(e *Exchange) { e.Response.Status, e.Gap = 501, &contract.Gap{Op: "teams/list"} }
	lost := func(e *Exchange) { e.Response, e.Error = nil, "emulator-unreachable" }
	add(t, w,
		exchange("orgs/get", contract.OK),
		exchange("orgs/list-members", contract.OK),
		exchange("orgs/list-members", contract.OK, next),
		exchange("orgs/list-members", contract.RequestViolation, finding(contract.ReqParamInvalid, "fail", "query/role", "enum")),
		exchange("orgs/list-members", contract.RequestViolation, finding(contract.ReqParamInvalid, "fail", "query/role", "enum")),
		exchange("teams/list", contract.NotImplemented, gap, finding(contract.ReqParamInvalid, "fail", "query/x", "type")),
		exchange("teams/list", contract.NotImplemented, gap),
		exchange("orgs/hooks", contract.UnscopedOperation, unscoped),
		exchange("", contract.UnknownOperation, path("/orgs/a/sso")),
		exchange("", contract.UnknownOperation, path("/orgs/a/sso")),
		exchange("", contract.UnknownOperation, path("/orgs/b/sso")),
		exchange("orgs/get", contract.ResponseViolation, finding(contract.ResFieldUndeclared, "fail", "/x", "is not declared"), finding(contract.ResPagination, "record", "header/link", "next")),
		exchange("orgs/hooks", contract.UnscopedOperation, unscoped, finding(contract.ReqForeignCredential, "fail", "header/authorization", "is not one of the emulator's")),
		exchange("orgs/get", "", lost),
	)
	for _, host := range []string{"api.github.com:443", "api.github.com:443", "example.com:443"} {
		if err := w.Escape("CONNECT", host, start, host == "example.com:443"); err != nil {
			t.Fatal(err)
		}
	}
}

func TestReports(t *testing.T) {
	w, dir := newWriter(t)
	mixedRun(t, w)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	for name, parse := range map[string]func([]byte) error{
		contract.StateFile:      func(b []byte) error { _, err := contract.ParseRunState("", b); return err },
		contract.GapReportFile:  func(b []byte) error { _, err := contract.ParseGapReport("", b); return err },
		contract.ViolationsFile: func(b []byte) error { _, err := contract.ParseViolationReport("", b); return err },
		contract.CoverageFile:   func(b []byte) error { _, err := contract.ParseCoverageReport("", b); return err },
		contract.TranscriptFile: func(b []byte) error {
			for line := range strings.Lines(string(b)) {
				if _, err := contract.ParseRecord("record.json", []byte(line)); err != nil {
					return err
				}
			}
			return nil
		},
	} {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := parse(got); err != nil {
			t.Errorf("%s does not have its own format: %v", name, err)
		}
		golden := filepath.Join("testdata", name)
		if *update {
			if err := os.WriteFile(golden, got, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if want, err := os.ReadFile(golden); err != nil || string(got) != string(want) {
			t.Errorf("%s differs from its golden file; go test ./report -update writes it (%v)\n%s", name, err, got)
		}
	}
}

func TestARunWithNoExchange(t *testing.T) {
	_, dir := newWriter(t)
	data, err := os.ReadFile(filepath.Join(dir, contract.CoverageFile))
	if err != nil {
		t.Fatal(err)
	}
	c, err := contract.ParseCoverageReport("", data)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Read.Missing; len(got) != 3 || c.Auth.Scoped != 1 || len(c.Seed.Missing) != 1 {
		t.Errorf("coverage is %+v", c)
	}
	if _, err := New(dir, options()); err == nil || !strings.Contains(err.Error(), "has the reports of another run already") {
		t.Errorf("a second run in the same folder gives %v", err)
	}
}

func TestUnknownCallsAreBounded(t *testing.T) {
	w, _ := newWriter(t)
	for i := range maxUnknown + 50 {
		add(t, w, exchange("", contract.UnknownOperation, func(e *Exchange) { e.Request.Path += strings.Repeat("x", i) }))
		if err := w.Escape("CONNECT", strings.Repeat("x", i)+":443", start, false); err != nil {
			t.Fatal(err)
		}
	}
	total := 0
	for _, g := range w.gaps.Gaps {
		total += g.Count
	}
	if len(w.gaps.Gaps) != maxUnknown || total != maxUnknown+50 || len(w.violations.Escapes) != maxUnknown {
		t.Errorf("%d gaps with %d calls, and %d escapes", len(w.gaps.Gaps), total, len(w.violations.Escapes))
	}
}

func state(t *testing.T, dir string) contract.RunState {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, contract.StateFile))
	if err != nil {
		t.Fatal(err)
	}
	s, err := contract.ParseRunState(contract.StateFile, data)
	if err != nil {
		t.Fatal(err)
	}
	return *s
}

func TestTheStateOfARun(t *testing.T) {
	w, dir := newWriter(t)
	mixedRun(t, w)
	if got := state(t, dir); got.Complete {
		t.Errorf("a run that goes on is complete: %+v", got)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if got, want := state(t, dir), (contract.RunState{Complete: true, Exchanges: 14, Escapes: 3}); got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestARunThatIsAbandoned(t *testing.T) {
	w, dir := newWriter(t, func(o *Options) { o.Level = Debug })
	if err := w.Abandon(); err != nil {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Errorf("a run in which nothing happened leaves %v, %v", entries, err)
	}
	if _, err := New(dir, options()); err != nil {
		t.Errorf("the folder cannot be used again: %v", err)
	}
	w, dir = newWriter(t)
	add(t, w, exchange("orgs/get", contract.OK))
	if err := w.Abandon(); err != nil || state(t, dir).Complete {
		t.Errorf("a run that ended early is complete: %v", err)
	}
}

// --out can name a folder that has files of somebody else.
func TestReportsReplaceNothing(t *testing.T) {
	for _, name := range []string{"NOT-FOR-SHARING.txt", contract.GapReportFile, contract.ViolationsFile, contract.CoverageFile, contract.StateFile, contract.RunFile, contract.ConformanceFile} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, name), []byte("theirs"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := New(dir, options())
		entries, _ := os.ReadDir(dir)
		if got, _ := os.ReadFile(filepath.Join(dir, name)); err == nil || !strings.Contains(err.Error(), "has a "+name+" already") || string(got) != "theirs" || len(entries) != 1 {
			t.Errorf("%s: got %v, and the file has %q", name, err, got)
		}
	}
}
