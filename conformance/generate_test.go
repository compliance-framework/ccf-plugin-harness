package conformance

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/codec/openapi"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/said"
)

func ended(t *testing.T) *driver[none] {
	t.Helper()
	d, _ := started(t)
	if err := d.Stop(); err != nil {
		t.Fatal(err)
	}
	return d
}

// The kit refuses a wrong parameter before a handler sees it, so no emulator can bring these about.
func TestWhatMakesAnInvalidCaseFail(t *testing.T) {
	t.Parallel()
	d := ended(t)
	param := openapi.Param{Name: "role", In: "query", Invalid: []any{"x"}}
	right := func() *contract.Record {
		return &contract.Record{Seq: 7, Op: "orgs/list-members", Case: "orgs/list-members/invalid/role", Verdict: contract.RequestViolation,
			Findings: []contract.Finding{{Kind: contract.ReqParamInvalid, At: "query/role", Rule: "enum"}}, Response: &contract.RecordedResponse{Status: 422}}
	}
	for name, tc := range map[string]struct {
		change func(r *contract.Record)
		want   string
	}{
		"as it should be":        {func(*contract.Record) {}, ""},
		"an answer that is ok":   {func(r *contract.Record) { r.Verdict, r.Findings = contract.OK, nil }, "record 7: the verdict is ok"},
		"another parameter":      {func(r *contract.Record) { r.Findings[0].At = "query/filter" }, "record 7: req.param-invalid at query/filter"},
		"another finding":        {func(r *contract.Record) { r.Findings[0].Kind = contract.ResBodyInvalid }, "record 7: res.body-invalid"},
		"a value that is taken":  {func(r *contract.Record) { r.Response.Status = 200 }, "takes a value that the specification forbids"},
		"a server's error":       {func(r *contract.Record) { r.Response.Status = 500 }, "takes a value that the specification forbids"},
		"no answer":              {func(r *contract.Record) { r.Response = nil }, "takes a value that the specification forbids"},
		"a call of another kind": {func(r *contract.Record) { r.Op = "orgs/get" }, "0 of 1 calls of the operation were made: "},
	} {
		op, _ := d.folder.Scope.Operation("orgs/list-members")
		r := right()
		tc.change(r)
		if got := d.invalid(op, param, &outcome{records: []*contract.Record{r}, err: errors.New("x")}); (got == "") != (tc.want == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
	for op, want := range map[string]bool{"/invalid/page": true, "/valid/pat": false} {
		if got := d.planned(&contract.Record{Op: "teams/list", Case: "teams/list" + op}, contract.Finding{Kind: contract.ReqParamInvalid}); got != want {
			t.Errorf("%s: a wrong parameter is planned: %v", op, got)
		}
	}
	if d.planned(&contract.Record{Op: "teams/list", Case: "teams/list/invalid/page"}, contract.Finding{Kind: contract.ResStatusUndeclared}) {
		t.Error("a mistake of the emulator is planned")
	}
}

// A binding can read a parameter and send something else.
func TestStatusOf(t *testing.T) {
	t.Parallel()
	d := ended(t)
	op, _ := d.folder.Scope.Operation("orgs/list-members")
	request := map[string]any{"org": "a", "role": "admin"}
	role := func(value string, status int) exchange {
		return exchange{status: status, query: url.Values{"role": {value}}}
	}
	for name, tc := range map[string]struct {
		calls  []exchange
		status int
		was    bool
	}{
		"nothing": {nil, 0, false}, "without it": {[]exchange{{status: 200}}, 0, false}, "another value": {[]exchange{role("all", 200)}, 0, false},
		"sent": {[]exchange{role("all", 200), role("admin", 200)}, 200, true}, "refused": {[]exchange{role("admin", 422)}, 422, true},
		"taken in the end": {[]exchange{role("admin", 503), role("admin", 200)}, 200, true},
	} {
		if call, was := d.callWith(op, request, "role", tc.calls); call.status != tc.status || was != tc.was {
			t.Errorf("%s: got %d, %v", name, call.status, was)
		}
	}
	refused, taken := role("admin", 200), role("admin", 200)
	refused.errors = 1 // which only GraphQL has
	if call, was := d.callWith(op, request, "role", []exchange{refused, taken}); !was || call.failed() {
		t.Errorf("errors, and then an answer: got %+v, %v", call, was)
	}
}

// What GraphQL answers a wrong value with.
func TestInvalidAnswer(t *testing.T) {
	t.Parallel()
	if !isAnswer(answerErrors(2)) || !isAnswer(statusError(400)) || isAnswer(errors.New("x")) {
		t.Error("what is an answer is wrong")
	}
	for name, tc := range map[string]struct {
		response *contract.RecordedResponse
		wrong    bool
	}{
		"none": {nil, true}, "taken": {&contract.RecordedResponse{Status: 200}, true}, "errors": {&contract.RecordedResponse{Status: 200, Errors: 1}, false},
		"a 400": {&contract.RecordedResponse{Status: 400}, false}, "a 500": {&contract.RecordedResponse{Status: 500}, true},
	} {
		if got := invalidAnswer(&contract.Record{Seq: 3, Response: tc.response}); (got != "") != tc.wrong {
			t.Errorf("%s: got %q", name, got)
		}
	}
}

// What shows that an emulator looks at a required parameter: that one alone has to be another.
func TestWhatShowsARequiredParameter(t *testing.T) {
	t.Parallel()
	d := ended(t)
	const op = "repos/get-content"
	written := func(owner, repo string, expect *contract.CaseExpect, notFound map[string]any) caseFile {
		w := contract.OperationCases{Params: map[string]any{"owner": owner, "repo": repo, "path": "p"}, Expect: expect}
		if notFound != nil {
			w.NotFound = contract.ListOrOne{notFound}
		}
		return caseFile{Cases: &contract.Cases{Operations: map[string]contract.OperationCases{op: w}}}
	}
	with := func(f caseFile, name, value string) caseFile { f.Operations[op].Params[name] = value; return f }
	listed := func(code string, f, other caseFile) caseFile { // before a run, in which nothing got a status yet
		w := f.Operations[op]
		w.Answers = map[string]contract.ListOrOne{code: {other.Operations[op].Params}}
		f.Operations[op] = w
		return f
	}
	key := func(k string) *contract.CaseExpect { return &contract.CaseExpect{Resource: "content", Key: k} }
	empty := &contract.CaseExpect{Resource: "content", Empty: true}
	for name, tc := range map[string]struct {
		files               []caseFile
		notFound, anotherOf string // the parameter that is shown in each way
	}{
		"nothing":                      {[]caseFile{written("a", "b", key("x"), nil)}, "", ""},
		"a name that names nothing":    {[]caseFile{written("a", "b", key("x"), map[string]any{"owner": "none"})}, "owner", ""},
		"with one that is as it was":   {[]caseFile{written("a", "b", key("x"), map[string]any{"owner": "none", "repo": "b"})}, "owner", ""},
		"a status for another name":    {[]caseFile{listed("404", written("a", "b", key("x"), nil), written("c", "b", nil, nil))}, "owner", ""},
		"two names at once":            {[]caseFile{written("a", "b", key("x"), map[string]any{"owner": "none", "repo": "none"})}, "", ""},
		"the same name":                {[]caseFile{written("a", "b", key("x"), map[string]any{"owner": "a"})}, "", ""},
		"another value":                {[]caseFile{written("a", "b", key("x"), nil), written("c", "b", key("y"), nil)}, "", "owner"},
		"and an empty answer":          {[]caseFile{written("a", "b", key("x"), nil), written("c", "b", empty, nil)}, "", "owner"},
		"another value, one expect":    {[]caseFile{written("a", "b", key("x"), nil), written("c", "b", key("x"), nil)}, "", ""},
		"another value, both empty":    {[]caseFile{written("a", "b", empty, nil), written("c", "b", &contract.CaseExpect{Resource: "content", Parent: "c", Empty: true}, nil)}, "", ""},
		"another value without expect": {[]caseFile{written("a", "b", key("x"), nil), written("c", "b", nil, nil)}, "", ""},
		"another filter as well":       {[]caseFile{written("a", "b", key("x"), nil), with(written("c", "b", key("y"), nil), "ref", "main")}, "", ""},
		"the same filter in both":      {[]caseFile{with(written("a", "b", key("x"), nil), "ref", "main"), with(written("c", "b", key("y"), nil), "ref", "main")}, "", "owner"},
		"two other values at once":     {[]caseFile{written("a", "b", key("x"), nil), written("c", "d", key("y"), nil)}, "", ""},
	} {
		d.files = tc.files
		for _, p := range []string{"owner", "repo", "path"} {
			if got := d.namesNothing(op, p); got != (p == tc.notFound) {
				t.Errorf("%s: a notFound shows %s: %v", name, p, got)
			}
			if got := len(d.withAnother(op, p)) > 0; got != (p == tc.anotherOf) {
				t.Errorf("%s: another value shows %s: %v", name, p, got)
			}
		}
	}
}

// The way out is there to be copied: one line for every parameter that nothing shows, beside what is there.
func TestTheWayOut(t *testing.T) {
	t.Parallel()
	d := ended(t)
	const op = "repos/get-content"
	for want, params := range map[string]map[string]any{
		`notFound: [{"owner":"no-such-owner"},{"repo":"no-such-repo"}]`:                    {"owner": "a", "repo": "b", "path": "p"},
		`notFound: [{"owner":2147483646},{"repo":"00000000-0000-4000-8000-000000000000"}]`: {"owner": json.Number("5"), "repo": "6f1e8a00-1c1c-4d4d-9e9e-0123456789ab", "path": "p"},
	} {
		d.files = []caseFile{{Cases: &contract.Cases{Operations: map[string]contract.OperationCases{op: {Params: params, NotFound: contract.ListOrOne{{"path": "none"}}}}}}}
		got := d.wayOut(d.codecs["rest"], op, "owner")
		if !strings.Contains(got, want) {
			t.Fatalf("got %s\nwant %s", got, want)
		}
		text := "{ apiVersion: harness.ccf.dev/v1alpha1, kind: ConformanceCases, operations: { repos/get-content: { params: {}, " + want + " } } }"
		if c, err := contract.ParseCases("cases.yaml", []byte(text)); err != nil || len(c.Operations[op].NotFound) != 2 || !strings.Contains(got, "beside what notFound has") {
			t.Errorf("%v, %+v", err, c)
		}
	}
}

// A client that calls something else is told what it called.
func TestTheOtherCallsOfACase(t *testing.T) {
	t.Parallel()
	record := func(op, path string) *contract.Record {
		return &contract.Record{Op: op, Verdict: contract.OK, Request: contract.RecordedRequest{Method: "GET", Path: path}}
	}
	for want, o := range map[string]*outcome{
		"GET /b ended as ok": {records: []*contract.Record{record("a", "/a"), record("b", "/b"), record("b", "/b")}},
		"GET /b ended as ok; the client has an error: lost (*errors.errorString)": {records: []*contract.Record{record("b", "/b")}, err: errors.New("lost")},
		"the client sent nothing else either, and has no error":                   {records: []*contract.Record{record("a", "/a")}},
	} {
		if got := said.Show(others(o, "a"), true); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

// Whatever a count of calls makes of two kinds of credential, one of them gets both statuses. A client that keeps an answer
// does not hide the second one.
func TestAskAgain(t *testing.T) {
	t.Parallel()
	const op = "check"
	for period := 1; period <= 8; period++ {
		for pattern := range 1 << period {
			for _, keeps := range []bool{false, true} {
				var calls []exchange
				send := func() {
					calls = append(calls, exchange{op: op, status: 204 + 200*(pattern>>(len(calls)%period)&1)})
				}
				var before []got
				for _, kind := range []string{"pat", "bearer"} {
					kept := false
					c := &caller{before: before, sent: func() []exchange { return slices.Clone(calls) }}
					c.call = func(context.Context, string, map[string]any) (Output, error) {
						if !kept {
							send()
						}
						kept = keeps
						return Output{}, nil
					}
					c.as = func(context.Context, string, string, map[string]any) (Output, error) { send(); return Output{}, nil }
					if err := c.askAgain(t.Context(), op, nil, kind); err != nil {
						t.Fatal(err)
					}
					before = append(before, c.got...)
				}
				d := &driver[int]{got: before}
				pat, bearer := d.statusesGot(op, nil, "pat"), d.statusesGot(op, nil, "bearer")
				if len(pat) == 1 && len(bearer) == 1 && pat[0] != bearer[0] || len(before) < 4 {
					t.Fatalf("%0*b: pat got %v and bearer %v in %d calls", period, pattern, pat, bearer, len(before))
				}
			}
		}
	}
}
