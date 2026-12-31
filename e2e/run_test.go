package e2e

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/proxy"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

func do(t *testing.T, f *fake, change func(*Options)) (*contract.E2EReport, Options, error) {
	t.Helper()
	o := f.options(t)
	if change != nil {
		change(&o)
	}
	r, err := Run(context.Background(), o)
	if err == nil {
		data, readErr := os.ReadFile(filepath.Join(o.Out, ReportFile))
		if readErr != nil {
			t.Fatal(readErr)
		}
		if _, err := contract.ParseE2EReport(ReportFile, data); err != nil {
			t.Errorf("the report is not in its own form: %v", err)
		}
	}
	return r, o, err
}

func TestARunThatPasses(t *testing.T) {
	t.Parallel()
	f := newFake(t, "")
	r, o, err := do(t, f, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r.Result != "passed" || len(r.Failures) != 0 || r.Phase != "assert" || r.Checks.Total != 4 || r.Checks.Passed != 4 || r.Checks.Failed != 0 {
		t.Fatalf("%+v", r)
	}
	// The rounds are 1 (token, app), 2 (token), 1 again (token, app). Evidence is of four checks in each of them.
	for name, want := range map[string]int{"evidence": 20, "subjects": 4, "risks": 8, "stream-ids": 2, "proxy": 1, "issues": 14} {
		if got := r.Assertions.Of(name); got.Result != "pass" || got.Passed != want || got.Failed != 0 {
			t.Errorf("%s: %+v, want %d", name, *got, want)
		}
	}
	var rounds []string
	for _, round := range r.Rounds {
		rounds = append(rounds, round.Reports)
		if _, err := os.Stat(filepath.Join(o.Out, round.Reports, contract.CoverageFile)); err != nil {
			t.Error(err)
		}
	}
	if want := []string{"rounds/1-token", "rounds/1-app", "rounds/2-token", "rounds/1-token-repeat", "rounds/1-app-repeat"}; !slices.Equal(rounds, want) {
		t.Errorf("rounds %v, want %v", rounds, want)
	}
	if f.fresh != 1 || len(f.names) != 6 || !strings.HasSuffix(f.names[5], "-idle") {
		t.Errorf("%d new databases, and the proxies %v", f.fresh, f.names)
	}
	data, err := os.ReadFile(filepath.Join(o.Out, ExpectationsFile))
	if err != nil {
		t.Fatal(err)
	}
	if list, err := contract.ParseExpectations(ExpectationsFile, data); err != nil || len(*list) != 8 {
		t.Errorf("%d expectations, %v", len(*list), err)
	}
	if left, err := os.ReadDir(o.Work); err != nil || len(left) != 0 {
		t.Errorf("the run left %v, %v", left, err)
	}
}

// The plugin sees a time-out only when its client goes past the proxy, so the report says what is behind it. An agent that does
// not fail has no failure of its own to say it beside.
func TestAClientThatTakesNoProxy(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ fault, mode, want, way string }{
		"in the mode forward": {"past-the-proxy", proxy.ModeForward, "wanted to reach api.github.com by itself, and the agent's container has no way out", "http.ProxyFromEnvironment"},
		"in the other one":    {"past-the-proxy", "", "wanted to reach api.github.com by itself, and the agent's container has no way out", "${EMU_URL}, or with --mode forward"},
		"without a word":      {"no-call", proxy.ModeForward, "No call came to the proxy, and the agent's container has no way out", "http.ProxyFromEnvironment"},
		"with another error":  {"agent-failed", proxy.ModeForward, "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r, _, err := do(t, newFake(t, c.fault), func(o *Options) { o.Mode = c.mode })
			if err != nil {
				t.Fatal(err)
			}
			said := []string{}
			for _, f := range r.Failures {
				if hint, ok := f.Facts["hint"]; ok && f.Kind == "agent-failed" {
					said = append(said, fmt.Sprint(hint))
				}
			}
			for _, note := range r.Notes {
				if strings.Contains(note, "no way out") {
					said = append(said, note)
				}
			}
			if c.want == "" {
				if len(said) > 0 {
					t.Errorf("it said %q", said)
				}
				return
			}
			if len(said) == 0 || !strings.Contains(said[0], c.want) || !strings.Contains(said[0], c.way) {
				t.Errorf("it said %q", said)
			}
			if c.fault == "no-call" && len(said) != 1 {
				t.Errorf("one for each run: %q", said)
			}
		})
	}
}

// A plugin can get over a call that went past the proxy. What it did not see is in no evidence, so the run fails.
func TestACallPastTheProxy(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ fault, mode, hint string }{
		"in the mode forward": {"past-the-proxy-unseen", proxy.ModeForward, "wanted to reach api.github.com by itself"},
		"in the other one":    {"past-the-proxy-unseen", "", "wanted to reach api.github.com by itself"},
		"a client's time-out": {"past-the-proxy-late", proxy.ModeForward, "it seems that the client went there by itself"},
		"no host of the plan": {"another-host", proxy.ModeForward, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r, _, err := do(t, newFake(t, c.fault), func(o *Options) { o.Mode = c.mode })
			if err != nil {
				t.Fatal(err)
			}
			if c.hint == "" {
				if r.Result != "passed" {
					t.Errorf("%s with %v", r.Result, kinds(r))
				}
				return
			}
			if len(r.Failures) != 1 || r.Failures[0].Kind != "proxy-escape" || r.Failures[0].Facts["host"] != "api.github.com:443" || !strings.Contains(fmt.Sprint(r.Failures[0].Facts["hint"]), c.hint) {
				data, _ := contract.JSON(r.Failures)
				t.Errorf("%s with %s", r.Result, data)
			}
			if slices.ContainsFunc(r.Notes, func(n string) bool { return strings.Contains(n, "no way out") }) {
				t.Errorf("a note says it again: %q", r.Notes)
			}
		})
	}
}

// A failure of any assertion counts against the check that it names, and one that names none against no check.
func TestTheChecksThatFailed(t *testing.T) {
	t.Parallel()
	m := &contract.Manifest{Checks: []contract.Check{{ID: "state"}, {ID: "risk"}, {ID: "right"}, {ID: "unseen"}}}
	r := &run{in: &inputs{manifest: m}}
	f := &findings{r: r, out: r.newReport("assert"), failures: map[string][]contract.E2EFailure{}, passed: map[string]int{}, wrong: map[string]bool{},
		judged: map[string]map[string]bool{"state": {pass: true, fail: true}, "risk": {pass: true, fail: true}, "right": {pass: true, fail: true}, "unseen": {pass: true}}}
	f.fail("evidence", contract.E2EFailure{Kind: "evidence-state", Check: "state"})
	f.fail("risks", contract.E2EFailure{Kind: "risk-missing", Check: "risk"})
	f.fail("proxy", contract.E2EFailure{Kind: "proxy-verdict"})
	f.sum()
	if f.out.Checks.Passed != 1 || f.out.Checks.Failed != 3 || f.out.Result != "failed" {
		t.Errorf("%s with %+v", f.out.Result, f.out.Checks)
	}
}

// That the API was behind is a note, and no more.
func TestClocksThatFitLater(t *testing.T) {
	t.Parallel()
	r, _, err := do(t, newFake(t, "clocks-that-fit-later"), nil)
	if err != nil || r.Result != "passed" {
		t.Fatalf("%+v, %v", r, err)
	}
	const want = "round 1, run token: the clock of the API was behind that of the agent: it refused 4 requests for their time, and took them when they were sent again, after 611 ms at the most. The run is as good as any"
	if !slices.Contains(r.Notes, want) {
		t.Errorf("%q", r.Notes)
	}
}

// The host is the one of the error, and a slow answer of the proxy is no call past it.
func TestPastTheProxy(t *testing.T) {
	t.Parallel()
	vendor := []string{"api.example.com", "example.com"}
	const late = `Get "https://api.example.com/a?b=c": context deadline exceeded (Client.Timeout exceeded while awaiting headers)`
	for line, want := range map[string]string{
		`Get "https://api.example.com/a": dial tcp 192.0.2.1:443: i/o timeout`:                                                      "api.example.com",
		`Get "https://API.example.com:443/a": dial tcp 192.0.2.1:443: connect: network is unreachable`:                              "api.example.com",
		`Get "https://example.com": dial tcp [2001:db8::1]:443: connect: cannot assign requested address`:                           "example.com",
		`Post "https://example.com/token": dial tcp: lookup example.com on 127.0.0.11:53: server misbehaving`:                       "example.com",
		`Get "https://example.com/": dial tcp: lookup example.com on 192.168.128.1:53: read udp 1.2.3.4:5->1.2.3.4:53: i/o timeout`: "example.com",
		`rpc error: desc = "transport: Error while dialing: dial tcp: lookup api.example.com: no such host"`:                        "api.example.com",
		`lookup example.com on 127.0.0.11:53: no such host`:                                                                         "example.com",
		late: "api.example.com",
		`Get "https://example.com/": net/http: request canceled while waiting for connection (Client.Timeout exceeded while awaiting headers)`: "example.com",
		`Get "https://example.com/": proxyconnect tcp: dial tcp 192.168.65.3:18081: connect: connection refused`:                               "",
		`Get "https://raw.example.com/": dial tcp: lookup raw.example.com on 127.0.0.11:53: no such host`:                                      "",
		`Get "https://notexample.com/": dial tcp 192.0.2.1:443: i/o timeout`:                                                                   "",
		`reading https://api.example.com/a: Get "http://cache.internal/": dial tcp 10.0.0.1:80: connect: connection refused`:                   "",
		`Get "https://example.com/": context deadline exceeded`:                                                                                "",
		`Get "https://example.com/": 502 Bad Gateway`:                                                                                          "",
		`Get "https://example.com/a": EOF, and then` + "\n" + `(Client.Timeout exceeded while awaiting headers)`:                               "",
	} {
		for how, text := range map[string]string{"as it is": line, "quoted": strconv.Quote(line), "quoted twice": strconv.Quote(strconv.Quote(line))} {
			got := ""
			for _, p := range pastTheProxy("[INFO] example.com is next\n[WARN] "+text+"\n", vendor, nil) {
				got += p.host
			}
			if how != "as it is" && strings.Contains(line, "\n") {
				continue // it is one line then
			}
			if got != want {
				t.Errorf("%s, %s: %q, want %q", line, how, got, want)
			}
		}
	}
	to := func(host string, status int, ms int64, why string) *contract.Record {
		return &contract.Record{Request: contract.RecordedRequest{Host: host}, Response: &contract.RecordedResponse{Status: status}, DurationMs: ms, Error: why}
	}
	for name, c := range map[string]struct {
		record *contract.Record
		past   bool
	}{
		"a fast one":              {to("api.example.com", 200, 3, ""), true},
		"one that is not there":   {to("api.example.com", 404, 3, ""), true},
		"a slow one":              {to("api.example.com", 200, 2000, ""), false},
		"one that was given up":   {to("api.example.com", 0, 3, contract.ClientGone), false},
		"a limit, and a wait":     {to("api.example.com", 429, 3, ""), false},
		"a server that is broken": {to("api.example.com", 503, 3, ""), false},
		"a slow one of another":   {to("example.com", 200, 2000, ""), true},
	} {
		if got := pastTheProxy(late, vendor, []*contract.Record{c.record}); (len(got) == 1) != c.past {
			t.Errorf("%s: %v", name, got)
		}
		if got := pastTheProxy(`Get "https://api.example.com/": dial tcp 192.0.2.1:443: i/o timeout`, vendor, []*contract.Record{c.record}); len(got) != 1 || got[0].guessed {
			t.Errorf("%s, and a call that dialed: %v", name, got)
		}
	}
}

// A plugin whose address is fixed is served in the mode forward alone. The proxy that stays behind is a trap again, as after
// `harness env up`.
func TestAFixedAddress(t *testing.T) {
	t.Parallel()
	escapes := func(r *contract.E2EReport) map[string]string {
		out := map[string]string{}
		for _, f := range r.Failures {
			if f.Kind == "proxy-escape" {
				out[fmt.Sprint(f.Facts["host"])] = fmt.Sprint(f.Facts["hint"])
			}
		}
		return out
	}
	for name, c := range map[string]struct {
		fault, mode string
		kinds       []string
		escapes     map[string]string // the hosts, with a word of what the report says of the mode
	}{
		"in the mode for it":                 {"fixed-address", proxy.ModeForward, nil, nil},
		"in the other one":                   {"fixed-address", "", []string{"agent-failed", "evidence-missing", "item-not-seen", "operation-not-exercised", "proxy-escape", "stream-id-changed"}, map[string]string{"api.github.com:443": "--mode forward"}},
		"and a host that nobody knows":       {"fixed-address-and-another", proxy.ModeForward, []string{"proxy-escape", "proxy-verdict"}, map[string]string{"uploads.example.com:443": "<nil>"}},
		"a plugin with a setting, in either": {"", proxy.ModeForward, nil, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFake(t, c.fault)
			r, o, err := do(t, f, func(o *Options) { o.Mode = c.mode })
			if err != nil {
				t.Fatal(err)
			}
			if got := kinds(r); !slices.Equal(got, c.kinds) || (r.Result == "passed") != (c.kinds == nil) {
				t.Errorf("%s with %v, want %v", r.Result, got, c.kinds)
			}
			got := escapes(r)
			for host, word := range c.escapes {
				if !strings.Contains(got[host], word) {
					t.Errorf("of %s it says %q", host, got[host])
				}
			}
			if len(got) != len(c.escapes) {
				t.Errorf("the escapes are %v", got)
			}
			mode := cmp.Or(c.mode, proxy.ModeEndpoint)
			if r.Mode != mode {
				t.Errorf("the report has the mode %q", r.Mode)
			}
			want := append(slices.Repeat([]string{mode}, len(f.modes)-1), proxy.ModeEndpoint)
			if !slices.Equal(f.modes, want) {
				t.Errorf("the proxies had the modes %v", f.modes)
			}
			if slices.ContainsFunc(f.asked, func(m string) bool { return m != mode }) || len(f.asked) < len(f.modes) { // once before it starts, and once for each run
				t.Errorf("the names for the plugin were those of the modes %v", f.asked)
			}
			records, err := report.Records(filepath.Join(o.Out, "rounds", "1-token"))
			if err != nil {
				t.Fatal(err)
			}
			for _, rec := range records {
				if f.fixed() && (rec.Mode != proxy.ModeForward || rec.Request.Host != "api.github.com") {
					t.Errorf("a call came in by %s for %s", rec.Mode, rec.Request.Host)
				}
			}
			if f.fixed() && c.mode != "" && len(records) == 0 {
				t.Error("no call was judged")
			}
		})
	}
}

func TestFaultsOfARun(t *testing.T) {
	t.Parallel()
	for fault, c := range map[string]struct {
		kinds  []string
		failed []string // the assertions that fail
		checks int      // that fail
	}{
		"evidence-missing":         {[]string{"evidence-missing", "item-not-seen"}, []string{"evidence", "issues"}, 1},
		"for-another-subject":      {[]string{"evidence-missing", "item-not-seen", "item-not-seen"}[:2], []string{"evidence", "issues"}, 1},
		"evidence-late":            {[]string{"evidence-missing", "stream-id-changed"}, []string{"evidence", "stream-ids"}, 4},
		"evidence-duplicate":       {[]string{"evidence-duplicate"}, []string{"evidence"}, 1},
		"twice-in-a-stream":        {[]string{"evidence-duplicate"}, []string{"evidence"}, 1},
		"evidence-state":           {[]string{"evidence-state"}, []string{"evidence"}, 1},
		"subject-template-missing": {[]string{"subject-template-missing"}, []string{"subjects"}, 0},
		"component-missing":        {[]string{"component-missing"}, []string{"subjects"}, 0},
		"risk-template-missing":    {[]string{"risk-template-missing"}, []string{"risks"}, 1},
		"risk-template-inactive":   {[]string{"risk-template-missing"}, []string{"risks"}, 1},
		"risk-cwe":                 {[]string{"risk-cwe"}, []string{"risks"}, 1},
		"risk-missing":             {[]string{"risk-missing"}, []string{"risks"}, 4},
		"stream-id-changed":        {[]string{"stream-id-changed"}, []string{"stream-ids"}, 0},
		"silent-repeat":            {[]string{"evidence-missing", "stream-id-changed"}, []string{"evidence", "stream-ids"}, 4},
		"operation-not-exercised":  {[]string{"item-not-seen", "operation-not-exercised"}, []string{"proxy", "issues"}, 0},
		"gate":                     {[]string{"gate/errors"}, []string{"proxy"}, 0},
		"coverage":                 {[]string{"gate/coverage", "page-not-followed"}, []string{"proxy"}, 0},
		"proxy-verdict":            {[]string{"proxy-verdict"}, []string{"proxy"}, 0},
		"proxy-escape":             {[]string{"proxy-escape"}, []string{"proxy"}, 0},
		"agent-failed":             {[]string{"agent-failed"}, []string{"evidence"}, 0},
		"without-names":            {[]string{"evidence-missing"}, []string{"evidence"}, 1},
		"evidence-violation":       {[]string{"evidence-violation"}, []string{"evidence"}, 1},
		// An organization's policy that was evaluated on a repository has the label of the organization too.
		"evidence-other-subject":            {[]string{"evidence-other-subject"}, []string{"evidence"}, 1},
		"evidence-other-subject-unsaid":     {[]string{"evidence-other-subject"}, []string{"evidence"}, 1},
		"evidence-half-a-subject":           {[]string{"evidence-other-subject"}, []string{"evidence"}, 1},
		"organization-as-repository":        {[]string{"evidence-missing", "evidence-other-subject", "item-not-seen"}, []string{"evidence", "issues"}, 1},
		"organization-as-repository-unsaid": {[]string{"evidence-missing", "evidence-other-subject", "item-not-seen"}, []string{"evidence", "issues"}, 1}, // the API does not say what it took it for
		"component-of-another-check":        {[]string{"component-missing"}, []string{"subjects"}, 1},
		"large-pages-first-only":            {[]string{"evidence-state", "gate/coverage", "page-not-followed"}, []string{"evidence", "proxy"}, 1}, // it sees a part of the owners
	} {
		t.Run(fault, func(t *testing.T) {
			t.Parallel()
			r, _, err := do(t, newFake(t, fault), nil)
			if err != nil {
				t.Fatal(err)
			}
			if got := kinds(r); !slices.Equal(got, c.kinds) {
				t.Errorf("the failures are %v, want %v", got, c.kinds)
			}
			var failed []string
			for _, name := range contract.Assertions() {
				if r.Assertions.Of(name).Result == "fail" {
					failed = append(failed, name)
				}
			}
			if !slices.Equal(failed, c.failed) {
				t.Errorf("the assertions that fail are %v, want %v", failed, c.failed)
			}
			if r.Result != "failed" || r.Checks.Failed != c.checks {
				t.Errorf("%s with %+v", r.Result, r.Checks)
			}
			named := map[string]bool{}
			for _, f := range r.Failures {
				if f.Check != "" {
					named[f.Check] = true
				}
			}
			if r.Checks.Failed < len(named) || r.Checks.Passed+r.Checks.Failed != r.Checks.Total {
				t.Errorf("failures name %d checks, and the count is %+v", len(named), r.Checks)
			}
		})
	}
}

// The evidence of an earlier round is not taken for that of a later one.
func TestARoundDoesNotSeeTheOneBefore(t *testing.T) {
	t.Parallel()
	r, _, err := do(t, newFake(t, "silent-repeat"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if e, s := r.Assertions.Evidence, r.Assertions.StreamIDs; e.Passed != 12 || e.Failed != 8 || s.Failed != 2 {
		t.Errorf("evidence %+v, stream ids %+v", e, s)
	}
}

// Evidence that came after the time for it is missing, also when it is there in the end.
func TestLateEvidence(t *testing.T) {
	t.Parallel()
	r, _, err := do(t, newFake(t, "evidence-late"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if e := r.Assertions.Evidence; e.Passed != 0 || e.Failed != 20 || !strings.HasSuffix(r.Failures[0].Got, "and some later") {
		t.Errorf("%+v, %+v", e, r.Failures[0])
	}
}

// What an owner is worked out from stands beside a failure.
func TestFactsOfAFailure(t *testing.T) {
	t.Parallel()
	r, _, err := do(t, newFake(t, "evidence-state"), nil)
	if err != nil {
		t.Fatal(err)
	}
	f := r.Failures[0]
	data, _ := json.Marshal(f.Facts)
	for _, want := range []string{`"scenarioApplied":true`, `"operationVerdicts":{"orgs/get":"ok"}`, `"evidenceId":"record-`, `"run":"token"`, `"scenario":"org_two_factor_required/pass"`} {
		if !strings.Contains(string(data), want) {
			t.Errorf("the facts have no %s: %s", want, data)
		}
	}
	if f.Expected != satisfied || f.Got != notSatisfied || f.Repo != "plugin-reference-policies" || f.Round != 1 || f.Subject["organization"] != "example-org" {
		t.Errorf("%+v", f)
	}
}

// A check that a configuration cannot decide is judged by the other one alone.
func TestWithout(t *testing.T) {
	t.Parallel()
	f := newFake(t, "without-names")
	plugin := t.TempDir()
	data, err := os.ReadFile("testdata/plugin-reference/e2e/plugin.yaml")
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Replace(string(data), "rounds: first\n", "rounds: first\n    without: [org_addresses_named]\n", 1)
	if err := errors.Join(os.Mkdir(filepath.Join(plugin, "e2e"), 0o755), os.WriteFile(filepath.Join(plugin, "e2e", "plugin.yaml"), []byte(text), 0o644)); err != nil {
		t.Fatal(err)
	}
	r, _, err := do(t, f, func(o *Options) { o.Plugin = plugin })
	if err != nil || r.Result != "passed" || r.Assertions.Evidence.Passed != 18 {
		t.Errorf("%+v, %v", r, err)
	}
}

// Nothing more can come from it, so nobody waits for the evidence.
func TestAnAgentThatHangs(t *testing.T) {
	t.Parallel()
	r, _, err := do(t, newFake(t, "hangs"), func(o *Options) { o.Patient, o.Wait = 50*time.Millisecond, time.Hour })
	if err != nil {
		t.Fatal(err)
	}
	if got := kinds(r); !slices.Contains(got, "agent-failed") || !slices.Contains(got, "evidence-missing") || !slices.Contains(got, "stream-id-changed") || r.Checks.Passed != 0 {
		t.Errorf("%v %+v", got, r.Checks)
	}
	if !strings.HasPrefix(r.Failures[0].Got, "still running after") {
		t.Errorf("%+v", r.Failures[0])
	}
}

func TestABuildThatFails(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ tool, script, repo, step string }{
		"the plugin":    {"goreleaser", "echo it does not compile with ghp_" + "0123456789abcdefghijABCDEFGHIJ012345; exit 1", "plugin-reference", "goreleaser release --snapshot --clean"},
		"a policy test": {"opa", `[ "$1" != test ] || { echo no; exit 2; }`, "plugin-reference-policies", "opa test policies"},
		"a bundle":      {"opa", `[ "$1" != build ] || { echo no; exit 1; }`, "plugin-reference-policies", "opa build -b policies -o opa.tar.gz"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFake(t, "")
			f.tool(c.tool, c.script)
			r, o, err := do(t, f, nil)
			if err != nil {
				t.Fatal(err)
			}
			if r.Result != "failed" || r.Phase != "build" || len(r.Failures) != 1 || len(r.Rounds) != 0 || r.Checks.Passed+r.Checks.Failed != 0 || f.runs != 0 {
				t.Fatalf("%+v", r)
			}
			for _, name := range contract.Assertions() {
				if a := r.Assertions.Of(name); *a != (contract.E2EAssertion{Result: "not-run"}) {
					t.Errorf("%s: %+v", name, *a)
				}
			}
			got := r.Failures[0]
			if got.Kind != "build-failed" || got.Repo != c.repo || got.Facts["step"] != c.step {
				t.Errorf("%+v", got)
			}
			log, err := os.ReadFile(filepath.Join(o.Out, got.Facts["log"].(string)))
			if err != nil || strings.Contains(string(log), "ghp_0123") {
				t.Errorf("%v: %s", err, log)
			}
		})
	}
}

// When the stack, a tool or the network is at fault there is no result, and no report that could pass for one.
func TestARunThatCannotBeJudged(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		fault, want string
		change      func(*fake)
	}{
		"the registry does not take the image": {"", "gooci upload", func(f *fake) { f.tool("gooci", "exit 1") }},
		"a tool is missing":                    {"", "there is no opa", func(f *fake) { f.tools["opa"] = "" }},
		"a module cannot be downloaded": {"", "could not download", func(f *fake) {
			f.tool("goreleaser", `echo 'Get "https://proxy.golang.org/x": dial tcp: lookup proxy.golang.org: no such host'; exit 1`)
		}},
		"the agent got no image":            {"no-registry", "from the registry", nil},
		"the agent did not run":             {"does-not-run", "docker is gone", nil},
		"the clocks are too far apart":      {"clocks", "the clock of the API is behind that of the agent by more than 5s, so it refused evidence that is right. Nothing is judged: run it again", nil},
		"the API is gone":                   {"", "the API answers", func(f *fake) { f.api.Config.Handler = failing{} }},
		"the emulator goes away in a round": {"emulator-dies", "emulator-unreachable", nil},
		"the proxy crashed":                 {"proxy-dies", "the proxy left no reports", nil},
		"the emulator is gone": {"", "the emulator does not answer", func(f *fake) { // it is not closed: another test could have its address then
			f.emulator.Config.Handler = http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) })
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFake(t, c.fault)
			if c.change != nil {
				c.change(f)
			}
			_, o, err := do(t, f, nil)
			if _, ok := errors.AsType[*NotJudgedError](err); !ok || !strings.Contains(err.Error(), c.want) {
				t.Errorf("got %v, want %q", err, c.want)
			}
			if _, err := os.Stat(filepath.Join(o.Out, ReportFile)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("there is a report: %v", err)
			}
			if left, _ := os.ReadDir(o.Work); len(left) != 0 {
				t.Errorf("the run left %v", left)
			}
		})
	}
}

func TestInputsThatAreWrong(t *testing.T) {
	t.Parallel()
	write := func(t *testing.T, dir, name, text string) {
		t.Helper()
		file := filepath.Join(dir, name)
		if err := errors.Join(os.MkdirAll(filepath.Dir(file), 0o755), os.WriteFile(file, []byte(text), 0o644)); err != nil {
			t.Fatal(err)
		}
	}
	policies := func(change func(t *testing.T, dir string)) func(*testing.T, *Options) {
		return func(t *testing.T, o *Options) {
			dir := filepath.Join(t.TempDir(), "plugin-reference-policies")
			if err := os.CopyFS(dir, os.DirFS("testdata/plugin-reference-policies")); err != nil {
				t.Fatal(err)
			}
			change(t, dir)
			o.Policies = []string{dir}
		}
	}
	edit := func(from, to string) func(*testing.T, *Options) {
		return policies(func(t *testing.T, dir string) {
			const name = "scenarios/repo_code_owners_present/fail.yaml"
			data, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil || !strings.Contains(string(data), from) {
				t.Fatal(err, from)
			}
			write(t, dir, name, strings.Replace(string(data), from, to, 1))
		})
	}
	for want, change := range map[string]func(*testing.T, *Options){
		"no such file":                                       func(_ *testing.T, o *Options) { o.Manifest = "testdata/nothing.yaml" },
		"the stack is up for plugin-other":                   func(_ *testing.T, o *Options) { o.StackPlugin = "plugin-other" },
		"the folder of plugin-reference-policies is missing": func(_ *testing.T, o *Options) { o.Policies = nil },
		"the plan has no policy repo rounds":                 func(_ *testing.T, o *Options) { o.Policies = []string{"rounds=testdata/plugin-reference-policies"} },
		"is not of the plan in": func(t *testing.T, o *Options) {
			o.Manifest = filepath.Join(t.TempDir(), "scope.yaml")
			put(t, o.Manifest, replaced(t, "testdata/scope.yaml", "fields: [Organization.ipAllowListEntries, Organization.teams]", "fields: [Organization.ipAllowListEntries, Organization.teams, Organization.repositories]"))
		},
		"teams/list: pagination is none in the plan and link-header in the emulator. Write": func(t *testing.T, o *Options) {
			o.Manifest = filepath.Join(t.TempDir(), "scope.yaml")
			put(t, o.Manifest, replaced(t, "testdata/scope.yaml", `list-teams", pagination: link-header`, `list-teams", pagination: none`))
		},
		"faults is rate-limit in the plan and rate-limit, server-error in the emulator. Write": func(t *testing.T, o *Options) {
			o.Manifest = filepath.Join(t.TempDir(), "scope.yaml")
			put(t, o.Manifest, replaced(t, "testdata/scope.yaml", "faults: [rate-limit, server-error]", "faults: [rate-limit]"))
		},
		"is there twice":                     func(_ *testing.T, o *Options) { o.Policies = append(o.Policies, o.Policies[0]) },
		"has e2e-report.json of another run": func(t *testing.T, o *Options) { write(t, o.Out, ReportFile, "{}") },
		"has no plugin-reference-policies/scenarios/repo_code_owners_present/fail.yaml": policies(func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, "scenarios/repo_code_owners_present/fail.yaml")); err != nil {
				t.Fatal(err)
			}
		}),
		"has no check, so nothing says what to expect":                                                         edit("check: {", "# check: {"),
		"check.outcome skip is for harness policy check: harness e2e run knows pass and fail":                  edit("outcome: fail", "outcome: skip"),
		"check.outcome not-sent is for harness policy check":                                                   edit("outcome: fail", "outcome: not-sent"),
		"check.agent is for harness policy check":                                                              edit("outcome: fail", "outcome: fail, agent: fails"),
		"check.as is for harness policy check":                                                                 edit("outcome: fail", "outcome: fail, as: limited"),
		"auth has the credential limited, and harness e2e run gives the plugin the one that may do everything": edit("extends: baseline", "extends: baseline\nauth: [{ token: limited, permissions: { contents: none } }]"),
		"is for pass of repo_code_owners_present":                                                              edit("outcome: fail", "outcome: pass"),
		"check.subject needs the identity labels of repository: organization, repository":                      edit(", repository: example-app", ""),
		"there is no content example-org/example-app/.github/NOBODY":                                           edit("CODEOWNERS, remove", "NOBODY, remove"),
		"names EMU_API_KEY": func(t *testing.T, o *Options) {
			o.Plugin = t.TempDir()
			write(t, o.Plugin, "e2e/plugin.yaml", "apiVersion: harness.ccf.dev/v1alpha1\nkind: PluginE2E\nruns: [{ name: a, config: { token: \"${EMU_API_KEY}\" } }]\n")
		},
		"the plan has no check nothing": func(t *testing.T, o *Options) {
			o.Plugin = t.TempDir()
			write(t, o.Plugin, "e2e/plugin.yaml", "apiVersion: harness.ccf.dev/v1alpha1\nkind: PluginE2E\nruns: [{ name: a, config: {} }, { name: b, config: {}, without: [nothing] }]\n")
		},
	} {
		t.Run(want, func(t *testing.T) {
			t.Parallel()
			f := newFake(t, "")
			_, _, err := do(t, f, func(o *Options) { change(t, o) })
			if _, ok := errors.AsType[*InputError](err); !ok || !strings.Contains(err.Error(), want) {
				t.Errorf("got %v", err)
			}
			if f.runs != 0 || f.fresh != 0 {
				t.Error("something has run")
			}
		})
	}
}

// Nothing that a run keeps for a reader has a credential in it, also when the agent prints one.
func TestNoCredentialIsKept(t *testing.T) {
	t.Parallel()
	f := newFake(t, "agent-failed")
	_, o, err := do(t, f, nil)
	if err != nil {
		t.Fatal(err)
	}
	variables, err := f.AgentVariables(proxy.ModeEndpoint)
	if err != nil {
		t.Fatal(err)
	}
	secrets := []string{agentSecret, "the-token-of-the-admin", variables["EMU_TOKEN"]}
	files := logs(t, o.Out)
	if !strings.Contains(files["rounds/1-token/agent.log"], "the agent starts") || !strings.Contains(files["build/plugin-reference.log"], "goreleaser release") {
		t.Errorf("a log is missing, there are %d files", len(files))
	}
	for name, text := range files {
		for _, s := range secrets {
			if strings.Contains(text, s) {
				t.Errorf("%s has a credential", name)
			}
		}
	}
}

func TestKeep(t *testing.T) {
	t.Parallel()
	for keep, files := range map[bool]int{true: 5, false: 0} {
		f := newFake(t, "")
		_, o, err := do(t, f, func(o *Options) { o.Keep = keep })
		if err != nil {
			t.Fatal(err)
		}
		found, _ := filepath.Glob(filepath.Join(o.Work, "*", "*.yml"))
		if len(found) != files {
			t.Errorf("with keep %v there are %v", keep, found)
		}
		for _, name := range found { // they hold credentials
			if info, err := os.Stat(name); err != nil || info.Mode().Perm() != 0o600 {
				t.Errorf("%s: %v, %v", name, info.Mode(), err)
			}
		}
		state, err := newEmulator(o.EmulatorAdmin).state(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if name := state["allowed"]["example-org/192.0.2.3"]["name"]; (name == "Office") != keep { // it is Office 3 in the baseline
			t.Errorf("with keep %v the emulator has %v", keep, name)
		}
	}
}
