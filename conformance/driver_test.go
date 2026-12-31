package conformance

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-github/v93/github"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/bench"
	"github.com/compliance-framework/ccf-plugin-harness/internal/offline"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu/handlers"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

// Every suite is in the trap, and Go reads the variables for it once.
func TestMain(m *testing.M) {
	if err := errors.Join(offline.Set(), bench.SetTrap()); err != nil {
		panic(err)
	}
	os.Exit(m.Run())
}

type none struct{}

func started(t *testing.T) (*driver[none], string) {
	t.Helper()
	cases := t.TempDir()
	if err := os.WriteFile(filepath.Join(cases, "cases.yaml"), []byte("apiVersion: harness.ccf.dev/v1alpha1\nkind: ConformanceCases\noperations: {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "out")
	d, err := newDriver(t.Context(), Suite[none]{Contract: refemu.Contract, Register: handlers.Register, Cases: os.DirFS(cases)}, dir, report.Debug)
	if err != nil {
		t.Fatal(err)
	}
	return d, dir
}

func TestCallsOfTheDriver(t *testing.T) {
	t.Parallel()
	d, dir := started(t)
	key := d.Creds.KeyFile
	call := func(id string, bad bool, op string, params map[string]any) (*transport, Output, error) {
		tr := &transport{next: d.Network, id: id, bad: bad}
		scoped, _ := d.folder.Scope.Operation(op)
		out, err := d.raw(t.Context(), tr, d.auth[contract.AuthPAT], scoped, params)
		return tr, out, err
	}
	teams := map[string]any{"org": "example-org", "per_page": 2.0}
	tr, out, err := call("first", false, "teams/list", teams)
	if err != nil || out.Next != "2" || len(tr.seen()) != 1 || !strings.Contains(string(tr.seen()[0].body), "team-1") {
		t.Errorf("a page: %+v, %v", out, err)
	}
	if _, _, err := call("bad", true, "teams/list", teams); err == nil || err.Error() != "the answer has the status 401" {
		t.Errorf("a wrong token: %v", err)
	}
	if _, _, err := call("incomplete", false, "teams/list", nil); err == nil || !strings.Contains(err.Error(), "the parameter org has no value") {
		t.Errorf("a missing parameter: %v", err)
	}
	if err := d.Admin(t.Context(), http.MethodPut, "/_emu/faults", contract.FaultList{Faults: []contract.Fault{{Kind: "status", Op: "x", Status: 401}}}, nil); err == nil || !strings.Contains(err.Error(), "x is not in the scope") {
		t.Errorf("the admin API: %v", err)
	}
	var state map[string]map[string]any
	if err := d.Admin(t.Context(), http.MethodGet, "/_emu/state", nil, &state); err != nil || len(state["team"]) != 3 {
		t.Errorf("the state is %v, %v", state, err)
	}
	// An address that is not the proxy's ends in the trap.
	req, err := http.NewRequest(http.MethodGet, "https://api.github.com/orgs/example-org", nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := (&transport{next: d.Network, id: "vendor"}).RoundTrip(req); err == nil {
		_ = resp.Body.Close()
		t.Errorf("the vendor answers %d", resp.StatusCode)
	}
	if err := d.Stop(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(key); err == nil {
		t.Error("the credentials are still there")
	}
	records, err := report.Records(dir)
	if err != nil || len(records) != 2 || records[0].Case != "first" || records[1].Verdict != contract.OK {
		t.Errorf("got %+v, %v", records, err)
	}
	gate, err := report.NewGate("bar", "none")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := gate.Judge(dir); err != nil || len(got.Reasons) != 1 || !strings.HasPrefix(got.Reasons[0], "run.escape: api.github.com:443, once") {
		t.Errorf("got %+v, %v", got, err)
	}
}

// Without a client library the App's case is made with the App's credential all the same.
func TestACallOfAnApp(t *testing.T) {
	t.Parallel()
	d, dir := started(t)
	tr := &transport{next: d.Network, id: "app"}
	op, _ := d.folder.Scope.Operation("orgs/get")
	for range 2 {
		if _, err := d.raw(t.Context(), tr, d.auth[contract.AuthGitHubApp], op, map[string]any{"org": "example-org"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.Stop(); err != nil {
		t.Fatal(err)
	}
	records, err := report.Records(dir)
	if err != nil || len(records) != 3 { // one exchange, and two calls
		for _, r := range records {
			t.Errorf("%s with %s: %+v", r.Op, r.Verdict, r.Request)
		}
		t.Fatalf("got %d records, %v", len(records), err)
	}
	for i, want := range []string{"apps/create-installation-access-token", "orgs/get", "orgs/get"} {
		if r := records[i]; r.Op != want || r.Verdict != contract.OK || r.Request.Auth.Kind != contract.AuthGitHubApp {
			t.Errorf("record %d is %s with %s and %+v", i+1, r.Op, r.Verdict, r.Request.Auth)
		}
	}
	d.folder.Scope.Requests.TokenExchange = nil
	if _, err := d.raw(t.Context(), &transport{}, d.auth[contract.AuthGitHubApp], op, nil); err == nil || !strings.Contains(err.Error(), "the App gets no token: the scope has no operation") {
		t.Errorf("without an exchange: %v", err)
	}
}

func TestTheTimeOfACase(t *testing.T) {
	t.Parallel()
	d, _ := started(t)
	if err := d.Stop(); err != nil || d.limit != 30*time.Second {
		t.Errorf("a case may take %v, %v", d.limit, err)
	}
}

func TestInput(t *testing.T) {
	t.Parallel()
	in := Input{params: map[string]any{"org": "a", "page": 2.0, "tags": []any{"x"}, "all": true}, asked: &asked{}}
	if in.Path("org") != "a" || in.Query("page") != "2" || in.Int("page") != 2 || in.Query("tags") != `["x"]` || in.Query("all") != "true" || in.Query("none") != "" || in.Int("org") != 0 {
		t.Errorf("got %q %q %d %q %q", in.Path("org"), in.Query("page"), in.Int("page"), in.Query("tags"), in.Query("all"))
	}
	if !in.Has("org") || in.Has("other") || in.Value("all") != true || !in.asked.all()["none"] || in.asked.all()["never"] {
		t.Errorf("asked for %v", in.asked.all())
	}
	called := map[string]any{}
	in.raw = func(_ context.Context, params map[string]any) (Output, error) {
		called = params
		return Output{Next: "3"}, nil
	}
	if out, err := HTTP(t.Context(), none{}, in); err != nil || out.Next != "3" || len(called) != 4 {
		t.Errorf("got %+v with %v", out, called)
	}
}

func TestNextPage(t *testing.T) {
	t.Parallel()
	for want, response := range map[string]any{
		"3": &github.Response{NextPage: 3}, "": &github.Response{}, "t": struct{ NextPageToken string }{"t"}, "c": &struct{ After string }{"c"},
	} {
		if got := NextPage(response); got != want {
			t.Errorf("%+v gives %q, want %q", response, got, want)
		}
	}
	for _, none := range []any{nil, 3, (*github.Response)(nil)} {
		if got := NextPage(none); got != "" {
			t.Errorf("%v gives %q", none, got)
		}
	}
}

// A binding that makes a client of its own reaches nobody, whoever starts the suite.
func TestEveryDriverHasTheTrap(t *testing.T) {
	d, dir := started(t)
	resp, err := http.Get("http://vendor.invalid/x")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if err := d.Stop(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, contract.ViolationsFile))
	if err != nil || resp.StatusCode != http.StatusForbidden || !strings.Contains(string(data), "vendor.invalid") {
		t.Errorf("status %d, %v, %s", resp.StatusCode, err, data)
	}
}

// A binding that reads its parameters from several goroutines is right.
func TestParametersReadSideBySide(t *testing.T) {
	t.Parallel()
	in := Input{params: map[string]any{"org": "a"}, asked: &asked{}}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 500 {
				if !in.Has("org") || in.Query("org") != "a" || in.Has("other") {
					t.Error("it has other values")
					return
				}
			}
		})
	}
	wg.Wait()
	if got := in.asked.all(); len(got) != 2 || !got["org"] || !got["other"] {
		t.Errorf("asked for %v", got)
	}
}

// A client has several calls under way, and each finds its own record by what was asked and what came back.
func TestTheRecordOfACall(t *testing.T) {
	all := []heard{
		{op: "none", method: "GET", path: "/orgs/a", query: "page=1", seq: 1}, // it had no answer, and the client tried again
		{op: "post", method: "POST", path: "/orgs/a", query: "page=1", status: 200, body: []byte("{}"), seq: 2},
		{op: "other", method: "GET", path: "/orgs/b", query: "page=1", status: 200, seq: 3},
		{op: "page", method: "GET", path: "/orgs/a", query: "page=2", status: 200, seq: 4},
		{op: "body", method: "POST", path: "/orgs/a", query: "page=1", status: 200, body: []byte("[]"), seq: 5},
		{op: "right", method: "GET", path: "/orgs/a", query: "page=1", status: 200, seq: 6},
	}
	tr := &transport{heard: all}
	find := func(method, body string) int {
		r, err := http.NewRequestWithContext(t.Context(), method, "http://127.0.0.1/orgs/a?page=1", nil)
		if err != nil {
			t.Fatal(err)
		}
		var sent []byte
		if body != "" {
			sent = []byte(body)
		}
		_, seq := tr.recorded(r, sent, 200)
		return seq
	}
	if get, post, again := find("GET", ""), find("POST", "[]"), find("GET", ""); get != 6 || post != 5 || again != 0 || len(tr.heard) != 4 {
		t.Errorf("got %d, %d and %d, and %d are left", get, post, again, len(tr.heard))
	}
}

// A client can ask for more after the call that a case is about.
func TestLastCall(t *testing.T) {
	t.Parallel()
	o := &outcome{calls: []exchange{{op: "list", seq: 1}, {op: "list", seq: 2}, {op: "get", seq: 3}, {op: "list", seq: 4}}}
	if last, called := lastCall(o, "list", 0, 3); !called || last.seq != 2 {
		t.Errorf("the last one of list among the first three: %v, %d", called, last.seq)
	}
	if _, called := lastCall(o, "get", 0, 2); called {
		t.Error("a call after the end counts")
	}
}
