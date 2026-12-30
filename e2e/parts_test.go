package e2e

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/report"
)

// judged is a run whose turns are over, with what the proxy saw of some operations.
func judged(t *testing.T, seen ...contract.OperationCoverage) *findings {
	t.Helper()
	f := &findings{r: &run{in: &inputs{manifest: &contract.Manifest{Emulator: &contract.ManifestEmulator{}}}}, out: &contract.E2EReport{},
		failures: map[string][]contract.E2EFailure{}, passed: map[string]int{}, wrong: map[string]bool{}, judged: map[string]map[string]bool{}, seen: map[string]bool{}}
	for _, o := range seen {
		o.Use = contract.UseRead
		f.r.turns = append(f.r.turns, &turn{round: 1, gate: &report.Result{}, coverage: &contract.CoverageReport{Operations: []contract.OperationCoverage{o}}})
	}
	return f
}

// Each configuration can read a part of what the scope lists. Together they have to read all of it.
func TestAnOperationOverAllRuns(t *testing.T) {
	op := func(ok int, lacks ...string) contract.OperationCoverage {
		return contract.OperationCoverage{Op: "Query.organization", OK: ok, FieldsMissing: lacks}
	}
	for name, c := range map[string]struct {
		seen []contract.OperationCoverage
		want string
	}{
		"both fields in two runs":     {[]contract.OperationCoverage{op(1, "a"), op(1, "b")}, ""},
		"a field that nobody reads":   {[]contract.OperationCoverage{op(1, "a", "b"), op(1, "b")}, "none with b"},
		"a run that does not call it": {[]contract.OperationCoverage{op(0, "a", "b"), op(1)}, ""},
		"called and never right":      {[]contract.OperationCoverage{op(0), op(0)}, "none"},
	} {
		f := judged(t, c.seen...)
		if err := f.proxy(t.Context()); err != nil {
			t.Fatal(err)
		}
		got := ""
		if list := f.failures["proxy"]; len(list) == 1 && list[0].Kind == "operation-not-exercised" {
			got = list[0].Got
		} else if len(list) > 0 {
			t.Errorf("%s: %+v", name, list)
		}
		if got != c.want {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
}

// An assertion that had nothing to judge has shown nothing.
func TestNothingIsNoSuccess(t *testing.T) {
	f := judged(t)
	f.sum()
	for _, name := range contract.Assertions() {
		if got := f.out.Assertions.Of(name).Result; got != "fail" {
			t.Errorf("%s: %s", name, got)
		}
	}
	if f.out.Result != "failed" {
		t.Error(f.out.Result)
	}
}

func TestTheTokenOfTheAPIRunsOut(t *testing.T) {
	calls, logins := 0, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("Authorization") != "Bearer token-2" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"data": [{"name": "page ` + r.URL.Query().Get("page") + `"}], "totalPages": 2}`))
	}))
	defer srv.Close()
	var seen []string
	a := newAPI(srv.URL, func(context.Context) (string, error) { logins++; return "token-" + string(rune('0'+logins)), nil }, func(s string) { seen = append(seen, s) })
	list, err := a.subjectTemplates(t.Context())
	if err != nil || len(list) != 2 || list[1].Name != "page 2" {
		t.Errorf("%v, %v", list, err)
	}
	if calls != 3 || !slices.Equal(seen, []string{"token-1", "token-2"}) {
		t.Errorf("%d calls with %v", calls, seen)
	}
}

// An error does not repeat what the API answered: it can hold what was sent.
func TestAnErrorOfTheAPI(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "something private", http.StatusBadRequest)
	}))
	defer srv.Close()
	a := newAPI(srv.URL, func(context.Context) (string, error) { return "a-token", nil }, func(string) {})
	_, err := a.components(t.Context())
	if e, ok := errors.AsType[*statusError](err); !ok || e.status != http.StatusBadRequest || strings.Contains(err.Error(), "private") {
		t.Error(err)
	}
}

func TestMaskedLines(t *testing.T) {
	m := &masker{}
	m.add("a-long-secret", "a-long-secret-with-more", "short")
	var out bytes.Buffer
	w := m.writer(&out)
	for _, part := range []string{"one a-long-", "secret two\nshort a-long-secret-with-", "more\nAuthorization: Bearer ghp_", "0123456789abcdefghijABCDEFGHIJ012345\nlast a-long-sec", "ret"} {
		if n, err := w.Write([]byte(part)); n != len(part) || err != nil {
			t.Fatal(n, err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	for _, bad := range []string{"a-long", "with-more", "0123456789abc"} {
		if strings.Contains(got, bad) {
			t.Errorf("%q is in %q", bad, got)
		}
	}
	if !strings.HasPrefix(got, "one ") || !strings.Contains(got, " two\nshort ") || !strings.Contains(got, "\nlast ") {
		t.Errorf("harmless text is gone: %q", got)
	}
}

func TestLastErrors(t *testing.T) {
	log := "2026 [INFO] a\n2026 [ERROR] one\nError: two\n2026 [ERROR] " + strings.Repeat("x", 600) + "\npanic: four\n"
	got, all := lastErrors(log)
	if all != 4 || len(got) != 3 || got[0] != "Error: two" || len(got[1]) != 503 || got[2] != "panic: four" {
		t.Errorf("%q", got)
	}
	if got, all := lastErrors("fine\n"); got == nil || len(got) != 0 || all != 0 {
		t.Errorf("%#v", got)
	}
}

// An emulator with an older kit refuses a field of check that it does not know, and none reads any of it.
func TestSeedLeavesTheCheckOut(t *testing.T) {
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		body = []byte(strings.Join(strings.Fields(string(body)), ""))
	}))
	defer srv.Close()
	s := place(t, "a/pass", " { team: [{ key: example-org/team-1, merge: { id: 12345678901234567 } }] }", "")
	if err := newEmulator(srv.URL).seed(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	if got := string(body); strings.Contains(got, "check") || !strings.Contains(got, "12345678901234567") || !strings.Contains(got, `"extends":"baseline"`) {
		t.Error(got)
	}
	if err := newEmulator(srv.URL).seed(t.Context(), &scenario{doc: &contract.Scenario{Extends: "baseline"}}); err != nil || !strings.Contains(string(body), `"state":{}`) {
		t.Error(string(body), err)
	}
}
