package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/e2e/stack"
)

func TestE2ERunBeforeItStarts(t *testing.T) {
	all := []string{"e2e", "run", "--root", t.TempDir(), "--manifest", "a", "--plugin", "b", "--policies", "c", "--out", filepath.Join(t.TempDir(), "out")}
	for name, c := range map[string]struct {
		args []string
		code int
		want string
	}{
		"no stack":               {all, exitInfra, "no end-to-end stack is up"},
		"no plan":                {[]string{"e2e", "run", "--plugin", "b", "--policies", "c", "--out", "d"}, exitUsage, "--manifest is required"},
		"no policies":            {[]string{"e2e", "run", "--manifest", "a", "--plugin", "b", "--out", "d"}, exitUsage, "--policies is required"},
		"a wait that is no wait": {append(all, "--wait", "-1s"), exitUsage, "cannot be negative"},
		"a mode that is none":    {append(all, "--mode", "trap"), exitUsage, "--mode is endpoint or forward"},
		"the mode forward":       {append(all, "--mode", "forward"), exitInfra, "no end-to-end stack is up"},
	} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			err := run(c.args, env{stdout: &out, stderr: &out})
			if exitCode(err) != c.code || err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("exit code %d, %v", exitCode(err), err)
			}
		})
	}
}

// The stack is another run's. This one says whose, and touches nothing.
func TestE2ERunOnAStackThatIsInUse(t *testing.T) {
	root, out := t.TempDir(), filepath.Join(t.TempDir(), "out")
	if err := os.Mkdir(filepath.Join(root, "emu"), 0o755); err != nil {
		t.Fatal(err)
	}
	release, err := stack.Lock(root, "the first run")
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"e2e", "run", "--root", root, "--manifest", "a", "--plugin", "b", "--policies", "c", "--out", out}
	var said bytes.Buffer
	err = run(args, env{stdout: &said, stderr: &said})
	if exitCode(err) != exitInfra || !strings.Contains(err.Error(), "is in use by the first run") {
		t.Errorf("exit code %d, %v", exitCode(err), err)
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
	if err = run(args, env{stdout: &said, stderr: &said}); exitCode(err) != exitInfra || !strings.Contains(err.Error(), "no end-to-end stack is up") {
		t.Errorf("after it: exit code %d, %v", exitCode(err), err)
	}
}

func TestWhatAnE2ERunPrints(t *testing.T) {
	r := &contract.E2EReport{Result: "failed", Failures: []contract.E2EFailure{
		{Kind: "evidence-state", Round: 2, Repo: "plugin-x-policies", Check: "a", Expected: "satisfied", Got: "not-satisfied", Facts: map[string]any{"run": "token"}},
		{Kind: "evidence-state", Round: 1, Check: "a", Expected: "satisfied", Got: "not-satisfied", Facts: map[string]any{"run": "token", "repeat": true}},
		{Kind: "gate", Reason: "errors", Round: 1, Facts: map[string]any{"op": "Query.organization", "why": "not said twice"}},
		{Kind: "proxy-verdict", Round: 1, Expected: "ok", Got: "unknown-operation", Facts: map[string]any{"op": "", "why": "unknown-operation: GET /orgs/a/hooks, once"}},
		{Kind: "build-failed", Repo: "plugin-x", Facts: map[string]any{"step": "opa test policies", "log": "build/plugin-x.log"}},
		{Kind: "page-not-followed", Expected: "a call", Got: "none, and no answer said that there is one", Facts: map[string]any{"op": "a", "pagination": "page-param"}},
		{Kind: "page-not-followed", Expected: "a call", Got: "none, and no answer said that there is one", Facts: map[string]any{"op": "b", "pagination": "link-header"}},
		{Kind: "page-not-followed", Expected: "a call", Got: "none, and an answer said that there is one", Facts: map[string]any{"op": "c", "pagination": "page-param"}},
		{Kind: "proxy-escape", Round: 1, Facts: map[string]any{"host": "api.github.com:443", "why": "not said twice", "hint": "harness.yaml has this host"}},
		{Kind: "proxy-escape", Round: 1, Facts: map[string]any{"host": "other.example.com:443", "why": "not said twice"}},
		{Kind: "proxy-escape", Round: 2, Facts: map[string]any{"host": "api.github.com:443", "hint": "harness.yaml has this host"}},
	}}
	r.Checks.Total, r.Checks.Passed = 2, 1
	r.Notes = []string{"one"}
	var out bytes.Buffer
	if code := exitCode(env{stdout: &out}.sayE2E(r, "OUT")); code != exitGate {
		t.Errorf("exit code %d", code)
	}
	want := `evidence-state, round 2, run token, plugin-x-policies, a: want satisfied, got not-satisfied
evidence-state, round 1, run token, again, a: want satisfied, got not-satisfied
gate (errors), round 1, op Query.organization
proxy-verdict, round 1, unknown-operation: GET /orgs/a/hooks, once: want ok, got unknown-operation
build-failed, plugin-x, step opa test policies, log build/plugin-x.log
page-not-followed, op a: want a call, got none, and no answer said that there is one. The emulator does not split such a list, because a client may count its pages. When the plugin does turn them, a scenario needs more objects than it asks for on a page, or config in e2e/plugin.yaml a smaller page
page-not-followed, op b: want a call, got none, and no answer said that there is one. When the plugin does turn the pages, no list was long enough: some scenario or the baseline needs two objects in it, and more than the plugin asks for on a page when it is one that the emulator does not split
page-not-followed, op c: want a call, got none, and an answer said that there is one
proxy-escape, round 1, host api.github.com:443. harness.yaml has this host
proxy-escape, round 1, host other.example.com:443
proxy-escape, round 2, host api.github.com:443
failed: 1 of 2 checks passed, 11 failures, 1 notes, see OUT/e2e-report.json
`
	if out.String() != want {
		t.Errorf("got\n%s\nwant\n%s", out.String(), want)
	}
	r = &contract.E2EReport{Result: "passed"}
	if code := exitCode(env{stdout: &out}.sayE2E(r, "OUT")); code != 0 {
		t.Errorf("a run that passed ends with %d", code)
	}
}

func TestABuildGetsNoCredential(t *testing.T) {
	got := withoutCredentials([]string{"PATH=/bin", "GITHUB_TOKEN=a", "AWS_PROFILE=b", "GOFLAGS=-mod=mod", "NPM_PASSWORD=c"})
	if !slices.Equal(got, []string{"PATH=/bin", "GOFLAGS=-mod=mod"}) {
		t.Errorf("%q", got)
	}
}
