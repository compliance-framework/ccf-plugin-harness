package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

const examplePlan = "../../contract/testdata/good/github-settings.scope.yaml"

func TestScopeProjectCommand(t *testing.T) {
	out := filepath.Join(t.TempDir(), "emulator", "scope.json")
	commit := strings.Repeat("1", 40)
	project := func(code int, want string, more ...string) *contract.Scope {
		t.Helper()
		got, _, stderr := harness(append([]string{"scope", "project", "--manifest", examplePlan, "--out", out}, more...)...)
		if got != code || !strings.Contains(stderr, want) {
			t.Errorf("%v: exit code %d and %q, want %d and %q", more, got, stderr, code, want)
		}
		scope, err := readFile(out, contract.ParseScope)
		if code == 0 && err != nil {
			t.Error(err)
		}
		return scope
	}
	project(2, "--commit is required")
	project(2, "the plan has no operation orgs/sso", "--commit", commit, "--operations", "orgs/sso")
	project(2, "manifest.commit: must be a commit", "--commit", "main")
	for _, step := range []struct {
		flags []string
		want  int
	}{
		{[]string{"--operations", ""}, 0},
		{[]string{"--operations", "orgs/get, teams/list"}, 2},
		{[]string{"--operations", ""}, 2},
		{[]string{"--operations", "orgs/list-members"}, 3},
		{nil, 6},
	} {
		if got := project(0, "", append(step.flags, "--commit", commit)...); len(got.Operations) != step.want {
			t.Errorf("%v: %d operations, want %d", step.flags, len(got.Operations), step.want)
		}
	}
	plan, err := os.ReadFile(examplePlan)
	if err != nil {
		t.Fatal(err)
	}
	if got := project(0, "", "--commit", commit).Manifest; got != (contract.ScopeSource{Commit: commit, SHA256: contract.Sum(plan)}) {
		t.Errorf("the scope names %+v", got)
	}
}

// twoOperations is the example with a second operation.
var twoOperations = strings.Replace(exampleSpec, `"paths": {`, `"paths": {"/b": {"get": {"operationId": "b/get", "responses": {"200": {"description": "ok"}}}},`, 1)

func TestScopeCheckCommand(t *testing.T) {
	dir := specFolder(t)
	lock := []string{"spec", "pin", "--dir", dir, "--spec", "rest", "--url", "https://example.com/1.json", "--version", "1", "--licence", "MIT", "--licence-text", "https://example.com/LICENSE"}
	if err := run(lock, env{stderr: new(strings.Builder), transport: web{"https://example.com/1.json": twoOperations, "https://example.com/LICENSE": exampleLicence}}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{nil, 2, "give --dir, --manifest or both"},
		{[]string{"--dir", dir, "--operations", ""}, 2, "--operations needs both"},
		{[]string{"--manifest", examplePlan, "--operations", "orgs/get"}, 2, "--operations needs both"},
		{[]string{"--dir", dir}, 0, ""},
		{[]string{"--dir", dir, "--manifest", examplePlan}, 2, "the scope is of plugin-x and the plan of plugin-github-settings"},
	} {
		code, _, stderr := harness(append([]string{"scope", "check"}, tc.args...)...)
		if code != tc.code || !strings.Contains(stderr, tc.want) {
			t.Errorf("%v: exit code %d and %q, want %d and %q", tc.args, code, stderr, tc.code, tc.want)
		}
	}
	scope := filepath.Join(dir, "scope.json")
	data, err := os.ReadFile(scope)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(scope, []byte(strings.Replace(string(data), `"a/get"`, `"c/get"`, 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := harness("scope", "check", "--dir", dir); code != 1 || !strings.Contains(stderr, "c/get is not in the specification rest") {
		t.Errorf("an operation that does not exist: exit code %d and %q", code, stderr)
	}

	// One that the specification has, and that was added to the scope without a new pin.
	added := strings.Replace(string(data), `"operations": [`, `"operations": [{"id": "b/get", "spec": "rest", "use": "read", "docs": "https://example.com", "pagination": "none", "errors": []}, `, 1)
	if err := os.WriteFile(scope, []byte(added), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := harness("scope", "check", "--dir", dir); code != 1 || !strings.Contains(stderr, "spec/rest.json: does not have b/get") {
		t.Errorf("an operation that was not pinned: exit code %d and %q", code, stderr)
	}
}

// An emulator of the plan with no operation yet, which needs no download, checked with the command.
func TestScopeCheckOfAFolderAndItsPlan(t *testing.T) {
	dir := t.TempDir()
	config := `{apiVersion: harness.ccf.dev/v1alpha1, kind: HarnessConfig, routes: [], requiredResponseHeaders: [], undeclaredParams: [],
 errorEnvelope: {schema: "#/components/schemas/error", template: {message: "{{.Message}}"}}, rateLimit: {status: 429, headers: {limit: a, remaining: b, reset: c}}}`
	if err := os.WriteFile(filepath.Join(dir, "harness.yaml"), []byte(config), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"scope", "project", "--manifest", examplePlan, "--commit", strings.Repeat("1", 40), "--out", filepath.Join(dir, "scope.json"), "--operations", ""}, 0, ""},
		{[]string{"spec", "pin", "--dir", dir}, 0, ""},
		{[]string{"scope", "check", "--dir", dir, "--manifest", examplePlan, "--operations", ""}, 0, ""},
		{[]string{"scope", "check", "--dir", dir, "--manifest", examplePlan}, 1, "orgs/get of the plan is missing"},
	} {
		if code, _, stderr := harness(tc.args...); code != tc.code || !strings.Contains(stderr, tc.want) {
			t.Errorf("%v: exit code %d and %q, want %d and %q", tc.args, code, stderr, tc.code, tc.want)
		}
	}
}
