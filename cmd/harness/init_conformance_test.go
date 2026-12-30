package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/madeup"
)

func TestInitConformance(t *testing.T) {
	t.Parallel()
	plan, online := vendorPlan(t)
	root := pluginRepo(t)
	e := env{ctx: t.Context(), tidy: tidyOffline, environ: offline(), stdout: new(output), stderr: new(output), transport: online}
	if err := run([]string{"init", "emulator", "--root", root, "--plugin", "plugin-github-settings", "--manifest", plan, "--commit", strings.Repeat("1", 40), "--operations", restOperations, "--harness", "../.."}, e); err != nil {
		t.Fatalf("%v\n%s", err, e.stderr)
	}
	dir := filepath.Join(root, "emulator")
	const secret = "the builder's own case"
	if err := os.WriteFile(filepath.Join(dir, "conformance", "cases.yaml"), []byte("# "+secret), 0o644); err != nil {
		t.Fatal(err)
	}

	// Somebody else's suite, apart from the emulator.
	out := filepath.Join(t.TempDir(), "validate")
	apart := []string{"init", "conformance", "--from-emulator", dir, "--out", out}
	if err := run(apart, e); err != nil {
		t.Fatalf("%v\n%s", err, e.stderr)
	}
	got := contents(t, out)
	for _, want := range []string{"go.mod", "go.sum", "suite_test.go", "cases.yaml", "proposal.yaml", "contract/scope.json", "contract/spec.lock", "contract/harness.yaml", "contract/spec/rest.json"} {
		if got[want] == "" {
			t.Errorf("there is no %s", want)
		}
	}
	for name, text := range got {
		if strings.Contains(text, secret) {
			t.Errorf("%s has what the builder wrote", name)
		}
	}
	stderr := new(output)
	e.stderr = stderr
	if err := run([]string{"conformance", "run", "--dir", dir, "--suite", out}, e); exitCode(err) != 1 || !strings.Contains(stderr.String(), "0 of 5 cases passed") {
		t.Errorf("exit code %d with %s", exitCode(err), stderr)
	}
	if err := run(apart, e); exitCode(err) != 2 || !strings.Contains(err.Error(), "is there already") {
		t.Errorf("a second time: %v", err)
	}

	// A failure leaves nothing.
	broken := e
	broken.tidy = func(string) error { return errors.New("no modules") }
	left := filepath.Join(t.TempDir(), "validate")
	if err := run([]string{"init", "conformance", "--from-emulator", dir, "--out", left}, broken); err == nil || !strings.Contains(err.Error(), "no modules") {
		t.Errorf("got %v", err)
	}
	if _, err := os.Lstat(left); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a suite that is not complete stays: %v", err)
	}

	// In the emulator's own folder nothing that is there changes, and what is missing is written.
	stdout := new(output)
	e.stdout = stdout
	inside := []string{"init", "conformance", "--dir", dir}
	if err := run(inside, e); err != nil {
		t.Fatal(err)
	}
	if text := contents(t, dir)["conformance/cases.yaml"]; text != "# "+secret {
		t.Errorf("cases.yaml is %q now", text)
	}
	var proposal struct{ Operations map[string]proposed }
	if err := yaml.Unmarshal([]byte(stdout.String()), &proposal); err != nil || len(proposal.Operations) != 4 || proposal.Operations["orgs/get"].Object == nil {
		t.Errorf("the proposal is %+v, %v", proposal, err)
	}
	if err := os.RemoveAll(filepath.Join(dir, "conformance")); err != nil {
		t.Fatal(err)
	}
	said := new(output)
	e.stdout, e.stderr = said, said
	if err := run(inside, e); err != nil || !strings.HasSuffix(strings.TrimSpace(said.String()), "go mod tidy in "+dir) {
		t.Errorf("the last line is not about go mod tidy: %v, %s", err, said)
	}
	if err := os.RemoveAll(filepath.Join(dir, "conformance")); err != nil {
		t.Fatal(err)
	}
	if err := run(inside, e); err != nil || !strings.Contains(contents(t, dir)["conformance/suite_test.go"], `emulator "example.com/plugin/emulator"`) {
		t.Errorf("the suite was not written: %v", err)
	}
}

func TestInitConformanceRefuses(t *testing.T) {
	for want, args := range map[string][]string{
		"give --dir, or --from-emulator with --out": {"--from-emulator", referenceContract},
		"scope.json": {"--dir", t.TempDir()},
		"go.mod":     {"--dir", copyOfReference(t)},
	} {
		if code, _, stderr := harness(append([]string{"init", "conformance"}, args...)...); code != 2 || !strings.Contains(stderr, want) {
			t.Errorf("%v: exit code %d with %q, want %q", args, code, stderr, want)
		}
	}
	if code, _, stderr := harness("init", "conformance"); code != 2 || !strings.Contains(stderr, "give --dir") {
		t.Errorf("without flags: %d with %q", code, stderr)
	}
}

// copyOfReference is the reference contract in no module.
func copyOfReference(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(referenceContract)); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestWholeNumbersInAProposal(t *testing.T) {
	folder, err := contract.Open(os.DirFS(referenceContract))
	if err != nil {
		t.Fatal(err)
	}
	folder.Scope.Operations = []contract.ScopeOperation{{ID: "large", Spec: "rest", Use: contract.UseRead}}
	folder.Specs["rest"].SubsetData = []byte(`{"openapi": "3.0.3", "info": {"title": "x", "version": "1"}, "components": {"schemas": {"basic-error": {"type": "object"}}}, "paths": {"/large": {"get": {"operationId": "large", "responses": {"200": {"description": "x",
		"content": {"application/json": {"schema": {"type": "object", "properties": {"id": {"type": "integer"}}}, "example": {"id": 217723378}}}}}}}}}`)
	if text, err := proposalOf(folder); err != nil || !strings.Contains(string(text), "id: 217723378\n") {
		t.Errorf("got %s, %v", text, err)
	}
	v := map[string]any{"id": 217723378.0, "list": []any{map[string]any{"n": 1e6}, 0.5}, "large": 1e300}
	whole(v)
	text, err := yaml.Marshal(v)
	if err != nil || string(text) != "id: 217723378\nlarge: 1e+300\nlist:\n    - \"n\": 1000000\n    - 0.5\n" {
		t.Errorf("got %q, %v", text, err)
	}
}

// An operation whose good answers have no body has nothing to propose an object from. It gets the form with the statuses.
func TestTheProposalOfAnswersWithoutABody(t *testing.T) {
	const get = `": { get: { operationId: `
	folder, err := contract.Open(os.DirFS(madeup.Folder(t, madeup.Vendor{Operations: []contract.ScopeOperation{{ID: "isStarred"}, {ID: "isOn"}, {ID: "getThing"}, {ID: "either"}}, Spec: `openapi: 3.0.3
info: { title: t, version: "1" }
paths:
  "/stars/{owner}/{repo}` + get + `isStarred, parameters: [{ name: owner, in: path, required: true, schema: { type: string } }, { name: repo, in: path, required: true, schema: { type: string } }, { name: at, in: query, schema: { type: string } }],
    responses: { "204": { description: yes }, "304": { description: as before }, "401": { description: no }, "404": { description: no, content: { application/json: { schema: { type: object } } } } } } }
  "/on` + get + `isOn, responses: { "202": { description: yes }, "401": { description: no } } } }
  "/thing` + get + `getThing, responses: { "200": { description: ok, content: { application/json: { schema: { type: object } } } }, "404": { description: no } } } }
  "/either` + get + `either, responses: { "200": { description: ok, content: { application/json: { schema: { type: object } } } }, "204": { description: none }, "404": { description: no } } } }
`})))
	if err != nil {
		t.Fatal(err)
	}
	text, err := byStatus(folder)
	if err != nil {
		t.Fatal(err)
	}
	const want = `answers:
  operations:
    isOn:
      answers:
        202: {}
      params: {}
    isStarred:
      answers:
        204:
          repo: REPO-WITH-204
        404:
          repo: REPO-WITH-404
      params:
        owner: OWNER
`
	if _, got, _ := strings.Cut(string(text), "capitals.\n"); got != want {
		t.Errorf("got %s", text)
	}
	_, operations, _ := strings.Cut(want, "answers:\n")
	if _, err := contract.ParseCases("cases.yaml", []byte("apiVersion: harness.ccf.dev/v1alpha1\nkind: ConformanceCases\n"+strings.ReplaceAll(operations, "\n  ", "\n")[2:])); err != nil {
		t.Errorf("nobody can take it over: %v", err)
	}
	if text, err := byStatus(&contract.Folder{}); err != nil || text != nil {
		t.Errorf("without such an operation: %s, %v", text, err)
	}
}
