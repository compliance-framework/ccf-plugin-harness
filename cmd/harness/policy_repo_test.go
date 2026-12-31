package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/policy"
)

// policyRepoFlags makes a policy repo with the policy and the scenarios of the example, and beside it a checkout of its plugin.
func policyRepoFlags(t *testing.T) (repo string, flags []string) {
	t.Helper()
	repo, plugin := t.TempDir(), t.TempDir()
	read := func(file string) string {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	writeText(t, filepath.Join(repo, "policies/org_settings_reviewed.rego"), read(policyExample+"/policies/org_settings_reviewed.rego"), 0o600)
	writeText(t, filepath.Join(repo, "scenarios/checks.json"), strings.Replace(read(policyExample+"/scenarios/checks.json"), `"plugin-example"`, `"plugin-reference"`, 1), 0o600)
	for to, from := range map[string]string{"pass": "saturday-in-time", "fail": "saturday-late", "unreadable": "other-org-forbidden"} {
		writeText(t, filepath.Join(repo, "scenarios/org_settings_reviewed", to+".yaml"), read(policyExample+"/scenarios/"+from+".yaml"), 0o600)
	}
	if err := os.CopyFS(plugin, os.DirFS(policyExample+"/plugin")); err != nil {
		t.Fatal(err)
	}
	emulator, err := filepath.Abs(referenceContract)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(emulator, filepath.Join(plugin, "emulator")); err != nil {
		t.Fatal(err)
	}
	return repo, []string{"--repo", repo, "--plugin", plugin}
}

// sourcesOf is an evaluator that has read these files.
func sourcesOf(t *testing.T, sources string) {
	t.Helper()
	bin := t.TempDir()
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	writeText(t, filepath.Join(bin, policy.Program), `#!/bin/sh
if [ "$1" = version ]; then echo '{"protocol":6}'; else cat >/dev/null; echo '{"protocol":6,"bundles":{"b":`+sources+`},"evaluations":[]}'; fi
`, 0o755)
}

const exampleSource = `"org_settings_reviewed.rego":{"package":"compliance_framework.org_settings_reviewed","violations":["review_overdue"],"open":false}`

// What is missing is said before anything is built, and in a workflow of GitHub at the file it is about.
func TestPolicyTestSaysWhatIsMissing(t *testing.T) {
	repo, flags := policyRepoFlags(t)
	test := func(environ ...string) (int, string) {
		var said bytes.Buffer
		err := run(append([]string{"policy", "test"}, flags...), env{environ: append(os.Environ(), environ...), stdin: strings.NewReader(""), stdout: &said, stderr: &said})
		return exitCode(err), said.String()
	}
	sourcesOf(t, `{"packages":{},"sources":{`+exampleSource+`,"new.rego":{"package":"compliance_framework.new","violations":["late"],"open":false}}}`)
	code, said := test("GITHUB_ACTIONS=")
	if want := "harness: policies/new.rego: needs scenarios/new/pass.yaml, fail.yaml and unreadable.yaml. `harness init scenarios new` creates"; code != 1 || !strings.Contains(said, want) || strings.Contains(said, "building") {
		t.Errorf("exit code %d with %s, want %q", code, said, want)
	}
	code, said = test("GITHUB_ACTIONS=true")
	if want := "::error file=policies/new.rego::policies/new.rego: needs scenarios/new/pass.yaml"; code != 1 || !strings.Contains(said, want) {
		t.Errorf("exit code %d with %s, want %q", code, said, want)
	}

	if code, _, stderr := harness(append(append([]string{"init", "scenarios"}, flags...), "new")...); code != 0 || !strings.Contains(stderr, "wrote scenarios/new/unreadable.yaml") || !strings.Contains(stderr, "run `harness policy test new`") {
		t.Fatalf("exit code %d with %s", code, stderr)
	}
	code, said = test("GITHUB_ACTIONS=true")
	if want := "::error file=scenarios/new/fail.yaml,line=5::"; code != 1 || !strings.Contains(said, want) || strings.Contains(said, "needs") {
		t.Errorf("exit code %d with %s, want %q", code, said, want)
	}

	sourcesOf(t, `{"packages":{},"sources":{},"problem":{"code":"rego_parse_error","message":"100% no","file":"new.rego","row":4}}`)
	code, said = test("GITHUB_ACTIONS=true")
	if want := "::error file=policies/new.rego,line=4::policies/new.rego:4: rego_parse_error: 100%25 no\n"; code != 1 || !strings.Contains(said, want) {
		t.Errorf("exit code %d with %s, want %q", code, said, want)
	}
	if _, err := os.Stat(filepath.Join(repo, "scenarios/new")); err != nil {
		t.Error(err)
	}
}

func TestPolicyTestRefuses(t *testing.T) {
	sourcesOf(t, `{"packages":{},"sources":{`+exampleSource+`}}`)
	for want, change := range map[string]func(repo string, flags []string) []string{
		"--plugin is required": func(_ string, flags []string) []string { return flags[:2] },
		"there is no policy":   func(_ string, flags []string) []string { return append(flags, "other") },
		"--policies: ":         func(_ string, flags []string) []string { return append(flags, "--policies", "nowhere") },
		"has no emulator":      func(repo string, flags []string) []string { return []string{"--repo", repo, "--plugin", repo} },
		"is a checkout of plugin-reference, and scenarios/checks.json names plugin-example": func(repo string, flags []string) []string {
			data, err := os.ReadFile(policyExample + "/scenarios/checks.json")
			if err != nil {
				t.Fatal(err)
			}
			writeText(t, filepath.Join(repo, "scenarios/checks.json"), string(data), 0o600)
			return flags
		},
	} {
		repo, flags := policyRepoFlags(t)
		if code, _, stderr := harness(append([]string{"policy", "test"}, change(repo, flags)...)...); code != 2 || !strings.Contains(stderr, want) {
			t.Errorf("exit code %d with %s, want %q", code, stderr, want)
		}
	}
}

func TestPolicyTestBuildsTheEmulatorThatThePluginNames(t *testing.T) {
	plugin := t.TempDir()
	for dir, says := range map[string]string{"emulator": "plain", "integration": "with downloads"} {
		writeText(t, filepath.Join(plugin, dir, "go.mod"), "module example.com/"+dir+"\n\ngo 1.25\n", 0o600)
		writeText(t, filepath.Join(plugin, dir, "cmd/main.go"), "package main\n\nfunc main() { print(\""+says+"\") }\n", 0o600)
	}
	p := &policyRepo{env: env{environ: os.Environ(), stderr: io.Discard}, plugin: plugin}
	for main, want := range map[string]string{"": "plain", "integration/cmd": "with downloads"} {
		binary := filepath.Join(t.TempDir(), "emulator")
		if err := p.buildEmulatorOf(t.Context(), main, binary); err != nil {
			t.Fatal(err)
		}
		if said, err := exec.Command(binary).CombinedOutput(); err != nil || string(said) != want {
			t.Errorf("%q builds the one that says %q, want %q: %v", main, said, want, err)
		}
	}
	if err := p.buildEmulatorOf(t.Context(), "nowhere", "emulator"); err == nil || !strings.Contains(err.Error(), "e2e/plugin.yaml: emulator: nowhere does not build") {
		t.Errorf("a folder that is not there gives %v", err)
	}
}

func TestTheCommitOfAVersion(t *testing.T) {
	for own, want := range map[string]string{"v0.1.1-0.20261230130319-9020540503d4": "9020540503d4", "v0.0.0-20261230130319-9020540503d4": "9020540503d4",
		"v0.1.1-0.20261230130319-9020540503d4+dirty": "", "(devel)": "", "": ""} {
		if got, err := (env{}).commitOfVersion(t.Context(), own); got != want || (err == nil) != (want != "") {
			t.Errorf("%q gives %q, %v", own, got, err)
		}
	}
}

func TestWhichExitCodeCounts(t *testing.T) {
	for _, tc := range [][3]int{{0, 0, 0}, {0, 1, 1}, {1, 3, 3}, {3, 2, 2}, {3, 1, 3}} {
		if got := worse(tc[0], tc[1]); got != tc[2] {
			t.Errorf("%v gives %d", tc, got)
		}
	}
}

// The whole of it, with everything that it builds but the agent.
func TestPolicyTestWithTheAgent(t *testing.T) {
	agent := os.Getenv(withAgent)
	if agent == "" {
		t.Skipf("%s names no program of the CCF agent, so nothing here ran with one", withAgent)
	}
	short, err := os.MkdirTemp("", "h") // t.TempDir is too long for the socket of a plugin on a Mac
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(short) })
	bin := t.TempDir()
	t.Setenv("TMPDIR", short)
	goBuild(t, "../../policycheck", "./harness-policy", filepath.Join(bin, policy.Program))
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	repo, flags := policyRepoFlags(t)
	test := func(more ...string) (int, string) {
		var said bytes.Buffer
		err := run(append(append([]string{"policy", "test", "--agent", agent}, flags...), more...), env{environ: append(os.Environ(), "GITHUB_ACTIONS="), stdin: strings.NewReader(""), stdout: &said, stderr: &said})
		return exitCode(err), said.String()
	}
	kept := func() []string {
		list, err := filepath.Glob(filepath.Join(os.TempDir(), "harness-policy-test-*"))
		if err != nil {
			t.Fatal(err)
		}
		return list
	}
	code, said := test()
	if code != 0 || !strings.Contains(said, "harness: scenarios/org_settings_reviewed/fail.yaml: org_settings_reviewed is not-satisfied") || !strings.Contains(said, "5 of 5 scenarios as expected") {
		t.Errorf("exit code %d with %s", code, said)
	}
	if list := kept(); len(list) > 0 {
		t.Errorf("it left %v", list)
	}
	// What the policies need in the plugin's configuration comes from their repo: here an organization that the scenarios are not about.
	needs := "apiVersion: harness.ccf.dev/v1alpha1\nkind: PolicyPlugin\nversion: v1.0.0\nconfig: { organizations: %s }\n"
	writeText(t, filepath.Join(repo, contract.PolicyPluginFile), fmt.Sprintf(needs, "other-org"), 0o600)
	if code, said = test("--out", t.TempDir()); code == 0 || strings.Contains(said, "fail.yaml: org_settings_reviewed is not-satisfied") {
		t.Errorf("without its organization: exit code %d with %s", code, said)
	}
	writeText(t, filepath.Join(repo, contract.PolicyPluginFile), fmt.Sprintf(needs, `"other-org,example-org"`), 0o600)
	if code, said = test(); code != 0 {
		t.Errorf("with its organization: exit code %d with %s", code, said)
	}
	if err := os.Remove(filepath.Join(repo, contract.PolicyPluginFile)); err != nil {
		t.Fatal(err)
	}
	// A policy that reads a field which the plugin does not send.
	replaceIn(t, filepath.Join(repo, "policies/org_settings_reviewed.rego"), "input.updated_at", "input.updated")
	code, said = test("--log-level", "debug")
	if want := "harness: scenarios/org_settings_reviewed/fail.yaml: org_settings_reviewed is satisfied, and the scenario expects not-satisfied. "; code != 1 || !strings.Contains(said, want) || strings.Count(said, debugWarning) != 1 {
		t.Errorf("exit code %d with %s, want %q", code, said, want)
	}
	_, after, _ := strings.Cut(said, "The input that the policies got is in ")
	inputs, _, _ := strings.Cut(after, "\n")
	if list, err := os.ReadDir(inputs); err != nil || len(list) == 0 {
		t.Errorf("no input is in %q: %v", inputs, err)
	}
	replaceIn(t, filepath.Join(repo, "policies/org_settings_reviewed.rego"), "input.updated)", "input.updated_at)")
	// A plugin that takes a 404 for an answer, and unreadable.yaml has a 403.
	replaceIn(t, filepath.Join(flags[3], "main.go"), "resp.StatusCode != http.StatusOK", "resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotFound")
	code, said = test()
	if want := "harness: scenarios/org_settings_reviewed/unreadable.yaml: org_settings_reviewed is satisfied when the call under faults fails with 404 "; code != 1 || !strings.Contains(said, want) || !strings.Contains(said, "4 of 5 scenarios as expected") {
		t.Errorf("exit code %d with %s, want %q", code, said, want)
	}
	// Its author says that all is well then.
	unreadable, err := os.ReadFile(filepath.Join(repo, "scenarios/org_settings_reviewed/unreadable.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.NewReplacer("status: 403", "status: 404", "outcome: not-sent", "outcome: pass", "  agent: fails", "  #").Replace(string(unreadable))
	writeText(t, filepath.Join(repo, "scenarios/org_settings_reviewed/pass-404.yaml"), text, 0o600)
	if code, said = test(); code != 0 || !strings.Contains(said, "5 of 5 scenarios as expected") {
		t.Errorf("exit code %d with %s", code, said)
	}
}

// A refusal has several statuses, and unreadable.yaml has one of them.
func TestOtherStatuses(t *testing.T) {
	scope := &contract.Scope{Operations: []contract.ScopeOperation{{ID: "a", Errors: []int{401, 403, 404, 422}}, {ID: "b", Errors: []int{403}}, {ID: "q", Errors: []int{401}}}}
	fault := func(op, kind string, status int) contract.Fault {
		return contract.Fault{Op: op, Kind: kind, Status: status, Code: "own"} // which only its own status has
	}
	one := func(file string, faults ...contract.Fault) checkScenario {
		return checkScenario{file: "scenarios/x/" + file, check: contract.PolicyOfRepo{ID: "x"}, scenario: &contract.Scenario{Faults: faults}}
	}
	for name, tc := range map[string]struct {
		list []checkScenario
		want string // the statuses of the faults, in each scenario that is added
	}{
		"the others":             {[]checkScenario{one("unreadable.yaml", fault("a", "status", 403))}, "[401] [404]"},
		"of an error":            {[]checkScenario{one("unreadable.yaml", fault("a", "server-error", 500))}, "[401] [403] [404]"},
		"what each can have":     {[]checkScenario{one("unreadable.yaml", fault("a", "status", 403), fault("b", "status", 403))}, "[401 403] [404 403]"},
		"nothing else":           {[]checkScenario{one("unreadable.yaml", fault("q", "status", 401))}, ""},
		"no status":              {[]checkScenario{one("unreadable.yaml", fault("a", "disconnect", 0))}, ""},
		"by the credential":      {[]checkScenario{one("unreadable.yaml")}, ""},
		"another file":           {[]checkScenario{one("fail.yaml", fault("a", "status", 403))}, ""},
		"one with its own file":  {[]checkScenario{one("pass-404.yaml", fault("a", "status", 404)), one("unreadable.yaml", fault("a", "status", 403))}, "[401]"},
		"that of another policy": {[]checkScenario{{check: contract.PolicyOfRepo{ID: "y"}, scenario: &contract.Scenario{Faults: []contract.Fault{fault("a", "status", 404)}}}, one("unreadable.yaml", fault("a", "status", 403))}, "[401] [404]"},
	} {
		before := fmt.Sprint(tc.list[len(tc.list)-1].scenario.Faults)
		var got []string
		for _, s := range withOtherStatuses(tc.list, scope) {
			if s.status == 0 {
				continue
			}
			var all []int
			for i, f := range s.scenario.Faults {
				all = append(all, f.Status)
				if changed := f.Status == s.status; changed != (f.Code == "") && f.Status != tc.list[len(tc.list)-1].scenario.Faults[i].Status {
					t.Errorf("%s: the status %d has the code %q", name, f.Status, f.Code)
				}
			}
			got = append(got, fmt.Sprint(all))
		}
		if strings.Join(got, " ") != tc.want || fmt.Sprint(tc.list[len(tc.list)-1].scenario.Faults) != before {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

func replaceIn(t *testing.T, file, old, with string) {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil || !strings.Contains(string(data), old) {
		t.Fatalf("%s has no %q: %v", file, old, err)
	}
	writeText(t, file, strings.ReplaceAll(string(data), old, with), 0o600)
}
