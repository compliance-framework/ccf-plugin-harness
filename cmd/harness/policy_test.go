package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	only "github.com/compliance-framework/ccf-plugin-harness/internal/offline"
	"github.com/compliance-framework/ccf-plugin-harness/internal/refemu/handlers"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/policy"
)

const policyExample = "../../examples/policy-check"

func writeText(t *testing.T, file, text string, mode fs.FileMode) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(text), mode); err != nil {
		t.Fatal(err)
	}
	return file
}

// orgScenario is a scenario for the policy of the example. more is what comes after the check's outcome; empty: a subject
// and a state that say nothing special.
func orgScenario(t *testing.T, outcome, more string) string {
	t.Helper()
	if more == "" {
		more = ", subject: { organization: example-org } }\nstate: { organization: [{ key: example-org, merge: { updated_at: \"2026-01-11T09:00:00Z\" } }] }"
	}
	return writeText(t, filepath.Join(t.TempDir(), "one.yaml"), `
apiVersion: harness.ccf.dev/v1alpha1
kind: Scenario
metadata: { name: one, description: One }
extends: baseline
check: { id: org_settings_reviewed, outcome: `+outcome+more+"\n", 0o600)
}

func readPolicyReport(t *testing.T, out string) *contract.PolicyReport {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(out, contract.PolicyReportFile))
	if err != nil {
		t.Fatal(err)
	}
	r, err := contract.ParsePolicyReport(contract.PolicyReportFile, data)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// refemuFlags starts the reference emulator, and gives the flags of a policy check on it but the programs.
func refemuFlags(t *testing.T) []string {
	t.Helper()
	creds := filepath.Join(t.TempDir(), "creds.json")
	handler, err := refemuWith(creds)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return []string{"policy", "check", "--contract", referenceContract, "--upstream", server.URL, "--creds", creds, "--manifest", policyExample + "/scope.yaml"}
}

// refemuWith makes the reference emulator, which writes its credentials to a file at once.
func refemuWith(creds string) (http.Handler, error) {
	s, err := kit.New(os.DirFS(referenceContract), kit.WithCredsFile(creds))
	if err != nil {
		return nil, err
	}
	handlers.Register(s)
	return s.Handler(), nil
}

// The credentials of an emulator that ran before are there, and the new one comes up while the check waits.
func TestPolicyCheckBesideAnEmulatorThatStartsAgain(t *testing.T) {
	bin := t.TempDir()
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	writeText(t, filepath.Join(bin, policy.Program), quietEvaluator, 0o755)
	agent := writeText(t, filepath.Join(bin, "agent"), "#!/bin/sh\nexit 4\n", 0o755)
	flags := append(refemuFlags(t), "--agent", agent, "--plugin", agent, "--policies", policyExample+"/policies", "--config", policyExample+"/plugin/e2e/plugin.yaml", "--out", filepath.Join(t.TempDir(), "out"))
	address, creds := only.Unused(t), flags[slices.Index(flags, "--creds")+1]
	flags[slices.Index(flags, "--upstream")+1] = "http://" + address
	served := make(chan *httptest.Server, 1)
	time.AfterFunc(300*time.Millisecond, func() {
		handler, err := refemuWith(creds)
		l, listenErr := net.Listen("tcp", address)
		if err := errors.Join(err, listenErr); err != nil {
			t.Error(err)
			served <- nil
			return
		}
		server := httptest.NewUnstartedServer(handler)
		_ = server.Listener.Close()
		server.Listener = l
		server.Start()
		served <- server
	})
	var said strings.Builder
	err := run(append(flags, orgScenario(t, "pass", "")), env{environ: os.Environ(), stdin: strings.NewReader(""), stdout: io.Discard, stderr: &said})
	if server := <-served; server != nil {
		server.Close()
	}
	if !strings.Contains(said.String(), "the agent failed: exit status 4") {
		t.Errorf("the agent was not reached: %v with %s", err, said.String())
	}
}

// What is wrong with a command line or a file is said before any agent starts, with the exit code 2.
func TestPolicyCheckRefuses(t *testing.T) {
	bin := t.TempDir()
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	program := writeText(t, filepath.Join(t.TempDir(), "agent"), "#!/bin/sh\necho it-ran >&2\nexit 9\n", 0o755)
	evaluator := func(answer string) {
		writeText(t, filepath.Join(bin, policy.Program), "#!/bin/sh\n"+answer+"\n", 0o755)
	}
	const good = `if [ "$1" = version ]; then echo '{"protocol":6,"version":""}'; else cat >/dev/null; echo '{"protocol":6,"bundles":{},"evaluations":[]}'; fi`
	config, right := policyExample+"/plugin/e2e/plugin.yaml", orgScenario(t, "pass", "")
	flags := refemuFlags(t)
	base := map[string]string{"agent": program, "plugin": program, "policies": policyExample + "/policies", "config": config, "run": "token"}
	for name, tc := range map[string]struct {
		evaluator string
		flag, to  string // one that is another than in base; "-" leaves it out
		scenarios []string
		code      int
		want      string
	}{
		"an empty run":            {good, "run", "", []string{right}, 2, "--run is empty"},
		"an empty public URL":     {good, "public-url", "", []string{right}, 2, "--public-url is empty"},
		"an empty bundle":         {good, "policies", "", []string{right}, 2, "is empty"},
		"no bundle":               {good, "policies", "-", []string{right}, 2, "--policies is required"},
		"a bundle that is absent": {good, "policies", "nowhere", []string{right}, 2, "nowhere"},
		"a release without policies/": {good, "policies", policyBundle(t, "/late", "{}"), []string{right}, 2, "has no folder policies/, and an agent looks nowhere else in a release that it downloads, so it cannot load this one. " +
			"Build it with `opa build policies` in the folder above, without -b"},
		"another run": {good, "run", "other", []string{right}, 2, "has no run other"},
		"no agent":    {good, "agent", "/nowhere/agent", []string{right}, 2, "--agent"},
		"no scenario": {good, "", "", nil, 2, "name the scenarios"},
		"a scenario without a check": {good, "", "", []string{right, writeText(t, filepath.Join(t.TempDir(), "x.yaml"),
			"apiVersion: harness.ccf.dev/v1alpha1\nkind: Scenario\nmetadata: { name: x, description: X }\nextends: baseline\nfaults: [{ kind: latency, op: orgs/get, delay: 1ms }]\n", 0o600)}, 2, "has no check"},
		"a check that is not planned": {good, "", "", []string{strings.TrimSpace(replaced(t, right, "org_settings_reviewed", "other"))}, 2, "the plan has no check other"},
		"no evaluator":                {"", "", "", []string{right}, 2, "there is no harness-policy beside this program or in PATH"},
		"another protocol":            {`echo '{"protocol":1,"version":"v9.0.0"}'`, "", "", []string{right}, 2, "is of another version (v9.0.0) than this harness (no release, protocol 6)"},
		"one that is no release":      {`echo '{"protocol":1,"commit":"0123456789abcdef"}'`, "", "", []string{right}, 2, "is of another version (no release, commit 0123456789ab, protocol 1) than this harness (no release, protocol 6)"},
		"no version":                  {`echo hello`, "", "", []string{right}, 2, "does not say its version"},
		"one that fails":              {`[ "$1" = version ] && echo '{"protocol":6}' || { echo 'harness-policy: no memory' >&2; exit 2; }`, "", "", []string{right}, 3, "no memory"},
		"a policy that is none": {`if [ "$1" = version ]; then echo '{"protocol":6}'; else cat >/dev/null; echo '{"protocol":6,"bundles":{"b":{"packages":{},"problem":{"code":"rego_parse_error","message":"no","file":"a.rego","row":4}}},"evaluations":[]}'; fi`,
			"", "", []string{right}, 2, "a.rego:4: rego_parse_error: no"},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.evaluator != "" {
				evaluator(tc.evaluator)
			} else if err := os.RemoveAll(filepath.Join(bin, policy.Program)); err != nil {
				t.Fatal(err)
			}
			out := filepath.Join(t.TempDir(), "out")
			args := append(slices.Clone(flags), "--out", out)
			for flag, value := range base {
				if flag != tc.flag {
					args = append(args, "--"+flag, value)
				}
			}
			if tc.flag != "" && tc.to != "-" {
				args = append(args, "--"+tc.flag+"="+tc.to)
			}
			code, _, stderr := harness(append(args, tc.scenarios...)...)
			if code != tc.code || !strings.Contains(stderr, tc.want) {
				t.Errorf("exit code %d, want %d with %q in %s", code, tc.code, tc.want, stderr)
			}
			if _, err := os.Stat(filepath.Join(out, contract.PolicyReportFile)); err == nil || strings.Contains(stderr, "it-ran") {
				t.Error("it went on")
			}
		})
	}
}

// A CI that cannot read the plan has the checks.json in its place. What is wrong with that is said before any agent starts.
func TestPolicyCheckRefusesChecks(t *testing.T) {
	const checks = policyExample + "/scenarios/checks.json"
	program := writeText(t, filepath.Join(t.TempDir(), "agent"), "#!/bin/sh\necho it-ran >&2\nexit 9\n", 0o755)
	flags := withoutFlag(refemuFlags(t), "--manifest")
	flags = append(flags, "--agent", program, "--plugin", program, "--policies", policyExample+"/policies", "--config", policyExample+"/plugin/e2e/plugin.yaml")
	for name, tc := range map[string]struct {
		more []string
		want string
	}{
		"neither":                  {nil, "give one of --manifest and --checks"},
		"both":                     {[]string{"--checks", checks, "--manifest", policyExample + "/scope.yaml"}, "give one of --manifest and --checks"},
		"an empty one":             {[]string{"--checks", ""}, "--checks is empty"},
		"one that is absent":       {[]string{"--checks", "nowhere.json"}, "nowhere.json"},
		"without the check":        {[]string{"--checks", replaced(t, checks, `"id": "org_settings_reviewed"`, `"id": "another"`)}, "changed.yaml has no check org_settings_reviewed"},
		"with a mistake":           {[]string{"--checks", replaced(t, checks, `"subject": "organization"`, `"subject": "organisation"`)}, "changed.yaml: checks[0].subject: organisation is not in subjects"},
		"with a key of its own":    {[]string{"--checks", replaced(t, checks, `"subject": "organization"`, `"subject": "organization", "title": "x"`)}, "changed.yaml: checks[0].title: is not a key of this format"},
		"without the violations":   {[]string{"--checks", replaced(t, checks, `["review_overdue"]`, `[]`)}, "changed.yaml: checks[0].violations: "},
		"with another file's kind": {[]string{"--checks", referenceContract + "/scope.json"}, "scope.json: kind: "},
	} {
		out := filepath.Join(t.TempDir(), "out")
		code, _, stderr := harness(append(append(slices.Clone(flags), "--out", out), append(tc.more, orgScenario(t, "pass", ""))...)...)
		if code != 2 || !strings.Contains(stderr, tc.want) || strings.Contains(stderr, "it-ran") {
			t.Errorf("%s: exit code %d with %s, want %q", name, code, stderr, tc.want)
		}
		if _, err := os.Stat(out); err == nil {
			t.Errorf("%s: it went on", name)
		}
	}
}

// A file that a person wrote can have the wrong type for a check, or lack one of its labels. Then evidence without the name of its
// repository would pass as not sent.
func TestPolicyCheckRefusesALabelThatNoTypeHas(t *testing.T) {
	const checks = policyExample + "/scenarios/checks.json"
	const repository = `"labels": ["type"] }, { "type": "repository", "identityLabels": ["organization", "repository"], "labels": ["type"] }`
	const refused = "check.subject: repository is no label of the type "
	both := replaced(t, checks, `"labels": ["type"] }`, repository)
	program := writeText(t, filepath.Join(t.TempDir(), "agent"), "#!/bin/sh\nexit 9\n", 0o755)
	flags := append(refemuFlags(t), "--agent", program, "--plugin", program, "--policies", policyExample+"/policies", "--config", policyExample+"/plugin/e2e/plugin.yaml")
	for name, tc := range map[string]struct {
		file, want string // empty: it goes on, and the evaluator is missing
	}{
		"the wrong type":           {both, refused + "organization"},
		"a type without the label": {replaced(t, replaced(t, both, `["organization", "repository"]`, `["organization"]`), `"subject": "organization"`, `"subject": "repository"`), refused + "repository"},
		"the right one":            {replaced(t, both, `"subject": "organization"`, `"subject": "repository"`), ""},
		"a label that all have":    {replaced(t, checks, `"labels": ["type"]`, `"labels": ["type", "repository"]`), ""},
	} {
		all := append(withoutFlag(flags, "--manifest"), "--checks", tc.file, "--out", filepath.Join(t.TempDir(), "out"), orgScenario(t, "not-sent", ", subject: { organization: example-org, repository: app } }\nstate: {}"))
		code, _, stderr := harness(all...)
		if tc.want != "" && (code != 2 || !strings.Contains(stderr, tc.want)) || strings.Contains(stderr, "check.subject") != (tc.want != "") {
			t.Errorf("%s: exit code %d with %s, want %q", name, code, stderr, tc.want)
		}
	}
	// The plan is believed: a note says what the scenario does not name, and nothing more.
	if _, _, stderr := harness(append(slices.Clone(flags), "--out", filepath.Join(t.TempDir(), "out"), orgScenario(t, "not-sent", ", subject: { organization: example-org, repository: app } }\nstate: {}"))...); strings.Contains(stderr, "check.subject:") {
		t.Errorf("with the plan: %s", stderr)
	}
}

// withoutFlag leaves out a flag and its value.
func withoutFlag(args []string, name string) []string {
	i := slices.Index(args, name)
	return slices.Delete(slices.Clone(args), i, i+2)
}

// Two programs of two releases can disagree about a policy without anybody knowing which is right.
func TestPolicyCheckWantsTheEvaluatorOfItsRelease(t *testing.T) {
	bin, before := t.TempDir(), version
	t.Cleanup(func() { version = before })
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	for _, tc := range []struct {
		own, other string
		good       bool
	}{{"v1.0.0", "v1.0.0", true}, {"v1.0.0", "v1.0.1", false}, {"", "v1.0.0", true}, {"v1.0.0", "", false}} {
		version = tc.own
		writeText(t, filepath.Join(bin, policy.Program), "#!/bin/sh\necho '{\"protocol\":6,\"version\":\""+tc.other+"\"}'\n", 0o755)
		if _, err := (env{}).findEvaluator(t.Context()); (err == nil) != tc.good || err != nil && exitCode(err) != 2 {
			t.Errorf("%q with %q gives %v", tc.own, tc.other, err)
		}
	}
}

func TestCompareBuilds(t *testing.T) {
	for _, tc := range []struct {
		release, commit, other, otherCommit string
		fits, sure                          bool
	}{
		{"v1.0.0", "a", "v1.0.0", "b", true, true},
		{"v1.0.0", "a", "v1.0.1", "a", false, true},
		{"v1.0.0", "a", "", "", false, true},
		{"v1.0.0", "a", "", "a", true, true}, // go build on the commit of a tag names the version of the harness, and not that of its nested module
		{"v1.0.0", "", "", "", false, true},
		{"", "a", "", "a", true, true},
		{"", "a", "", "b", true, false},
		{"", "a", "v1.0.0", "", true, false},
		{"", "", "", "b", true, true}, // a test binary
	} {
		if fits, sure := compareBuilds(tc.release, tc.commit, policy.About{Version: tc.other, Commit: tc.otherCommit}); fits != tc.fits || sure != tc.sure {
			t.Errorf("%+v gives %v, %v", tc, fits, sure)
		}
	}
}

const quietEvaluator = "#!/bin/sh\nif [ \"$1\" = version ]; then echo '{\"protocol\":6}'; else cat >/dev/null; echo '{\"protocol\":6,\"bundles\":{},\"evaluations\":[]}'; fi\n"

// Something that the agent started can live on and keep a call open. What it would have sent is missing, so nothing is judged.
func TestPolicyCheckOfACallThatNeverEnds(t *testing.T) {
	before := closingTime
	closingTime = time.Second
	t.Cleanup(func() { closingTime = before })
	bin := t.TempDir()
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	writeText(t, filepath.Join(bin, policy.Program), quietEvaluator, 0o755)
	hold := strings.Join(client(t, "hold"), "' '")
	agent := writeText(t, filepath.Join(t.TempDir(), "agent"), "#!/bin/sh\nurl=$(sed -n 's/.*\"url\": *\"\\(http[^\"]*\\)\".*/\\1/p' \"$3\")\nx=$('"+hold+"' \"$url\" &)\n", 0o755)
	out := filepath.Join(t.TempDir(), "out")
	code, _, stderr := harness(append(refemuFlags(t), "--agent", agent, "--plugin", agent, "--policies", policyExample+"/policies", "--config", policyExample+"/plugin/e2e/plugin.yaml", "--out", out, orgScenario(t, "pass", ""))...)
	if code != 3 || !strings.Contains(stderr, "was still open 1s after the agent ended") {
		t.Fatalf("exit code %d with %s", code, stderr)
	}
	if r := readPolicyReport(t, out).Scenarios[0]; r.Result != contract.NotJudged || r.Reason != "agent-failed" {
		t.Errorf("got %+v", r)
	}
}

// Most policies have no data file, and nothing is said of that: not for a folder, and not for a bundle, where opa build puts an
// empty data.json whatever the policies have.
func TestPolicyCheckOfPoliciesWithoutData(t *testing.T) {
	bin := t.TempDir()
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	writeText(t, filepath.Join(bin, policy.Program), strings.Replace(quietEvaluator, `"bundles":{}`, `"bundles":{"b":{"packages":{"compliance_framework.org_settings_reviewed":{"files":1}}}}`, 1), 0o755)
	agent := writeText(t, filepath.Join(t.TempDir(), "agent"), "#!/bin/sh\n", 0o755)
	flags := append(refemuFlags(t), "--agent", agent, "--plugin", agent, "--config", policyExample+"/plugin/e2e/plugin.yaml")
	for name, tc := range map[string]struct {
		policies string
		note     bool
	}{
		"a folder":                 {policyExample + "/policies", false},
		"a bundle of opa build":    {policyBundle(t, "/policies", "{}"), false},
		"a bundle with empty data": {policyBundle(t, "/policies", "{\"late\": {}}\n"), false},
		"a bundle with data":       {policyBundle(t, "/policies", `{"late": {"days": 3}}`), true},
	} {
		out := filepath.Join(t.TempDir(), "out")
		code, _, stderr := harness(append(slices.Clone(flags), "--policies", tc.policies, "--out", out, orgScenario(t, "pass", ""))...)
		if r := readPolicyReport(t, out); code != 1 || r.Scenarios[0].Reason != "nothing-evaluated" { // this agent sends nothing
			t.Errorf("%s: exit code %d with %+v and %s", name, code, r, stderr)
		}
		if strings.Contains(stderr, "has data outside") != tc.note {
			t.Errorf("%s: it says %s", name, stderr)
		}
	}
}

// A subject that is named by less than the plan tells it by can be another one.
func TestPolicyCheckOfASubjectThatIsNotNamedInFull(t *testing.T) {
	bin := t.TempDir()
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	writeText(t, filepath.Join(bin, policy.Program), quietEvaluator, 0o755)
	agent := writeText(t, filepath.Join(t.TempDir(), "agent"), "#!/bin/sh\n", 0o755)
	flags := append(refemuFlags(t), "--agent", agent, "--plugin", agent, "--policies", policyExample+"/policies", "--config", policyExample+"/plugin/e2e/plugin.yaml")
	const note = "check.subject does not name organization, by which the plan tells one organization from another"
	for subject, notes := range map[string]int{"{ organization: example-org }": 0, "{ organization: example-org, type: organization }": 0, "{ type: organization }": 1} {
		out := filepath.Join(t.TempDir(), "out")
		_, _, stderr := harness(append(slices.Clone(flags), "--out", out, orgScenario(t, "pass", ", subject: "+subject+" }\nstate: { organization: [{ key: example-org, merge: { updated_at: \"2026-01-11T09:00:00Z\" } }] }"))...)
		if got := readPolicyReport(t, out).Scenarios[0].Notes; len(got) != notes || strings.Count(stderr, "note: "+note) != notes || notes > 0 && !strings.HasPrefix(got[0], note) {
			t.Errorf("%s: the notes are %q with %s", subject, got, stderr)
		}
	}
}

// policyBundle is a bundle.tar.gz as opa build writes it, with the policy of the example in a folder.
func policyBundle(t *testing.T, folder, data string) string {
	t.Helper()
	text, err := os.ReadFile(policyExample + "/policies/org_settings_reviewed.rego")
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	w := tar.NewWriter(z)
	for _, one := range [][2]string{{"/data.json", data}, {folder + "/org.rego", string(text)}, {"/.manifest", `{"revision":"","roots":[""]}`}} {
		if err := w.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: one[0], Mode: 0o600, Size: int64(len(one[1]))}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(one[1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(w.Close(), z.Close()); err != nil {
		t.Fatal(err)
	}
	return writeText(t, filepath.Join(t.TempDir(), "bundle.tar.gz"), b.String(), 0o600)
}

func replaced(t *testing.T, file, old, with string) string {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	return writeText(t, filepath.Join(t.TempDir(), "changed.yaml"), strings.ReplaceAll(string(data), old, with), 0o600)
}

// An agent that fails is no outcome of a policy. What it wrote can have values in it, so its log is kept at debug only, for
// its owner only and without credentials, and at info the line says so. Its configuration goes away in either case.
func TestPolicyCheckOfAnAgentThatFails(t *testing.T) {
	bin, tmp := t.TempDir(), t.TempDir()
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("TMPDIR", tmp)
	writeText(t, filepath.Join(bin, policy.Program), "#!/bin/sh\nif [ \"$1\" = version ]; then echo '{\"protocol\":6}'; else cat >/dev/null; echo '{\"protocol\":6,\"bundles\":{},\"evaluations\":[]}'; fi\n", 0o755)
	seen := filepath.Join(t.TempDir(), "seen")
	agent := writeText(t, filepath.Join(t.TempDir(), "agent"), "#!/bin/sh\necho \"$1 $2\" > "+seen+"\ncat \"$3\" >> "+seen+"\nenv | grep ^CCF_ >> "+seen+"\ncat \"$3\"\necho a-value-of-an-answer\nexit 4\n", 0o755)
	flags := append(refemuFlags(t), "--agent", agent, "--plugin", agent, "--policies", policyExample+"/policies", "--config", policyExample+"/plugin/e2e/plugin.yaml")
	for _, level := range []string{"info", "debug"} {
		out := filepath.Join(t.TempDir(), "out")
		var stdout, stderr strings.Builder
		err := run(append(slices.Clone(flags), "--out", out, "--log-level", level, orgScenario(t, "pass", "")), env{environ: append(os.Environ(), "CCF_REMOTE_CONFIG_MODE=mine"), stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr})
		said, log := stderr.String(), filepath.Join(out, "01-one", "agent.log")
		if exitCode(err) != 3 || !strings.Contains(said, "the agent failed: exit status 4") || !strings.Contains(said, log) || level == "info" && !strings.Contains(said, "--log-level debug") {
			t.Errorf("%s: exit code %d with %s", level, exitCode(err), said)
		}
		if strings.Contains(said, "a-value-of-an-answer") {
			t.Errorf("%s: it writes the agent's log: %s", level, said)
		}
		if r := readPolicyReport(t, out).Scenarios[0]; r.Result != contract.NotJudged || r.Reason != "agent-failed" {
			t.Errorf("%s: got %+v", level, r)
		}
		config, err := os.ReadFile(seen)
		if err != nil {
			t.Fatal(err)
		}
		if text := string(config); !strings.HasPrefix(text, "agent --config\n") || !strings.Contains(text, "emu_") || !strings.Contains(text, "CCF_STATE_DIR=") || strings.Contains(text, "CCF_REMOTE_CONFIG_MODE") {
			t.Errorf("%s: the agent has got %s", level, text)
		}
		kept, err := os.ReadFile(log)
		if (err == nil) != (level == "debug") || err == nil && (!strings.Contains(string(kept), "a-value-of-an-answer") || strings.Contains(string(kept), "emu_")) {
			t.Errorf("%s: the log is %q, %v", level, kept, err)
		}
		if info, err := os.Stat(log); err == nil && info.Mode().Perm() != 0o600 {
			t.Errorf("the log has the mode %v", info.Mode())
		}
		if left, _ := filepath.Glob(filepath.Join(tmp, "harness-policy-*")); len(left) > 0 {
			t.Errorf("%s: %q is left", level, left)
		}
	}
}

// A scenario can say that the plugin ends with an error. That is one that the plugin gave, about what the scenario has: no crash,
// nothing that the harness did, and no wrong configuration.
func TestPolicyCheckOfAPluginThatHasToFail(t *testing.T) {
	bin := t.TempDir()
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	writeText(t, filepath.Join(bin, policy.Program), strings.Replace(quietEvaluator, `"bundles":{}`, `"bundles":{"b":{"packages":{"compliance_framework.org_settings_reviewed":{"files":1}}}}`, 1), 0o755)
	flags := append(refemuFlags(t), "--plugin", writeText(t, filepath.Join(bin, "plugin"), "#!/bin/sh\n", 0o755), "--policies", policyExample+"/policies", "--config", policyExample+"/plugin/e2e/plugin.yaml")
	const at = "2026-01-17T09:00:00.000Z "
	const debug = "echo '" + at + "[DEBUG] runner.x.plugin-x: reading: timestamp=" + at + "'\n"
	const fails = "echo 'Error: rpc error: code = Unknown desc = a-value-of-an-answer'\nexit 1\n"
	const crashes = "echo '" + at + "[ERROR] runner.x: plugin process exited: plugin=/p error=\"exit status 2\"'\necho 'Error: rpc error: code = Unavailable desc = error reading from server: EOF'\nexit 1\n"
	calls := "'" + strings.Join(client(t, "get", "${EMU_URL}orgs/example-org", "$EMU_TOKEN"), "' '") + "' >/dev/null\n"
	unknown := "url=$(sed -n 's/.*\"url\": *\"\\(http[^\"]*\\)\".*/\\1/p' \"$3\")\n'" + strings.Join(client(t, "get"), "' '") + "' \"$url/api/other\" x >/dev/null\n"
	const subject = ", subject: { organization: example-org } }\n"
	const hits, misses = "faults: [{ kind: status, op: orgs/get, status: 403, where: { org: example-org } }]", "faults: [{ kind: status, op: orgs/get, status: 403, where: { org: other-org } }]"
	const both = "faults: [{ kind: status, op: orgs/get, status: 403, where: { org: example-org } }, { kind: status, op: orgs/get, status: 403, where: { org: other-org } }]"
	for _, tc := range []struct {
		name, agent, outcome string
		code                 int
		want, says           string
	}{
		{"an error of the plugin", debug + calls + fails, "not-sent, agent: fails", 0, "as-expected nothing-evaluated", "org_settings_reviewed is not-sent, as expected"},
		{"without the key", debug + calls + fails, "not-sent", 3, "not-judged agent-failed", "It had sent no evidence. When the scenario is about an error of the plugin, agent: fails under check has it judged. Its log"},
		{"another outcome", debug + calls + fails, "pass, agent: fails", 1, "no-evidence nothing-evaluated", ""},
		{"no error", debug + calls, "not-sent, agent: fails", 1, "other-outcome agent-ended-well", "org_settings_reviewed does not count (agent-ended-well): the agent ended without an error"},
		{"no error, and no evidence", debug + calls, "pass, agent: fails", 1, "no-evidence nothing-evaluated", "note: the agent ended without an error"},
		{"a crash", debug + calls + crashes, "not-sent, agent: fails", 3, "not-judged agent-failed", "it crashed, or the agent failed by itself"},
		{"a crash without the key", debug + calls + crashes, "not-sent", 3, "not-judged agent-failed", "It had sent no evidence. Its log"},
		{"an error of the agent", debug + calls + "exit 1\n", "not-sent, agent: fails", 3, "not-judged agent-failed", "it crashed, or the agent failed by itself"},
		{"a signal", debug + calls + "echo 'Error: rpc error: code = Unknown desc = x'\nkill -9 $$\n", "not-sent, agent: fails", 3, "not-judged agent-failed", "signal: killed"},
		{"an error before any call", debug + fails, "not-sent, agent: fails", 3, "not-judged agent-failed", "gave an error before it called the vendor's API"},
		{"a call that the harness refused", debug + calls + unknown + fails, "not-sent, agent: fails", 3, "not-judged agent-failed", "The harness refused a call of the agent"},
		{"a plugin that is quiet", calls + fails, "not-sent, agent: fails", 3, "not-judged skipped-or-never-for-subject", "writes nothing at the level debug"},
		{"a plugin that does nothing", debug, "not-sent", 3, "not-judged scenario-not-reached", "called no operation that the plan reads"},
		{"a fault that hit" + hits, debug + calls + fails, "not-sent, agent: fails", 0, "as-expected nothing-evaluated", ""},
		{"an error of its own before the fault" + misses, debug + calls + fails, "not-sent, agent: fails", 3, "not-judged scenario-not-reached", "the fault of the scenario hit no call"},
		{"a fault with a number" + "faults: [{ kind: latency, op: orgs/list-members, delay: 1s, where: { org: other-org, per_page: 100 } }]", debug + calls + fails, "not-sent, agent: fails", 3, "not-judged scenario-not-reached", "the fault of the scenario hit no call"},
		{"one fault of two" + both, debug + calls + fails, "not-sent, agent: fails", 3, "not-judged scenario-not-reached", "1 of the 2 faults of the scenario hit no call"},
		{"no error, and no fault hit" + misses, debug + calls, "fail, agent: fails", 3, "not-judged scenario-not-reached", "the fault of the scenario hit no call"},
		{"a skip that is expected" + misses, debug + calls, "skip", 3, "not-judged scenario-not-reached", "the fault of the scenario hit no call"},
		{"without these keys" + misses, debug + calls, "pass", 1, "no-evidence nothing-evaluated", "note: a fault that never hit: status 403 for orgs/get, where org is other-org"},
	} {
		name, faults, _ := strings.Cut(tc.name, "faults: ")
		t.Run(name, func(t *testing.T) {
			state := "state: {}"
			if faults != "" {
				state = "faults: " + faults
			}
			agent := writeText(t, filepath.Join(t.TempDir(), "agent"), "#!/bin/sh\n"+tc.agent, 0o755)
			out := filepath.Join(t.TempDir(), "out")
			code, _, stderr := harness(append(slices.Clone(flags), "--agent", agent, "--out", out, orgScenario(t, tc.outcome, subject+state))...)
			r := readPolicyReport(t, out).Scenarios[0]
			if never := slices.ContainsFunc(r.Notes, func(n string) bool { return strings.HasPrefix(n, "a fault that never hit") }); never != strings.Contains(faults, "other-org") {
				t.Errorf("the report has the notes %q", r.Notes)
			}
			if got := r.Result + " " + r.Reason; code != tc.code || got != tc.want || !strings.Contains(stderr, tc.says) {
				t.Errorf("exit code %d with %q, want %d with %q and %q: %s", code, got, tc.code, tc.want, tc.says, stderr)
			}
			if strings.Contains(stderr, "a-value-of-an-answer") {
				t.Errorf("it writes what the plugin said: %s", stderr)
			}
		})
	}
}

// A scenario can be about a credential that may do less. The plugin gets it where the scenario says so, and a scenario whose
// credential signed in to nothing says nothing. What such a credential may not do is refused by GraphQL with the status 200, and
// a plugin that ends with an error over it saw that.
func TestPolicyCheckOfACredentialThatMayDoLess(t *testing.T) {
	bin := t.TempDir()
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	writeText(t, filepath.Join(bin, policy.Program), strings.Replace(quietEvaluator, `"bundles":{}`, `"bundles":{"b":{"packages":{"compliance_framework.org_settings_reviewed":{"files":1}}}}`, 1), 0o755)
	// By the plan of the example a call to GraphQL is not of the scope. Without the plan the emulator's own scope.json counts.
	flags := append(withoutFlag(refemuFlags(t), "--manifest"), "--checks", policyExample+"/scenarios/checks.json", "--plugin", writeText(t, filepath.Join(bin, "plugin"), "#!/bin/sh\n", 0o755), "--policies", policyExample+"/policies", "--config", policyExample+"/plugin/e2e/plugin.yaml")
	const debug = "echo '2026-01-17T09:00:00.000Z [DEBUG] runner.x.plugin-x: reading: timestamp=2026-01-17T09:00:00.000Z'\n"
	const fails = "echo 'Error: rpc error: code = Unknown desc = a-value-of-an-answer'\nexit 1\n"
	call := func(args ...string) string { return "'" + strings.Join(client(t, args...), "' '") + "' >/dev/null\n" }
	reads := debug + call("get", "${EMU_URL}orgs/example-org", "$EMU_TOKEN")
	refused := reads + call("teams", "$EMU_TOKEN")
	token := func(expr string) string {
		return "token=$(sed -n 's/" + expr + ": *\"\\([^\"]*\\)\".*/\\1/p' '" + flags[slices.Index(flags, "--creds")+1] + "')\nexport token\n"
	}
	full := reads + token(`^ *"token"`) + call("teams", "$token")
	other := reads + "token=$(sed -n 's/.*\"limited\": *\"\\([^\"]*\\)\".*/\\1/p' '" + flags[slices.Index(flags, "--creds")+1] + "')\nexport token\n" + call("teams", "$token")
	const limited = "auth: [{ token: limited, permissions: { members: none } }]"
	const mistyped = "auth: [{ token: limited, permissions: { membres: none } }]"
	const two = "auth: [{ token: limited, permissions: { members: none } }, { token: second, permissions: { contents: none } }]"
	const gate = "one.yaml: errors: the last answer of Query.organization"
	for _, tc := range []struct {
		name, agent, check, auth string
		code                     int
		want, says               string
		reasons                  string // how the one of the report begins, after the folder; empty: it has none
	}{
		{"a refusal that the plugin saw", refused + fails, "not-sent, as: limited, agent: fails", limited, 0, "as-expected nothing-evaluated", "note: this does not count, because the plugin ended with an error", ""},
		{"one that it swallowed", refused, "not-sent, as: limited", limited, 1, "as-expected nothing-evaluated", "1 of 1 scenarios as expected; the gate on the calls did not pass in 1 of them", gate},
		{"one that it swallowed where it has to fail", refused, "not-sent, as: limited, agent: fails", limited, 1, "other-outcome agent-ended-well", "the gate on the calls did not pass in 1 of them", gate},
		{"an error that the scenario does not expect", refused + fails, "not-sent, as: limited", limited, 3, "not-judged agent-failed", "the gate on the calls did not pass in 1 of them", gate},
		{"an error of the agent", refused + "exit 1\n", "not-sent, as: limited, agent: fails", limited, 3, "not-judged agent-failed", "the gate on the calls did not pass in 1 of them", gate},
		{"a credential that reads", reads, "not-sent, as: limited", limited, 0, "as-expected nothing-evaluated", "1 of 1 scenarios as expected; the report is", ""},
		{"nothing is refused to it", reads, "not-sent, as: limited", limited, 0, "as-expected nothing-evaluated", "note: the emulator refused no call with the credential limited: none had the status 401 or 403, or an error of GraphQL, but for a fault. That is right when the vendor leaves out what a credential may not see, as GitHub does with some fields. Its permissions name members: look", ""},
		{"nothing is refused to it, and the plugin fails", reads + fails, "not-sent, as: limited, agent: fails", limited, 3, "not-judged scenario-not-reached", "so nobody knows whether the plugin ended with its error over that. Its permissions name members", ""},
		{"an area that nobody asks for", debug + call("get", "${EMU_URL}orgs/example-org", "$EMU_TOKEN") + call("teams", "$EMU_TOKEN") + fails, "not-sent, as: limited, agent: fails", mistyped, 3, "not-judged scenario-not-reached", "Its permissions name membres", ""},
		{"nobody says that it signs in", reads, "not-sent", limited, 3, "not-judged actor-not-used", "auth has the credential limited, and no call had it: the plugin signed in with the one that may do everything. Write as: limited under check", ""},
		{"nobody says it, and the plugin fails", reads + fails, "not-sent, agent: fails", limited, 3, "not-judged actor-not-used", "Write as: limited under check", ""},
		{"the plugin has another one", debug + strings.TrimSpace(call("get", "${EMU_URL}orgs/example-org", testToken)) + " || true\n", "not-sent, as: limited", limited, 3, "not-judged actor-not-used", "no call had the credential limited", "one.yaml: token: the last call of orgs/get was refused"},
		{"no call", debug, "not-sent, as: limited", limited, 3, "not-judged actor-not-used", "no call had the credential limited, which as under check names", ""},
		{"it is in the configuration by itself", other, "not-sent", limited, 1, "as-expected nothing-evaluated", "", gate},
		{"a second one that may do everything", full, "not-sent, as: limited", limited, 3, "not-judged other-credential", "as under check names limited, and the plugin called Query.organization with a credential that may do everything", ""},
		{"the same, and the plugin fails", full + fails, "not-sent, as: limited, agent: fails", limited, 3, "not-judged other-credential", "the plugin called Query.organization", ""},
		{"one of two", reads, "not-sent, as: second", two, 0, "as-expected nothing-evaluated", "note: no call had the credential limited of auth", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			agent := writeText(t, filepath.Join(t.TempDir(), "agent"), "#!/bin/sh\n"+tc.agent, 0o755)
			out := filepath.Join(t.TempDir(), "out")
			code, _, stderr := harness(append(slices.Clone(flags), "--agent", agent, "--out", out, orgScenario(t, tc.check, ", subject: { organization: example-org } }\n"+tc.auth))...)
			r := readPolicyReport(t, out)
			if got := r.Scenarios[0].Result + " " + r.Scenarios[0].Reason; code != tc.code || got != tc.want || !strings.Contains(stderr, tc.says) {
				t.Errorf("exit code %d with %q, want %d with %q and %q: %s", code, got, tc.code, tc.want, tc.says, stderr)
			}
			if tc.reasons == "" && len(r.Reasons) > 0 || tc.reasons != "" && (len(r.Reasons) != 1 || !strings.Contains(r.Reasons[0], tc.reasons)) {
				t.Errorf("the report has the reasons %q, want %q", r.Reasons, tc.reasons)
			}
			if strings.Contains(stderr, "a-value-of-an-answer") {
				t.Errorf("it writes what the plugin said: %s", stderr)
			}
		})
	}
	t.Run("a credential that is not there", func(t *testing.T) {
		out := filepath.Join(t.TempDir(), "out")
		code, _, stderr := harness(append(slices.Clone(flags), "--agent", "/bin/false", "--out", out, orgScenario(t, "not-sent, as: other", ", subject: { organization: example-org } }\n"+limited))...)
		if code != 2 || !strings.Contains(stderr, "check.as: auth has no credential other: there is limited") {
			t.Errorf("exit code %d: %s", code, stderr)
		}
		if left, _ := os.ReadDir(out); len(left) > 0 {
			t.Errorf("something has run: %v", left)
		}
	})
}

// An emulator of an older kit does not say which of its faults hit. Then nobody knows whether the plugin came to them.
func TestPolicyCheckOfFaultsThatNobodyKnowsOf(t *testing.T) {
	bin := t.TempDir()
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	writeText(t, filepath.Join(bin, policy.Program), strings.Replace(quietEvaluator, `"bundles":{}`, `"bundles":{"b":{"packages":{"compliance_framework.org_settings_reviewed":{"files":1}}}}`, 1), 0o755)
	agent := writeText(t, filepath.Join(bin, "agent"), "#!/bin/sh\necho '2026-01-17T09:00:00.000Z [DEBUG] runner.x.plugin-x: reading: timestamp=2026-01-17T09:00:00.000Z'\n'"+strings.Join(client(t, "get", "${EMU_URL}orgs/example-org", "$EMU_TOKEN"), "' '")+"' >/dev/null\nexit 0\n", 0o755)
	creds := filepath.Join(t.TempDir(), "creds.json")
	emulator, err := refemuWith(creds)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == contract.FaultsPath {
			http.NotFound(w, r)
			return
		}
		emulator.ServeHTTP(w, r)
	}))
	defer server.Close()
	for state, want := range map[string]string{"state: {}": "as-expected nothing-evaluated", "faults: [{ kind: status, op: orgs/get, status: 403 }]": "not-judged scenario-not-reached"} {
		out := filepath.Join(t.TempDir(), "out")
		_, _, stderr := harness("policy", "check", "--contract", referenceContract, "--upstream", server.URL, "--creds", creds, "--manifest", policyExample+"/scope.yaml", "--agent", agent, "--plugin", agent,
			"--policies", policyExample+"/policies", "--config", policyExample+"/plugin/e2e/plugin.yaml", "--out", out, orgScenario(t, "not-sent", ", subject: { organization: example-org } }\n"+state))
		if r := readPolicyReport(t, out).Scenarios[0]; r.Result+" "+r.Reason != want {
			t.Errorf("%s: got %s %s, want %s: %s", state, r.Result, r.Reason, want, stderr)
		}
	}
}

// goBuild builds a program of a module of its own. It takes no part in what this test keeps from the network: a module that
// is not in the cache is a download, which the environment of the test refuses.
func goBuild(t *testing.T, dir, pkg, to string) {
	t.Helper()
	if out, err := exec.CommandContext(t.Context(), "go", "build", "-C", dir, "-o", to, pkg).CombinedOutput(); err != nil {
		t.Fatalf("%s does not build. Its modules have to be there: go -C %s mod download. %v: %s", dir, dir, err, out)
	}
}

const withAgent = "HARNESS_TEST_AGENT"

// The whole of it, with the real agent, the plugin and the policy of the example, and the evaluator.
func TestPolicyCheckWithTheAgent(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	agent := os.Getenv(withAgent)
	if agent == "" {
		t.Skipf("%s names no program of the CCF agent, so nothing here ran with one. To have it: GOBIN=$PWD/bin go install github.com/compliance-framework/agent@v0.10.0, and %s=$PWD/bin/agent", withAgent, withAgent)
	}
	bin := t.TempDir()
	plugin := filepath.Join(bin, "plugin")
	goBuild(t, policyExample+"/plugin", ".", plugin)
	goBuild(t, "../../policycheck", "./harness-policy", filepath.Join(bin, policy.Program))
	path := os.Getenv("PATH")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+path)

	check := func(t *testing.T, flags []string, scenarios ...string) (code int, r *contract.PolicyReport, out, stderr string) {
		t.Helper()
		out = filepath.Join(t.TempDir(), "out")
		all := refemuFlags(t)
		if slices.Contains(flags, "--checks") {
			all = withoutFlag(all, "--manifest")
		}
		all = append(all, "--agent", agent, "--plugin", plugin, "--config", policyExample+"/plugin/e2e/plugin.yaml", "--out", out)
		if !slices.Contains(flags, "--policies") {
			all = append(all, "--policies", policyExample+"/policies")
		}
		code, _, stderr = harness(append(append(all, flags...), scenarios...)...)
		return code, readPolicyReport(t, out), out, stderr
	}
	one := func(t *testing.T, flags []string, scenario string, code int, want string) string {
		t.Helper()
		got, r, out, stderr := check(t, flags, scenario)
		s := r.Scenarios[0]
		if result := strings.TrimSpace(s.Result + " " + s.Reason); got != code || result != want {
			t.Errorf("exit code %d with %q, want %d with %q: %s", got, result, code, want, stderr)
		}
		return out
	}
	const subject, reviewed = ", subject: { organization: example-org }", "\nstate: { organization: [{ key: example-org, merge: { updated_at: \"2026-01-11T09:00:00Z\""

	// These dates are in the past, so the agent itself says not-satisfied to each of them, on whatever day this runs.
	t.Run("the example", func(t *testing.T) {
		list, err := filepath.Glob(policyExample + "/scenarios/*.yaml")
		if err != nil || len(list) != 5 {
			t.Fatal(list, err)
		}
		code, r, _, stderr := check(t, []string{"--coverage", "read"}, list...)
		var got []string
		for _, s := range r.Scenarios {
			got = append(got, strings.Join([]string{filepath.Base(s.Scenario), s.Sent, s.Got, s.Result}, " "))
			if s.Compared != (s.Expected != contract.PolicyNotSent) || s.Gate != "passed" {
				t.Errorf("%s: %+v", s.Scenario, s)
			}
		}
		want := []string{"friday-in-time.yaml not-satisfied satisfied as-expected", "friday-late.yaml not-satisfied not-satisfied as-expected", "other-org-forbidden.yaml   as-expected", "saturday-in-time.yaml not-satisfied satisfied as-expected", "saturday-late.yaml not-satisfied not-satisfied as-expected"}
		if code != 0 || r.Result != "passed" || !slices.Equal(got, want) {
			t.Errorf("exit code %d with %q: %s", code, got, stderr)
		}
		if n := strings.Count(stderr, ", as expected"); n != 5 {
			t.Errorf("%d lines tell of an outcome: %s", n, stderr)
		}
		if code, _, _, stderr := check(t, []string{"--log-level", "warn"}, list[0]); code != 0 || strings.Contains(stderr, "expected") {
			t.Errorf("at warn: exit code %d with %s", code, stderr)
		}
	})
	// The plan, its projection, and the file that a person wrote, on scenarios that end in each way.
	t.Run("without the plan", func(t *testing.T) {
		list, err := filepath.Glob(policyExample + "/scenarios/*.yaml")
		if err != nil {
			t.Fatal(err)
		}
		list = append(list, orgScenario(t, "pass", subject+` , at: "2026-01-16T09:00:01Z" }`+reviewed+" } }] }"), orgScenario(t, "pass", ", subject: { organization: nobody } }"+reviewed+" } }] }"),
			orgScenario(t, "skip", subject+" }\nstate: { organization: [{ key: example-org, merge: { archived_at: \"2026-01-12T09:00:00Z\" } }] }"))
		projected := filepath.Join(t.TempDir(), "checks.json")
		if code, _, stderr := harness("scope", "project", "--manifest", policyExample+"/scope.yaml", "--commit", strings.Repeat("1", 40), "--policies", "plugin-example-policies", "--out", projected); code != 0 {
			t.Fatal(stderr)
		}
		wantCode, want, _, _ := check(t, nil, list...)
		if wantCode != 3 || len(want.Scenarios) != 8 {
			t.Fatalf("exit code %d with %+v", wantCode, want)
		}
		for _, file := range []string{projected, policyExample + "/scenarios/checks.json"} {
			code, got, _, stderr := check(t, []string{"--checks", file}, list...)
			if code != wantCode || !reflect.DeepEqual(got, want) {
				t.Errorf("%s: exit code %d, want %d, or another report: %s", file, code, wantCode, stderr)
			}
			// The coverage goes by the scope.json of the emulator, and the reference emulator has more than this plan reads.
			if code, got, _, _ := check(t, []string{"--checks", file, "--coverage", "read"}, list[0]); code != 1 || len(got.Reasons) != 6 {
				t.Errorf("%s: exit code %d, and the coverage lacks %q", file, code, got.Reasons)
			}
		}
	})
	t.Run("another outcome", func(t *testing.T) {
		one(t, nil, orgScenario(t, "pass", subject+` , at: "2026-01-16T09:00:01Z" }`+reviewed+" } }] }"), 1, "other-outcome")
	})
	t.Run("a violation that the plan does not have", func(t *testing.T) {
		plan := replaced(t, policyExample+"/scope.yaml", "review_overdue", "review_missing")
		one(t, []string{"--manifest", plan}, orgScenario(t, "fail", subject+` , at: "2026-01-16T09:00:01Z" }`+reviewed+" } }] }"), 1, "other-outcome other-violation")
	})
	t.Run("a skip by the time that nobody can place", func(t *testing.T) {
		dir := t.TempDir()
		for name, rule := range map[string]string{"time": "time.now_ns() > time.parse_rfc3339_ns(\"2026-06-01T00:00:00Z\")", "input": "true"} {
			text := "package compliance_framework.org_settings_reviewed\n\ntitle := \"x\"\n\ndescription := \"x\"\n\nskip_reason := \"not now\" if {\n\tstartswith(input.updated_at, \"2026-01-11\")\n\t" + rule + "\n}\n"
			folder := filepath.Dir(writeText(t, filepath.Join(dir, name, "org.rego"), text, 0o600))
			code, want := 0, "as-expected"
			if name == "time" {
				code, want = 3, "not-judged skip-by-time"
			}
			one(t, []string{"--policies", folder}, orgScenario(t, "pass", `, subject: { organization: other-org }, at: "2026-01-16T09:00:00Z" }`+reviewed+" } }] }"), code, want)
		}
	})
	t.Run("the zone of the agent", func(t *testing.T) {
		zone := writeText(t, filepath.Join(t.TempDir(), "p", "org.rego"), "package compliance_framework.org_settings_reviewed\n\ntitle := \"x\"\n\ndescription := \"x\"\n\ntz := \"Local\"\n\nviolation contains {\"id\": \"review_overdue\"} if time.weekday([time.now_ns(), tz]) == \"Sunday\"\n", 0o600)
		out := filepath.Join(t.TempDir(), "out")
		var stderr strings.Builder
		err := run(append(refemuFlags(t), "--agent", agent, "--plugin", plugin, "--config", policyExample+"/plugin/e2e/plugin.yaml", "--out", out, "--policies", filepath.Dir(zone),
			orgScenario(t, "fail", subject+` , at: "2026-01-17T20:00:00Z" }`+reviewed+" } }] }")), // a Saturday in UTC
			env{environ: []string{"TZ=Pacific/Kiritimati"}, stdin: strings.NewReader(""), stdout: io.Discard, stderr: &stderr})
		if notes := readPolicyReport(t, out).Scenarios[0].Notes; err != nil || len(notes) != 1 || !strings.Contains(notes[0], "UTC+14:00") {
			t.Errorf("%v with %q: %s", err, notes, stderr.String())
		}
	})
	t.Run("without a time", func(t *testing.T) {
		one(t, nil, orgScenario(t, "fail", subject+" }"+reviewed+" } }] }"), 0, "as-expected")
	})
	t.Run("a subject that nobody collected", func(t *testing.T) {
		one(t, nil, orgScenario(t, "pass", ", subject: { organization: nobody } }"+reviewed+" } }] }"), 1, "no-evidence never-for-subject")
	})
	t.Run("a policy that skips", func(t *testing.T) {
		other := writeText(t, filepath.Join(t.TempDir(), "p", "other.rego"), "package compliance_framework.other\n\ntitle := \"x\"\n\ndescription := \"x\"\n\nviolation contains {\"id\": \"x\"} if input.nothing\n", 0o600)
		both := filepath.Dir(other)
		data, err := os.ReadFile(policyExample + "/policies/org_settings_reviewed.rego")
		if err != nil {
			t.Fatal(err)
		}
		writeText(t, filepath.Join(both, "org.rego"), string(data), 0o600)
		archived := orgScenario(t, "pass", subject+" }"+reviewed+", archived_at: \"2026-01-12T09:00:00Z\" } }] }")
		one(t, []string{"--policies", both}, archived, 1, "no-evidence skipped")
		one(t, nil, archived, 1, "no-evidence skipped-or-never-for-subject")
		const state = "\nstate: { organization: [{ key: example-org, merge: { archived_at: \"2026-01-12T09:00:00Z\" } }] }"
		for flag, want := range map[string][2]string{both: {"as-expected skipped", "no-evidence skipped"}, policyExample + "/policies": {"not-judged skipped-or-never-for-subject", "not-judged skipped-or-never-for-subject"}} {
			for i, outcome := range []string{"skip", "not-sent"} {
				code := map[string]int{"as-expected": 0, "no-evidence": 1, "not-judged": 3}[strings.Fields(want[i])[0]]
				one(t, []string{"--policies", flag}, orgScenario(t, outcome, subject+" }"+state), code, want[i])
			}
		}
	})
	t.Run("a package outside compliance_framework", func(t *testing.T) {
		data, err := os.ReadFile(policyExample + "/policies/org_settings_reviewed.rego")
		if err != nil {
			t.Fatal(err)
		}
		outside := writeText(t, filepath.Join(t.TempDir(), "p", "org.rego"), strings.Replace(string(data), "package compliance_framework.", "package ", 1), 0o600)
		one(t, []string{"--policies", filepath.Dir(outside)}, orgScenario(t, "pass", subject+" }"+reviewed+" } }] }"), 1, "no-evidence outside-compliance-framework")
	})
	t.Run("the bundle of a release", func(t *testing.T) {
		for data, notes := range map[string]int{"{}": 0, `{"late": {"days": 3}}`: 1} {
			code, r, _, stderr := check(t, []string{"--policies", policyBundle(t, "/policies", data)}, orgScenario(t, "fail", subject+" }"+reviewed+" } }] }"))
			if n := strings.Count(stderr, "data outside policies/"); code != 0 || !r.Scenarios[0].Compared || n != notes {
				t.Errorf("%s: exit code %d with %+v and %s", data, code, r, stderr)
			}
		}
		if left, _ := filepath.Glob(filepath.Join(os.TempDir(), "harness-bundles-*")); len(left) > 0 {
			t.Errorf("%q is left", left)
		}
	})
	// The library logs the error of a policy, and a plugin can go on after it.
	t.Run("a plugin that swallows the error of a policy", func(t *testing.T) {
		dir := t.TempDir()
		for _, name := range []string{"go.mod", "go.sum", "main.go"} {
			text, err := os.ReadFile(filepath.Join(policyExample, "plugin", name))
			if err != nil {
				t.Fatal(err)
			}
			const stops = "\"archived_at\": settings[\"archived_at\"]})\n\t\tif err != nil {\n\t\t\treturn err\n"
			if name == "main.go" && !strings.Contains(string(text), stops) {
				t.Fatal("the plugin has changed, and this test with it")
			}
			writeText(t, filepath.Join(dir, name), strings.Replace(string(text), stops, strings.Replace(stops, "return err", "continue", 1), 1), 0o600)
		}
		swallows := filepath.Join(bin, "plugin-swallows")
		goBuild(t, dir, ".", swallows)
		data, err := os.ReadFile(policyExample + "/policies/org_settings_reviewed.rego")
		if err != nil {
			t.Fatal(err)
		}
		conflict := writeText(t, filepath.Join(t.TempDir(), "p", "org.rego"), string(data)+"\nx := 1 if startswith(input.updated_at, \"2026-01-11\")\n\nx := 2 if startswith(input.updated_at, \"2026-01-11\")\n", 0o600)
		one(t, []string{"--plugin", swallows, "--policies", filepath.Dir(conflict)}, orgScenario(t, "pass", ", subject: { organization: other-org } }"+reviewed+" } }] }"), 3, "not-judged evaluation-failed")
	})
	t.Run("the id of a violation with a value", func(t *testing.T) {
		data, err := os.ReadFile(policyExample + "/policies/org_settings_reviewed.rego")
		if err != nil {
			t.Fatal(err)
		}
		named := writeText(t, filepath.Join(t.TempDir(), "p", "org.rego"), string(data)+"\nviolation contains {\"id\": sprintf(\"since_%s\", [input.updated_at])}\n", 0o600)
		for _, level := range []string{"info", "debug"} {
			code, r, _, stderr := check(t, []string{"--policies", filepath.Dir(named), "--log-level", level}, orgScenario(t, "fail", subject+" }"+reviewed+" } }] }"))
			if got := r.Scenarios[0].Violations; code != 0 || !slices.Equal(got, []string{contract.UnnamedViolation, "review_overdue"}) || strings.Contains(stderr, "since_2026-01-11T09:00:00Z") != (level == "debug") {
				t.Errorf("%s: exit code %d with %q and %s", level, code, got, stderr)
			}
		}
	})
	t.Run("a plugin that ends with an error", func(t *testing.T) {
		config := replaced(t, policyExample+"/plugin/e2e/plugin.yaml", "other-org", "missing-org")
		one(t, []string{"--config", config}, orgScenario(t, "fail", subject+" }"+reviewed+" } }] }"), 3, "not-judged agent-failed")
		_, _, _, stderr := check(t, []string{"--config", config}, orgScenario(t, "fail", subject+" }"+reviewed+" } }] }"))
		if !strings.Contains(stderr, "It had sent 1 piece of evidence, and by them the subject was not-satisfied (review_overdue). When the scenario is about an error of the plugin") {
			t.Errorf("it says %s", stderr)
		}
		one(t, []string{"--config", config}, orgScenario(t, "fail, agent: fails", subject+" }"+reviewed+" } }] }"), 0, "as-expected")
		one(t, []string{"--config", config}, orgScenario(t, "pass, agent: fails", subject+" }"+reviewed+" } }] }"), 1, "other-outcome")
		one(t, nil, orgScenario(t, "fail, agent: fails", subject+" }"+reviewed+" } }] }"), 1, "other-outcome agent-ended-well")
	})
	changed := func(t *testing.T, name string, pairs ...string) string {
		t.Helper()
		dir := t.TempDir()
		for _, file := range []string{"go.mod", "go.sum", "main.go"} {
			data, err := os.ReadFile(filepath.Join(policyExample, "plugin", file))
			if err != nil {
				t.Fatal(err)
			}
			text := string(data)
			for i := 0; file == "main.go" && i < len(pairs); i += 2 {
				if !strings.Contains(text, pairs[i]) {
					t.Fatalf("the plugin has changed, and this test with it: %q", pairs[i])
				}
				text = strings.Replace(text, pairs[i], pairs[i+1], 1)
			}
			writeText(t, filepath.Join(dir, file), text, 0o600)
		}
		out := filepath.Join(bin, "plugin-"+name)
		goBuild(t, dir, ".", out)
		return out
	}
	const forbidden = policyExample + "/scenarios/other-org-forbidden.yaml"
	t.Run("a plugin that does not come to the fault", func(t *testing.T) {
		const reads = "\t\tif err := p.organization("
		one(t, nil, forbidden, 0, "as-expected never-for-subject")
		one(t, []string{"--plugin", changed(t, "bug", reads, "\t\tif name == \"other-org\" {\n\t\t\treturn nil, fmt.Errorf(\"a bug\")\n\t\t}\n"+reads)}, forbidden, 3, "not-judged scenario-not-reached")
		idle := changed(t, "idle", "func (p *plugin) Eval(req *proto.EvalRequest, api runner.ApiHelper) (*proto.EvalResponse, error) {\n", "func (p *plugin) Eval(req *proto.EvalRequest, api runner.ApiHelper) (*proto.EvalResponse, error) {\n\tp.log.Debug(\"nothing\")\n\tif p.log != nil {\n\t\treturn &proto.EvalResponse{Status: proto.ExecutionStatus_SUCCESS}, nil\n\t}\n")
		one(t, []string{"--plugin", idle}, replaced(t, forbidden, "  agent: fails ", "  # "), 3, "not-judged scenario-not-reached")
		one(t, []string{"--plugin", idle}, orgScenario(t, "not-sent", subject+" }\nstate: {}"), 3, "not-judged scenario-not-reached")
	})
	t.Run("a plugin that loses the name of what it could not read", func(t *testing.T) {
		nameless := changed(t, "nameless", "\t\treturn fmt.Errorf(\"%s: %s\", name, resp.Status)\n", "\t\tname = fmt.Sprint()\n")
		one(t, []string{"--plugin", nameless}, replaced(t, forbidden, "  agent: fails ", "  # "), 3, "not-judged other-labels")
	})
	// Evidence of a repository has the label of its organization too, and is not about that.
	t.Run("a plugin that looks at a repository only", func(t *testing.T) {
		data, err := os.ReadFile(policyExample + "/scope.yaml")
		if err != nil {
			t.Fatal(err)
		}
		_, rest, _ := strings.Cut(string(data), "subjects:\n")
		org, _, _ := strings.Cut(rest, "checks:\n")
		repository := strings.NewReplacer("- type: organization", "- type: repository", "name: example-organization", "name: example-repository", "labels: [{ key: organization, description: Login of the organization }]",
			"labels: [{ key: organization, description: Login of the organization }, { key: repository, description: Name of the repository }]", "identityLabels: [organization]", "identityLabels: [organization, repository]").Replace(org)
		plan := writeText(t, filepath.Join(t.TempDir(), "scope.yaml"), strings.Replace(string(data), "checks:\n", repository+"checks:\n", 1), 0o600)
		labels := "labels := map[string]string{\"type\": \"organization\", \"organization\": name}\n"
		repo := changed(t, "repository", labels, labels+"\tif name == \"other-org\" {\n\t\tlabels[\"repository\"] = \"app\"\n\t}\n")
		policies := t.TempDir()
		text, err := os.ReadFile(policyExample + "/policies/org_settings_reviewed.rego")
		if err != nil {
			t.Fatal(err)
		}
		writeText(t, filepath.Join(policies, "org.rego"), string(text), 0o600)
		writeText(t, filepath.Join(policies, "other.rego"), "package compliance_framework.other\n\ntitle := \"x\"\n\ndescription := \"x\"\n\nviolation contains {\"id\": \"x\"} if input.nothing\n", 0o600)
		const theOther = ", subject: { organization: other-org } }\nstate: { organization: [{ key: other-org, merge: { updated_at: \"2026-01-11T09:00:00Z\""
		archived, open := theOther+", archived_at: \"2026-01-12T09:00:00Z\" } }] }", theOther+" } }] }"
		for _, tc := range []struct{ outcome, state, right, wrong string }{
			{"skip", archived, "as-expected skipped", "no-evidence never-for-subject"},
			{"not-sent", archived, "no-evidence skipped", "as-expected never-for-subject"},
			{"fail", open, "as-expected", "no-evidence never-for-subject"},
		} {
			code := func(want string) int { return map[bool]int{true: 0, false: 1}[strings.HasPrefix(want, "as-expected")] }
			one(t, []string{"--manifest", plan, "--policies", policies}, orgScenario(t, tc.outcome, tc.state), code(tc.right), tc.right)
			one(t, []string{"--manifest", plan, "--policies", policies, "--plugin", repo}, orgScenario(t, tc.outcome, tc.state), code(tc.wrong), tc.wrong)
			// A person who forgets the type repository gets no answer, in the place of one that the plan would not give.
			one(t, []string{"--checks", policyExample + "/scenarios/checks.json", "--policies", policies}, orgScenario(t, tc.outcome, tc.state), code(tc.right), tc.right)
			one(t, []string{"--checks", policyExample + "/scenarios/checks.json", "--policies", policies, "--plugin", repo}, orgScenario(t, tc.outcome, tc.state), 3, "not-judged other-subject-types")
			complete := replaced(t, policyExample+"/scenarios/checks.json", `"labels": ["type"] }`, `"labels": ["type"] }, { "type": "repository", "identityLabels": ["organization", "repository"] }`)
			one(t, []string{"--checks", complete, "--policies", policies, "--plugin", repo}, orgScenario(t, tc.outcome, tc.state), code(tc.wrong), tc.wrong)
		}
	})
	// The other way round: a repository that lost its name still has that of its organization.
	t.Run("a repository without its name", func(t *testing.T) {
		data, err := os.ReadFile(policyExample + "/scenarios/checks.json")
		if err != nil {
			t.Fatal(err)
		}
		text := strings.NewReplacer(`"labels": ["type"] }`, `"labels": ["type"] }, { "type": "repository", "identityLabels": ["organization", "repository"], "labels": ["type"] }`, `"subject": "organization"`, `"subject": "repository"`).Replace(string(data))
		checks := writeText(t, filepath.Join(t.TempDir(), "checks.json"), text, 0o600)
		labels := "labels := map[string]string{\"type\": \"organization\", \"organization\": name}\n"
		nameless := changed(t, "without-name", labels, labels+"\tif name == \"other-org\" {\n\t\tlabels[\"repository\"] = \"\"\n\t}\n")
		scenario := orgScenario(t, "not-sent", ", subject: { organization: other-org, repository: app } }\nstate: {}")
		one(t, []string{"--checks", checks}, scenario, 0, "as-expected never-for-subject") // that of the organization
		one(t, []string{"--checks", checks, "--plugin", nameless}, scenario, 3, "not-judged other-labels")
	})
	// The same text at the end can be the agent's when the plugin has gone.
	t.Run("a plugin that crashes", func(t *testing.T) {
		const well = "return &proto.EvalResponse{Status: proto.ExecutionStatus_SUCCESS}, nil"
		for name, end := range map[string]string{"panic": "panic(\"over\")", "gone": "func() { p, _ := os.FindProcess(os.Getpid()); _ = p.Kill(); select {} }()"} {
			pairs := []string{well, end + "\n\t" + well}
			if name == "gone" {
				pairs = append(pairs, "\"net/url\"", "\"net/url\"\n\t\"os\"")
			}
			one(t, []string{"--plugin", changed(t, name, pairs...)}, orgScenario(t, "fail, agent: fails", subject+" }"+reviewed+" } }] }"), 3, "not-judged agent-failed")
		}
	})
	t.Run("an evaluator that is changed", func(t *testing.T) {
		changed := t.TempDir()
		writeText(t, filepath.Join(changed, policy.Program), "#!/bin/sh\n\""+filepath.Join(bin, policy.Program)+"\" \"$@\" | sed 's/\"not-satisfied\"/\"satisfied\"/g'\n", 0o755)
		t.Setenv("PATH", changed+string(os.PathListSeparator)+path)
		one(t, nil, orgScenario(t, "fail", subject+" }"+reviewed+" } }] }"), 3, "not-judged evaluation-differs")
	})
	t.Run("what is kept", func(t *testing.T) {
		for _, level := range []string{"info", "debug"} {
			out := one(t, []string{"--log-level", level}, orgScenario(t, "fail", subject+" }"+reviewed+" } }] }"), 0, "as-expected")
			inputs, _ := filepath.Glob(filepath.Join(out, "01-one", "inputs", "*.json"))
			if (len(inputs) == 2) != (level == "debug") { // one for each organization
				t.Errorf("%s: the inputs are %q", level, inputs)
			}
			for _, file := range append(inputs, filepath.Join(out, "01-one", "evidence.json"), filepath.Join(out, "01-one", "agent.log")) {
				info, err := os.Stat(file)
				if (err == nil) != (level == "debug") || err == nil && info.Mode().Perm() != 0o600 {
					t.Errorf("%s: %s: %v, %v", level, file, info, err)
				}
			}
			err := filepath.WalkDir(out, func(file string, d fs.DirEntry, err error) error {
				if err != nil || d.IsDir() {
					return err
				}
				data, err := os.ReadFile(file)
				if strings.Contains(string(data), "emu_") {
					t.Errorf("%s: %s has a credential", level, file)
				}
				return err
			})
			if err != nil {
				t.Error(err)
			}
		}
	})
}

// Whoever builds an emulator, or imports the kit, gets neither OPA nor the API with it.
func TestThePolicyEvaluatorStaysOutOfThisModule(t *testing.T) {
	// go.mod names every module that a package or a test here needs. The graph behind it would want the go.mod of each, which
	// a machine that has only built this module does not have, and tests reach no network.
	mod, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(mod), "\tgoogle.golang.org/grpc v") {
		t.Error("go.mod has another form than this test looks for")
	}
	for _, unwanted := range []string{"github.com/open-policy-agent/", "github.com/compliance-framework/api", "github.com/compliance-framework/agent"} {
		if strings.Contains(string(mod), unwanted) {
			t.Errorf("the module needs %s", unwanted)
		}
	}
}

// A policy can name the zone Local. The evaluator has to find the one that the agent and its plugin had, and gets nothing else.
func TestTheEvaluatorHasTheZoneOfTheAgent(t *testing.T) {
	bin := t.TempDir()
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	seen := filepath.Join(bin, "seen")
	writeText(t, filepath.Join(bin, policy.Program), "#!/bin/sh\n/usr/bin/env >> "+seen+"\necho '{\"protocol\":6}'\n", 0o755)
	for _, tc := range []struct{ environ, want []string }{
		{[]string{"TZ=Pacific/Kiritimati", "TOKEN=x", "ZONEINFO=/z", "XTZ=no"}, []string{"TZ=Pacific/Kiritimati", "ZONEINFO=/z"}},
		{[]string{"TZ=UTC", "TZ="}, []string{"TZ="}}, // the last one counts, and an empty one is UTC
		{[]string{"TOKEN=x"}, nil},
	} {
		if err := os.RemoveAll(seen); err != nil {
			t.Fatal(err)
		}
		ev, err := env{environ: tc.environ, stderr: io.Discard}.findEvaluator(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ev.evaluate(t.Context(), &policy.Request{}); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(seen)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, line := range strings.Fields(string(data)) {
			if name, _, _ := strings.Cut(line, "="); !slices.Contains([]string{"PWD", "SHLVL", "_", "OLDPWD"}, name) { // the shell's own
				got = append(got, line)
			}
		}
		slices.Sort(got)
		if !slices.Equal(slices.Compact(got), tc.want) { // for both calls
			t.Errorf("of %q it gets %q", tc.environ, got)
		}
	}
}
