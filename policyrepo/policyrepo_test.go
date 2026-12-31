package policyrepo

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/kit"
	"github.com/compliance-framework/ccf-plugin-harness/policy"
)

const (
	checks = `{ "apiVersion": "harness.ccf.dev/v1alpha1", "kind": "PolicyChecks", "plugin": "plugin-reference", "repo": "plugin-reference-policies",
  "subjects": [{ "type": "organization", "identityLabels": ["organization"] }],
  "checks": [{ "id": "mfa", "package": "compliance_framework.mfa", "subject": "organization", "violations": ["mfa_off"] }] }`
	header   = "apiVersion: harness.ccf.dev/v1alpha1\nkind: Scenario\nmetadata: { name: x, description: X }\nextends: baseline\nstate: {}\n"
	emulator = "../internal/refemu"
)

func scenario(id, outcome string) string {
	return header + "check: { id: " + id + ", outcome: " + outcome + ", subject: { organization: example-org } }\n"
}

// good is a repo in which nothing is missing.
func good() map[string]string {
	return map[string]string{
		"scenarios/checks.json":         checks,
		"scenarios/mfa/pass.yaml":       scenario("mfa", "pass"),
		"scenarios/mfa/fail.yaml":       scenario("mfa", "fail"),
		"scenarios/mfa/unreadable.yaml": scenario("mfa", "skip"),
	}
}

func mfa() map[string]policy.Source {
	return map[string]policy.Source{
		"mfa.rego":         {Package: "compliance_framework.mfa", Violations: []string{"mfa_off"}},
		"lib/helpers.rego": {Package: "ccf_libs.helpers"},
	}
}

func repo(t *testing.T, tree map[string]string, sources map[string]policy.Source) *Repo {
	t.Helper()
	r, err := Open(write(t, tree), "policies", sources)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func write(t *testing.T, tree map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, text := range tree {
		if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func applies(name string, data []byte) error {
	return kit.CheckScenario(os.DirFS(emulator), name, data)
}

func TestProblems(t *testing.T) {
	const makefile = "scenarios: ## x\n\ttrue\n\ncheck:\n\ttrue\n"
	other := policy.Source{Package: "compliance_framework.other", Violations: []string{"b", "a"}}
	for name, tc := range map[string]struct {
		change func(tree map[string]string, sources map[string]policy.Source)
		want   []string // each a part of the problem at its place; none: all is well
	}{
		"nothing": {func(map[string]string, map[string]policy.Source) {}, nil},
		"a new policy": {func(_ map[string]string, s map[string]policy.Source) { s["other.rego"] = other },
			[]string{"policies/other.rego: needs scenarios/other/pass.yaml, fail.yaml and unreadable.yaml. `harness init scenarios other` creates what is missing"}},
		"with a Makefile": {func(tree map[string]string, s map[string]policy.Source) {
			s["other.rego"], tree["Makefile"] = other, makefile
		},
			[]string{"`make scenarios POLICY=other` creates"}},
		"one scenario is missing": {func(tree map[string]string, _ map[string]policy.Source) {
			delete(tree, "scenarios/mfa/unreadable.yaml")
		},
			[]string{"policies/mfa.rego: needs scenarios/mfa/unreadable.yaml. "}},
		"it is not in checks.json": {func(tree map[string]string, s map[string]policy.Source) {
			s["other.rego"] = other
			for _, name := range []string{"pass", "fail", "unreadable"} {
				tree["scenarios/other/"+name+".yaml"] = scenario("other", map[string]string{"unreadable": "not-sent"}[name]+map[string]string{"pass": "pass", "fail": "fail"}[name])
			}
		}, []string{"policies/other.rego: is not in scenarios/checks.json. `harness init scenarios other` adds it"}},
		"other violations": {func(_ map[string]string, s map[string]policy.Source) {
			s["mfa.rego"] = policy.Source{Package: "compliance_framework.mfa", Violations: []string{"mfa_off", "mfa_weak"}}
		}, []string{"policies/mfa.rego: gives the violations mfa_off, mfa_weak, and scenarios/checks.json has mfa_off for it"}},
		"a violation without a risk": {func(tree map[string]string, s map[string]policy.Source) {
			s["mfa.rego"] = policy.Source{Package: "compliance_framework.mfa", Violations: []string{"mfa_weak"}, Risks: []string{"mfa_off"}}
			tree["scenarios/checks.json"] = strings.Replace(checks, `"mfa_off"`, `"mfa_weak"`, 1)
		}, []string{"policies/mfa.rego: gives the violations mfa_weak, and none of its risk_templates has them in violation_ids, so CCF would make no risk of them. The templates have mfa_off"}},
		"each has its risk": {func(_ map[string]string, s map[string]policy.Source) {
			s["mfa.rego"] = policy.Source{Package: "compliance_framework.mfa", Violations: []string{"mfa_off"}, Risks: []string{"mfa_off", "old"}}
		}, nil},
		"a template for all": {func(_ map[string]string, s map[string]policy.Source) {
			s["mfa.rego"] = policy.Source{Package: "compliance_framework.mfa", Violations: []string{"mfa_off"}, Risks: []string{"old"}, AnyRisk: true}
		}, nil},
		"the templates in another file": {func(_ map[string]string, s map[string]policy.Source) {
			s["risks.rego"] = policy.Source{Package: "compliance_framework.mfa", Risks: []string{"mfa_off"}}
		}, nil},
		"some that nobody can read off": {func(_ map[string]string, s map[string]policy.Source) {
			s["mfa.rego"] = policy.Source{Package: "compliance_framework.mfa", Violations: []string{"mfa_weak"}, Open: true}
		}, nil},
		"no violation": {func(_ map[string]string, s map[string]policy.Source) {
			s["other.rego"] = policy.Source{Package: "compliance_framework.other"}
		}, []string{"policies/other.rego: has no rule violation, so it can never fail"}},
		"no id": {func(_ map[string]string, s map[string]policy.Source) {
			s["other.rego"] = policy.Source{Package: "compliance_framework.other", Open: true}
		}, []string{"policies/other.rego: gives its violations no id"}},
		"not filled in": {func(tree map[string]string, _ map[string]policy.Source) {
			tree["scenarios/mfa/fail.yaml"] = "a: b\nc: FILL_IN a field\n"
		}, []string{"scenarios/mfa/fail.yaml:2: still says FILL_IN"}},
		"a wrong resource": {func(tree map[string]string, _ map[string]policy.Source) {
			tree["scenarios/mfa/fail.yaml"] = strings.Replace(scenario("mfa", "fail"), "state: {}", "state: { nothing: [{ key: a, remove: true }] }", 1)
		}, []string{"scenarios/mfa/fail.yaml: state"}},
		"no check": {func(tree map[string]string, _ map[string]policy.Source) { tree["scenarios/mfa/more.yaml"] = header }, []string{"more.yaml: has no check"}},
		"another check": {func(tree map[string]string, _ map[string]policy.Source) {
			tree["scenarios/mfa/pass.yaml"] = scenario("sso", "pass")
		}, []string{"pass.yaml: check.id is sso, and the file is in the folder of mfa"}},
		"another outcome": {func(tree map[string]string, _ map[string]policy.Source) {
			tree["scenarios/mfa/pass.yaml"] = scenario("mfa", "fail")
		}, []string{"pass.yaml: check.outcome is fail, and in a file of this name it has to be pass or skip"}},
		"it never passes": {func(tree map[string]string, _ map[string]policy.Source) {
			tree["scenarios/mfa/pass.yaml"] = scenario("mfa", "skip")
		}, nil},
		"it passes unread": {func(tree map[string]string, _ map[string]policy.Source) {
			tree["scenarios/mfa/unreadable.yaml"] = scenario("mfa", "pass")
		}, []string{"unreadable.yaml: check.outcome is pass"}},
		"it fails unread": {func(tree map[string]string, _ map[string]policy.Source) {
			tree["scenarios/mfa/unreadable.yaml"] = scenario("mfa", "fail")
		}, nil},
		"a policy that is gone": {func(_ map[string]string, s map[string]policy.Source) {
			delete(s, "mfa.rego")
			s["other.rego"] = policy.Source{Package: "ccf_libs.x"}
		},
			[]string{"scenarios/checks.json: has the check mfa, and no policy has its package compliance_framework.mfa"}},
		"a folder of nobody": {func(tree map[string]string, _ map[string]policy.Source) {
			tree["scenarios/mfa_enabled/pass.yaml"] = scenario("mfa", "pass")
		},
			[]string{"scenarios/mfa_enabled: is of no policy"}},
	} {
		t.Run(name, func(t *testing.T) {
			tree, sources := good(), mfa()
			tc.change(tree, sources)
			r := repo(t, tree, sources)
			got, err := r.Problems(r.Policies, true, applies)
			if err != nil || len(got) != len(tc.want) {
				t.Fatalf("%v, %v, want %q", got, err, tc.want)
			}
			for i, want := range tc.want {
				if !strings.Contains(got[i].String(), want) {
					t.Errorf("%q, want %q in it", got[i], want)
				}
			}
		})
	}
}

// Of one policy only what is its own is said.
func TestProblemsOfOnePolicy(t *testing.T) {
	tree, sources := good(), mfa()
	tree["scenarios/nobody/pass.yaml"] = scenario("nobody", "pass")
	sources["other.rego"] = policy.Source{Package: "compliance_framework.other", Violations: []string{"a"}}
	r := repo(t, tree, sources)
	for _, name := range []string{"mfa", "mfa.rego", "policies/mfa.rego", "compliance_framework.mfa"} {
		which, err := r.Select([]string{name, name})
		if err != nil || len(which) != 1 || which[0].ID != "mfa" {
			t.Fatalf("%s gives %+v, %v", name, which, err)
		}
		if got, err := r.Problems(which, false, applies); err != nil || len(got) > 0 {
			t.Errorf("%v, %v", got, err)
		}
	}
	if _, err := r.Select([]string{"mfaa"}); err == nil || !strings.Contains(err.Error(), "The policies are mfa, other") {
		t.Errorf("%v", err)
	}
}

func TestOpenRefuses(t *testing.T) {
	plugin := good()
	plugin[contract.PolicyPluginFile] = "apiVersion: harness.ccf.dev/v1alpha1\nkind: PolicyPlugin\nversion: main\n"
	for want, tree := range map[string]map[string]string{"scenarios/checks.json is not there": {}, "version: must be a release": plugin} {
		if _, err := Open(write(t, tree), "policies", nil); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v, want %q", err, want)
		}
	}
}

// What it writes is complete but for what only the author knows: with that filled in nothing is left to do.
func TestCreate(t *testing.T) {
	vendor, err := VendorOf(os.DirFS(emulator))
	if err != nil {
		t.Fatal(err)
	}
	sources := mfa()
	sources["gh_new.rego"] = policy.Source{Package: "compliance_framework.new", Violations: []string{"late"}}
	r := repo(t, good(), sources)
	done, err := r.Create(r.Policies, vendor, "")
	if err != nil || !slices.Equal(done.Listed, []string{"gh_new"}) || !slices.Equal(done.Files, []string{"scenarios/gh_new/pass.yaml", "scenarios/gh_new/fail.yaml", "scenarios/gh_new/unreadable.yaml"}) {
		t.Fatalf("%+v, %v", done, err)
	}
	open := func() *Repo {
		r, err := Open(r.Dir, "policies", sources)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	r = open()
	left, err := r.Problems(r.Policies, true, applies)
	if err != nil || len(left) == 0 || slices.ContainsFunc(left, func(p Problem) bool { return !strings.Contains(p.Text, Marker) }) {
		t.Errorf("%v, %v", left, err)
	}
	fill := strings.NewReplacer(Marker+": a field of the vendor's API, and a value on which the policy fails", "two_factor_requirement_enabled: false", "op: "+Marker, "op: orgs/get", Marker+" ", "")
	for _, file := range done.Files {
		full := filepath.Join(r.Dir, file)
		data, err := os.ReadFile(full)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(fill.Replace(string(data))), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if left, err := r.Problems(r.Policies, true, applies); err != nil || len(left) > 0 {
		t.Errorf("%v, %v", left, err)
	}
	// A second time there is nothing to do, and what the author wrote stays.
	if done, err := open().Create(r.Policies, vendor, ""); err != nil || len(done.Files)+len(done.Listed) > 0 {
		t.Errorf("%+v, %v", done, err)
	}
	// An id more, and only checks.json changes.
	sources["gh_new.rego"] = policy.Source{Package: "compliance_framework.new", Violations: []string{"late", "never"}}
	r = open()
	if done, err := r.Create(r.Policies, vendor, ""); err != nil || len(done.Files) > 0 || !slices.Equal(done.Listed, []string{"gh_new"}) {
		t.Errorf("%+v, %v", done, err)
	}
	if left, err := open().Problems(open().Policies, true, applies); err != nil || len(left) > 0 {
		t.Errorf("%v, %v", left, err)
	}
}

func TestCreateRefuses(t *testing.T) {
	const second = `"subjects": [{ "type": "repository", "identityLabels": ["organization", "repository"] }, `
	other := policy.Source{Package: "compliance_framework.other", Violations: []string{"a"}}
	for name, tc := range map[string]struct {
		checks, subject string
		source          policy.Source
		want            string // empty: it does it
	}{
		"several types":        {strings.Replace(checks, `"subjects": [`, second, 1), "", other, "--subject repository. The plugin has the subject types repository, organization"},
		"one of them":          {strings.Replace(checks, `"subjects": [`, second, 1), "repository", other, ""},
		"a type that is none":  {checks, "team", other, `no subject type "team"`},
		"a plan":               {strings.Replace(checks, `"subjects"`, `"manifest": { "commit": "`+strings.Repeat("1", 40)+`", "sha256": "`+strings.Repeat("2", 64)+`" }, "subjects"`, 1), "", other, "harness scope project"},
		"a policy without ids": {checks, "", policy.Source{Package: "compliance_framework.other", Open: true}, "no id"},
	} {
		tree, sources := good(), mfa()
		tree["scenarios/checks.json"], sources["other.rego"] = tc.checks, tc.source
		r := repo(t, tree, sources)
		_, err := r.Create(r.Policies, &Vendor{}, tc.subject)
		if (err == nil) != (tc.want == "") || err != nil && !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
		if _, there := os.Stat(filepath.Join(r.Dir, "scenarios/other")); (there == nil) != (tc.want == "") {
			t.Errorf("%s: the folder: %v", name, there)
		}
	}
}

func TestRunOf(t *testing.T) {
	config := &contract.PluginE2E{Runs: []contract.PluginRun{{Name: "app", Without: []string{"ip"}}, {Name: "token"}}}
	for _, tc := range []struct{ id, wanted, run string }{{"mfa", "", "app"}, {"ip", "", "token"}, {"mfa", "token", "token"}, {"ip", "app", ""}, {"mfa", "other", ""}} {
		r := &Repo{}
		if tc.wanted != "" {
			r.Plugin = &contract.PolicyPlugin{Run: tc.wanted}
		}
		run, err := r.RunOf(tc.id, config)
		if run.Name != tc.run || (err != nil) != (tc.run == "") {
			t.Errorf("%+v gives %q, %v", tc, run.Name, err)
		}
	}
}

func TestRunOfTakesWhatThePoliciesNeed(t *testing.T) {
	config := &contract.PluginE2E{Runs: []contract.PluginRun{{Name: "token", Config: map[string]string{"base_url": "${EMU_URL}", "policy_input": "{}", "depth": "1"}}}}
	for name, tc := range map[string]struct {
		own  map[string]string
		want string // the configuration, or the error
	}{
		"nothing":           {nil, "map[base_url:${EMU_URL} depth:1 policy_input:{}]"},
		"in place of a key": {map[string]string{"policy_input": `{"min": 2}`}, `map[base_url:${EMU_URL} depth:1 policy_input:{"min": 2}]`},
		"another key":       {map[string]string{"limits": "2"}, "map[base_url:${EMU_URL} depth:1 limits:2 policy_input:{}]"},
		"the address":       {map[string]string{"base_url": "https://api.example.com"}, "scenarios/plugin.yaml: config.base_url: the run token of the plugin's e2e/plugin.yaml has the emulator's address"},
		"one that is alike": {map[string]string{"policy-input": "{}"}, "scenarios/plugin.yaml: config: policy_input and policy-input differ only in - and _"},
	} {
		run, err := (&Repo{Plugin: &contract.PolicyPlugin{Config: tc.own}}).RunOf("mfa", config)
		got := fmt.Sprint(run.Config)
		if err != nil {
			got = err.Error()
		}
		if !strings.HasPrefix(got, tc.want) {
			t.Errorf("%s gives %s, want %s", name, got, tc.want)
		}
	}
	if got := fmt.Sprint(config.Runs[0].Config); got != "map[base_url:${EMU_URL} depth:1 policy_input:{}]" {
		t.Errorf("the plugin's own is now %s", got)
	}
}

func TestAdvice(t *testing.T) {
	const skipped, not, sat, sent = contract.PolicySkipped, contract.PolicyNotSatisfied, contract.PolicySatisfied, contract.PolicyNotSent
	for _, tc := range []struct {
		r    contract.PolicyResult
		want string
	}{
		{contract.PolicyResult{Expected: skipped, Got: sat, Result: contract.OtherOutcome}, "is satisfied on data that nobody could read. Give the policy a skip_reason"},
		{contract.PolicyResult{Expected: skipped, Got: not, Violations: []string{"late"}, Result: contract.OtherOutcome}, "not-satisfied (late) on data that nobody could read"},
		{contract.PolicyResult{Expected: skipped, Result: contract.NotJudged, Reason: "agent-failed"}, "write outcome: not-sent and agent: fails"},
		{contract.PolicyResult{Expected: skipped, Result: contract.NotJudged, Reason: "agent-failed", Evidence: 1}, "add agent: fails"},
		{contract.PolicyResult{Expected: skipped, Result: contract.NotJudged, Reason: "scenario-not-reached"}, "Look at op"},
		{contract.PolicyResult{Expected: skipped, Result: contract.NoEvidence, Reason: "nothing-evaluated"}, "write outcome: not-sent"},
		{contract.PolicyResult{Expected: sent, Result: contract.OtherOutcome, Reason: "skipped"}, "Write outcome: skip"},
		{contract.PolicyResult{Expected: not, Result: contract.NoEvidence, Reason: "skipped"}, "did not find in its input what it reads"},
		{contract.PolicyResult{Expected: not, Got: sat, Result: contract.OtherOutcome}, "is satisfied, and the scenario expects not-satisfied"},
		{contract.PolicyResult{Expected: not, Got: not, Violations: []string{"x"}, Result: contract.OtherOutcome, Reason: "other-violation"}, "no violation of its own"},
		{contract.PolicyResult{Status: 404, Expected: skipped, Got: sat, Result: contract.OtherOutcome}, "is satisfied when the call under faults fails with 404"},
		{contract.PolicyResult{Status: 404, Expected: skipped, Result: contract.NotJudged, Reason: "agent-failed"}, "could not be judged when the call under faults fails with 404"},
		{contract.PolicyResult{Expected: sat, Result: contract.NotJudged, Reason: "sandbox"}, "the lines above say why"},
	} {
		if got := Advice(tc.r); !strings.Contains(got, tc.want) {
			t.Errorf("%+v gives %q, want %q in it", tc.r, got, tc.want)
		}
	}
}
