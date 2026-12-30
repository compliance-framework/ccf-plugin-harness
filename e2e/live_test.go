package e2e

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/e2e/stack"
	"github.com/compliance-framework/ccf-plugin-harness/proxy"
)

const liveRoot = "HARNESS_E2E_ROOT"

// machine is the environment before offline.Main changes it: a build of the plugin downloads its modules.
var machine = os.Environ()

// TestLive runs the plugin and the policies of testdata on a real stack, as they are and with each fault. It needs one:
//
//	harness env up ccf-e2e --plugin plugin-reference --emulator-dir internal/refemu --root DIR --api 0.23.0 --agent 0.10.0
//	HARNESS_E2E_ROOT=DIR go test -run TestLive -timeout 60m ./e2e
func TestLive(t *testing.T) {
	root := os.Getenv(liveRoot)
	if root == "" {
		t.Skip("there is no stack: " + liveRoot + " names the --root of harness env up ccf-e2e")
	}
	type edit struct{ file, from, to string } // file is below testdata; without from it is a new one
	plugin := func(fault string) []edit {
		return []edit{{"plugin-reference/fault.go", `FAULT = ""`, `FAULT = "` + fault + `"`}}
	}
	policy := func(name, from, to string) []edit {
		return []edit{{"plugin-reference-policies/policies/" + name + "/" + name + ".rego", from, to}}
	}
	pages := func(follows string) []edit {
		var out []edit
		for _, list := range []string{"/members", "/teams", `"/organizations`} {
			out = append(out, edit{"plugin-reference/main.go", list + "?per_page=2", list + "?per_page=100"})
		}
		return append(out, edit{"plugin-reference/main.go", "ipAllowListEntries(first: 2,", "ipAllowListEntries(first: 100,"},
			edit{"plugin-reference/main.go", `header.Get("Link")); m != nil`, `header.Get("Link")); m != nil && ` + follows})
	}
	fixed := []edit{{"plugin-reference/main.go", `strings.TrimSuffix(p.config["base_url"], "/")`, `"https://api.github.com"`}}
	modes := map[string]string{"a plugin with a fixed address": proxy.ModeForward, "a plugin with a setting, in the mode for a fixed address": proxy.ModeForward,
		"a client that takes no proxy": proxy.ModeForward, "a second client that takes no proxy": proxy.ModeForward} // of the others it is endpoint
	scenario := func(outcome string) edit {
		return edit{"plugin-reference-policies/scenarios/org_second_rule/" + outcome + ".yaml", "",
			replaced(t, "testdata/plugin-reference-policies/scenarios/org_owners_limited/"+outcome+".yaml", "id: org_owners_limited,", "id: org_second_rule,")}
	}
	release, err := stack.Lock(root, "TestLive")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = release() }()
	for _, c := range []struct {
		name  string
		edits []edit
		kinds []string // each has to be there
		only  bool     // and nothing else
	}{
		{"as it is", nil, nil, true},
		{"a policy that skips", policy("org_two_factor_required", `if input.kind != "organization"`, `if true`), []string{"evidence-missing", "item-not-seen"}, false},
		{"a wrong outcome", plugin("evidence-state"), []string{"evidence-state"}, true},
		{"a subject twice", plugin("evidence-duplicate"), []string{"evidence-duplicate"}, true},
		{"no subject template", plugin("subject-template-missing"), []string{"component-missing", "subject-template-missing"}, true},
		{"no component", plugin("component-missing"), []string{"component-missing"}, true},
		{"a risk template without its CWE", policy("org_two_factor_required", `"external_id": "CWE-308"`, `"external_id": "CWE-1"`), []string{"risk-cwe"}, true},
		{"no risk template", policy("org_two_factor_required", `risk_templates := [{`, `other_templates := [{`), []string{"risk-missing", "risk-template-missing"}, true},
		{"a violation that no template has", policy("org_two_factor_required", `violation contains {"id": "two_factor_not_required"}`, `violation contains {"id": "another"}`), []string{"evidence-violation", "risk-missing"}, true},
		{"ids that change", plugin("stream-id-changed"), []string{"stream-id-changed"}, true},
		{"an operation that is not called", plugin("operation-not-exercised"), []string{"item-not-seen", "operation-not-exercised"}, true},
		{"errors that nobody reads", plugin("gate"), []string{"gate/errors"}, true},
		{"a client at the vendor's address", plugin("proxy-escape"), []string{"proxy-escape"}, true},
		{"a client that asks for a hundred", pages("true"), nil, true},
		{"a client that takes the first page for all", pages("false"), []string{"evidence-state", "gate/coverage", "page-not-followed"}, true},
		{"a policy that is evaluated on another subject", append(policy("org_two_factor_required", `if input.kind != "organization"`, `if input.kind != "repository"`),
			edit{"plugin-reference/main.go", "repository = map[string]any{}", `repository = map[string]any{"settings": map[string]any{"two_factor_requirement_enabled": settings.TwoFactor}}`}),
			[]string{"evidence-missing", "evidence-other-subject", "item-not-seen"}, true},
		{"two checks of a package, and one has no rule", append(policy("org_owners_limited", `"violation_ids": ["too_many_owners"]`, `"violation_ids": ["too_many_owners", "second_rule"]`),
			edit{"scope.yaml", "skipped: []", secondRule}, scenario("pass"), scenario("fail")), []string{"evidence-violation"}, true},
		{"a policy that needs its data file", append(policy("org_owners_limited", "default max_owners := 3\n", ""), edit{"plugin-reference-policies/policies/data.json", "", `{"max_owners": 3}`}), nil, true},
		{"a policy that does not compile", policy("code_owners", "violation contains", "violation contain"), []string{"build-failed"}, true},
		{"a plugin that does not compile", plugin(`" + 1 + "`), []string{"build-failed"}, true},
		{"a plugin with a fixed address", fixed, nil, true},
		{"a plugin with a fixed address, in the other mode", fixed, []string{"evidence-missing", "proxy-escape"}, false},
		{"a plugin with a setting, in the mode for a fixed address", nil, nil, true},
		{"a second client that takes no proxy", slices.Concat(fixed, plugin("past-the-proxy")), []string{"proxy-escape"}, true},
		{"a client that takes no proxy", slices.Concat(fixed, plugin("own-transport")), []string{"agent-failed", "evidence-missing"}, false},
	} {
		t.Run(c.name, func(t *testing.T) { // one after the other: there is one stack
			dir := t.TempDir()
			if err := os.CopyFS(dir, os.DirFS("testdata")); err != nil {
				t.Fatal(err)
			}
			for _, e := range c.edits {
				name := filepath.Join(dir, e.file)
				if e.from == "" {
					put(t, name, e.to)
					continue
				}
				data, err := os.ReadFile(name)
				if err != nil || !strings.Contains(string(data), e.from) {
					t.Fatalf("%s has no %q, %v", e.file, e.from, err)
				}
				if err := os.WriteFile(name, []byte(strings.Replace(string(data), e.from, e.to, 1)), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			s, err := stack.Open(t.Context(), root)
			if err != nil {
				t.Fatal(err)
			}
			r, err := Run(context.Background(), Options{Manifest: filepath.Join(dir, "scope.yaml"), Plugin: filepath.Join(dir, "plugin-reference"),
				Policies: []string{filepath.Join(dir, "plugin-reference-policies")}, Out: filepath.Join(dir, "out"), Work: s.Dir(), Mode: modes[c.name], Stack: s, StackPlugin: s.Plugin,
				API: stack.API, EmulatorAdmin: stack.EmulatorAdmin, Registry: stack.Registry, AgentAPI: s.AgentAPI, AgentRegistry: s.AgentRegistry,
				Environ: machine, Wait: 30 * time.Second, Say: func(line string) { t.Log(line) }})
			if err != nil {
				t.Fatal(err)
			}
			got := kinds(r)
			missing := slices.DeleteFunc(slices.Clone(c.kinds), func(k string) bool { return slices.Contains(got, k) })
			if len(missing) > 0 || c.only && len(got) != len(c.kinds) || (r.Result == "passed") != (c.kinds == nil) {
				data, _ := contract.JSON(r.Failures)
				t.Errorf("%s with %v, want %v\n%s", r.Result, got, c.kinds, data)
			}
			if c.name == "a client that takes no proxy" { // no report has its calls, so this is all that tells of them
				i := slices.IndexFunc(r.Failures, func(f contract.E2EFailure) bool { return f.Kind == "agent-failed" })
				if i < 0 {
					t.Fatalf("it ended with %v", got)
				}
				if hint := fmt.Sprint(r.Failures[i].Facts["hint"]); !strings.Contains(hint, "wanted to reach api.github.com by itself") || slices.Contains(got, "proxy-escape") {
					t.Errorf("the hint is %q, with %v", hint, got)
				}
			}
		})
	}
}

// The interface that a run needs is that of the real stack.
var _ Stack = (*stack.Stack)(nil)
