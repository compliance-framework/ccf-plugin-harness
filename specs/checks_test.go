package specs

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

const policyRepo = "plugin-github-settings-policies"

func projectChecks(t *testing.T, plan Plan) *contract.PolicyChecks {
	t.Helper()
	c, err := ProjectChecks(plan, policyRepo)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestProjectChecks(t *testing.T) {
	var before []byte
	for range 2 { // the same plan gives the same bytes
		data, err := contract.JSON(projectChecks(t, plan(t)))
		if err != nil {
			t.Fatal(err)
		}
		if before != nil && !bytes.Equal(before, data) {
			t.Errorf("the second time gives\n%s\nand the first gave\n%s", data, before)
		}
		before = data
	}
	good, err := os.ReadFile("../contract/testdata/good/checks.json")
	if err != nil || !bytes.Equal(before, good) {
		t.Errorf("contract/testdata/good/checks.json is not what the plan gives (%v):\n%s", err, before)
	}
}

// Each policy repo gets its own checks, and all of them every subject type.
func TestProjectChecksOfOneRepo(t *testing.T) {
	p := plan(t)
	other := p.Repos.Policies[0]
	other.Name = "plugin-github-settings-teams-policies"
	p.Repos.Policies = append(p.Repos.Policies, other)
	team := p.Subjects[0]
	team.Type, team.IdentityLabels = "team", []string{"organization", "team"}
	p.Subjects = append(p.Subjects, team)
	if _, err := ProjectChecks(p, other.Name); err == nil || !strings.Contains(err.Error(), "the plan has no check in "+other.Name) {
		t.Errorf("a repo without a check gives %v", err)
	}
	p.Checks[1].Repo = other.Name
	for repo, id := range map[string]string{policyRepo: p.Checks[0].ID, other.Name: p.Checks[1].ID} {
		c, err := ProjectChecks(p, repo)
		if err != nil {
			t.Fatal(err)
		}
		if len(c.Checks) != 1 || c.Checks[0].ID != id || c.Repo != repo || len(c.Subjects) != 2 {
			t.Errorf("%s gets %+v", repo, c)
		}
	}
	if _, err := ProjectChecks(p, "plugin-other-policies"); err == nil || !strings.Contains(err.Error(), "the plan has no policy repo plugin-other-policies: it has "+policyRepo) {
		t.Errorf("a repo that is not in the plan gives %v", err)
	}
}

// The file goes to a public repo, and the plan is often in a private one. So every text of the plan is marked here, and what
// comes out has to be of the names that the file is for.
func TestProjectChecksTellsNothingElse(t *testing.T) {
	data, err := contract.JSON(plan(t).Manifest)
	if err != nil {
		t.Fatal(err)
	}
	var tree map[string]any
	if err := json.Unmarshal(data, &tree); err != nil {
		t.Fatal(err)
	}
	// What the plan of the fixtures leaves out.
	first := tree["checks"].([]any)[0].(map[string]any)
	first["workNote"], first["work"] = "x", "change"
	first["practiceItems"] = []any{"x"}
	first["skip"] = map[string]any{"when": "x", "permanent": "x"}
	first["parameters"] = []any{map[string]any{"key": "x", "type": "string", "default": "x", "description": "x"}}
	first["violations"].([]any)[0].(map[string]any)["risk"] = map[string]any{"likelihood": "high", "impact": "critical"}
	tree["subjects"].([]any)[0].(map[string]any)["constantLabels"] = map[string]any{"provider": "x"}
	tree["vendor"].(map[string]any)["auth"].([]any)[0].(map[string]any)["limits"] = "x"
	tree["skipped"] = []any{map[string]any{"what": "x", "reason": "no-docs", "practiceItems": []any{"x"}, "note": "x"}}
	tree["fidelityRisks"] = []any{map[string]any{"what": "x", "note": "x"}}

	marked := map[string]int{"title": 0, "why": 0, "when": 0, "permanent": 0, "note": 0, "workNote": 0, "what": 0, "description": 0, "purpose": 0, "pass": 0, "fail": 0,
		"practice": 0, "practiceItems": 0, "default": 0, "absentWhen": 0, "product": 0, "limits": 0, "provider": 0, "key of a parameter": 0}
	n := 0
	mark := func(key string) string { marked[key]++; n++; return fmt.Sprintf("marked%d", n) }
	var walk func(v any)
	walk = func(v any) {
		switch v := v.(type) {
		case []any:
			for _, one := range v {
				walk(one)
			}
		case map[string]any:
			for key, value := range v {
				_, isText := marked[key]
				switch value := value.(type) {
				case string:
					if isText {
						v[key] = mark(key)
					}
				case []any:
					if isText {
						v[key] = []any{mark(key)}
					} else {
						walk(value)
					}
				default:
					walk(value)
				}
			}
		}
	}
	walk(tree)
	first["parameters"].([]any)[0].(map[string]any)["key"] = mark("key of a parameter")
	for key, times := range marked {
		if times == 0 {
			t.Errorf("the plan has no %s, so nothing here says that it stays there", key)
		}
	}
	if data, err = json.Marshal(tree); err != nil {
		t.Fatal(err)
	}
	m, err := contract.ParseManifest("scope.json", data)
	if err != nil {
		t.Fatal(err)
	}
	p := Plan{Manifest: m, Commit: planCommit, SHA256: contract.Sum(data)}
	out, err := contract.JSON(projectChecks(t, p))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(out, []byte("marked")) {
		t.Errorf("a text of the plan is in it:\n%s", out)
	}
	// Whatever is not marked above shows here.
	may := []string{"harness.ccf.dev/v1alpha1", "PolicyChecks", m.Repos.Plugin.Name, policyRepo, p.Commit, p.SHA256}
	for _, s := range m.Subjects {
		may = append(append(may, s.Type), s.IdentityLabels...)
	}
	for _, c := range m.Checks {
		may = append(append(may, c.ID, c.PolicyPackage(), c.Subject), c.ViolationIDs()...)
	}
	keys := []string{"apiVersion", "kind", "plugin", "repo", "manifest", "commit", "sha256", "subjects", "type", "identityLabels", "checks", "id", "package", "subject", "violations"}
	var look func(v any)
	look = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			for key, value := range v {
				if !slices.Contains(keys, key) {
					t.Errorf("it has the key %s", key)
				}
				look(value)
			}
		case []any:
			for _, one := range v {
				look(one)
			}
		default:
			if text, ok := v.(string); !ok || !slices.Contains(may, text) {
				t.Errorf("it has %v", v)
			}
		}
	}
	var got any
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	look(got)
}

func TestCheckChecks(t *testing.T) {
	p := plan(t)
	if err := CheckChecks(projectChecks(t, p), p, policyRepo); err != nil {
		t.Errorf("what the plan gives is not what it gives: %v", err)
	}
	for _, tc := range []struct {
		name   string
		change func(c *contract.PolicyChecks)
		want   string // empty: nothing differs
	}{
		{"another commit and hash", func(c *contract.PolicyChecks) { c.Manifest = &contract.ScopeSource{Commit: "x", SHA256: "x"} }, ""},
		{"no plan", func(c *contract.PolicyChecks) { c.Manifest = nil }, "it names no plan under manifest"},
		{"another plugin", func(c *contract.PolicyChecks) { c.Plugin = "plugin-x" }, "plugin is plugin-github-settings in the plan and plugin-x in the file"},
		{"another repo", func(c *contract.PolicyChecks) { c.Repo = "plugin-x-policies" }, "repo is " + policyRepo + " in the plan and plugin-x-policies in the file"},
		{"a violation", func(c *contract.PolicyChecks) { c.Checks[1].Violations = []string{"other"} }, "check gh_org_public_repos: violations is public_repos_present in the plan and other in the file"},
		{"a package", func(c *contract.PolicyChecks) { c.Checks[1].Package = "compliance_framework.x" }, "check gh_org_public_repos: package is compliance_framework.public_repos in the plan and compliance_framework.x in the file"},
		{"the subject", func(c *contract.PolicyChecks) { c.Checks[1].Subject = "team" }, "check gh_org_public_repos: subject is organization in the plan and team in the file"},
		{"a check less", func(c *contract.PolicyChecks) { c.Checks = c.Checks[:1] }, "the check gh_org_public_repos of the plan is missing"},
		{"a check more", func(c *contract.PolicyChecks) { c.Checks = append(c.Checks, contract.PolicyOfRepo{ID: "x"}) }, "the check x is not in the plan"},
		{"the order", func(c *contract.PolicyChecks) { slices.Reverse(c.Checks) }, "the checks are not in the plan's order"},
		{"a type less", func(c *contract.PolicyChecks) { c.Subjects = nil }, "the subject type organization of the plan is missing"},
		{"a type more", func(c *contract.PolicyChecks) { c.Subjects = append(c.Subjects, contract.SubjectType{Type: "team"}) }, "the subject type team is not in the plan"},
		{"an identity label", func(c *contract.PolicyChecks) { c.Subjects[0].IdentityLabels = []string{"organization", "x"} }, "subject type organization: identityLabels is organization in the plan and organization, x in the file"},
		{"labels", func(c *contract.PolicyChecks) { c.Subjects[0].Labels = []string{"x"} }, "subject type organization: labels is none in the plan and x in the file"},
	} {
		c := projectChecks(t, plan(t))
		tc.change(c)
		err := CheckChecks(c, p, policyRepo)
		if tc.want == "" {
			if err != nil {
				t.Errorf("%s: %v", tc.name, err)
			}
			continue
		}
		differs, ok := errors.AsType[*MismatchError](err)
		if !ok || len(differs.Problems) != 2 || differs.Problems[0] != contract.ChecksFile+": "+tc.want && !strings.HasPrefix(differs.Problems[0], contract.ChecksFile+": "+tc.want+",") {
			t.Errorf("%s: got %v, want %q", tc.name, err, tc.want)
		}
	}
}
