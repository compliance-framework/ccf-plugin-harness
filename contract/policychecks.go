package contract

import (
	"fmt"
	"maps"
	"slices"
)

// ChecksFile is where a policy repo has its PolicyChecks.
const ChecksFile = "scenarios/checks.json"

// PolicyChecks is scenarios/checks.json: what `harness policy check` has to know of the plan, for a repo that cannot read the plan.
// It has only what the policies and the evidence of the plugin show anyway. A repo without a plan has it written by hand.
type PolicyChecks struct {
	APIVersion string         `json:"apiVersion" enum:"harness.ccf.dev/v1alpha1" doc:"The version of the format"`
	Kind       string         `json:"kind" enum:"PolicyChecks" doc:"What the file is"`
	Plugin     string         `json:"plugin" rule:"plugin" doc:"The plugin that gives the policies their input"`
	Repo       string         `json:"repo" rule:"policies" doc:"The repo of the policies"`
	Manifest   *ScopeSource   `json:"manifest,omitempty" doc:"The plan this was projected from. A file that is written by hand has none, and is judged more strictly for it"`
	Subjects   []SubjectType  `json:"subjects" list:"nonempty" doc:"Every subject type that the plugin registers, also those that no policy here is for. Without one of them its evidence could count for another subject"`
	Checks     []PolicyOfRepo `json:"checks" list:"nonempty" doc:"The policies of the repo"`
}

// SubjectType is a kind of thing the plugin reports on, and how its evidence tells one from another.
type SubjectType struct {
	Type           string   `json:"type" rule:"label" doc:"Its name, for checks[].subject"`
	IdentityLabels []string `json:"identityLabels" list:"nonempty unique" rule:"label" doc:"The labels that tell one subject of the type from all others, as the plugin's subject template has them"`
	Labels         []string `json:"labels,omitempty" list:"nonempty unique" rule:"label" doc:"Only in a file that is written by hand: the other labels that evidence of the type has, such as provider, which tell no subject from another"`
}

// PolicyOfRepo is one policy.
type PolicyOfRepo struct {
	ID         string   `json:"id" rule:"label" doc:"The id of the check, as check.id of a scenario has it"`
	Package    string   `json:"package" rule:"package" doc:"The Rego package of the policy"`
	Subject    string   `json:"subject" rule:"label" doc:"The subject type that the policy is for"`
	Violations []string `json:"violations" list:"nonempty unique" rule:"label" doc:"The ids of its violations. A scenario with the outcome fail needs one of them"`
}

// ParsePolicyChecks reads a checks.json.
func ParsePolicyChecks(name string, data []byte) (*PolicyChecks, error) {
	return parse[PolicyChecks](name, data)
}

func (c *PolicyChecks) check() []Problem {
	var p problems
	types := map[string]bool{}
	for i, s := range c.Subjects {
		at := indexed("subjects", i)
		if types[s.Type] {
			p.add(at+".type", "%s is there twice", s.Type)
		}
		types[s.Type] = true
		if len(s.Labels) > 0 && c.Manifest != nil {
			p.add(at+".labels", "is for a file that is written by hand, and this one names the plan that it comes from under manifest")
		}
		for j, name := range s.Labels {
			if k := slices.IndexFunc(c.Subjects, func(o SubjectType) bool { return slices.Contains(o.IdentityLabels, name) }); k >= 0 {
				p.add(indexed(at+".labels", j), "%s tells one %s from another, by its identityLabels", name, c.Subjects[k].Type)
			}
		}
	}
	checks, packages := map[string]bool{}, map[string]string{}
	for i, one := range c.Checks {
		at := indexed("checks", i)
		if checks[one.ID] {
			p.add(at+".id", "%s is there twice", one.ID)
		}
		checks[one.ID] = true
		if !types[one.Subject] {
			p.add(at+".subject", "%s is not in subjects", one.Subject)
		}
		if other, twice := packages[one.Package]; twice && c.ByHand() { // the one that was forgotten would be judged by another policy
			p.add(at+".package", "%s is the policy of %s already", one.Package, other)
		}
		packages[one.Package] = one.ID
	}
	return p
}

// ByHand tells whether nobody projected the file from a plan, so that it can have mistakes that no plan would have.
func (c *PolicyChecks) ByHand() bool { return c.Manifest == nil }

// IdentityLabels gives the identity labels of every subject type.
func (c *PolicyChecks) IdentityLabels() [][]string {
	out := make([][]string, len(c.Subjects))
	for i, s := range c.Subjects {
		out[i] = s.IdentityLabels
	}
	return out
}

// Check finds a check by its id.
func (c *PolicyChecks) Check(id string) (PolicyOfRepo, bool) {
	i := slices.IndexFunc(c.Checks, func(one PolicyOfRepo) bool { return one.ID == id })
	if i < 0 {
		return PolicyOfRepo{}, false
	}
	return c.Checks[i], true
}

// SubjectType finds a subject type by its name.
func (c *PolicyChecks) SubjectType(name string) SubjectType {
	i := slices.IndexFunc(c.Subjects, func(s SubjectType) bool { return s.Type == name })
	if i < 0 {
		return SubjectType{}
	}
	return c.Subjects[i]
}

// PolicyChecks takes from the plan what a policy check needs: every subject type, and the checks of one policy repo, or of all
// of them when repo is empty. It takes no text of the plan, because a public repo gets it. Who made it from which plan is left open.
func (m *Manifest) PolicyChecks(repo string) *PolicyChecks {
	out := &PolicyChecks{APIVersion: "harness.ccf.dev/v1alpha1", Kind: "PolicyChecks", Plugin: m.Repos.Plugin.Name, Repo: repo, Subjects: []SubjectType{}, Checks: []PolicyOfRepo{}}
	for _, s := range m.Subjects {
		out.Subjects = append(out.Subjects, SubjectType{Type: s.Type, IdentityLabels: s.IdentityLabels})
	}
	for _, c := range m.Checks {
		if repo == "" || c.Repo == repo {
			ids := []string{}
			for _, id := range c.ViolationIDs() {
				if !slices.Contains(ids, id) {
					ids = append(ids, id)
				}
			}
			out.Checks = append(out.Checks, PolicyOfRepo{ID: c.ID, Package: c.PolicyPackage(), Subject: c.Subject, Violations: ids})
		}
	}
	return out
}

// PolicyPluginFile is where a policy repo has its PolicyPlugin.
const PolicyPluginFile = "scenarios/plugin.yaml"

// PolicyPlugin is scenarios/plugin.yaml: which version of the plugin a policy repo is tested with. It is pinned, so that a pull
// request with a policy does not fail for a change of the plugin that has nothing to do with it.
type PolicyPlugin struct {
	APIVersion string `json:"apiVersion" enum:"harness.ccf.dev/v1alpha1" doc:"The version of the format"`
	Kind       string `json:"kind" enum:"PolicyPlugin" doc:"What the file is"`
	Version    string `json:"version" rule:"pin" doc:"A release of the plugin that checks.json names, such as v1.2.0, or a full commit. What gets the checkout for harness policy test reads it here"`
	Run        string `json:"run,omitempty" rule:"slug" doc:"The run of the plugin's e2e/plugin.yaml that is for these policies. Without it each check goes to the first run that can decide it"`

	Config map[string]string `json:"config,omitempty" keys:"configkey" doc:"What these policies need in the plugin's configuration, by the plugin's own keys, such as the limits that a policy reads from its input. Each value takes the place of the one that the run has. The address and the credentials stay those of the run"`
}

func (p *PolicyPlugin) check() []Problem {
	var out problems
	known := map[string]string{}
	for _, key := range slices.Sorted(maps.Keys(p.Config)) {
		if other, there := known[plainKey(key)]; there {
			out.add("config", "%s", tooAlike(key, other))
		}
		known[plainKey(key)] = key
		if variable.MatchString(p.Config[key]) {
			out.add("config."+key, "nothing is filled in here: the address and the credentials are in the plugin's e2e/plugin.yaml")
		}
	}
	return out
}

// Configure gives a run with the configuration that a policy repo has put over its own. It is refused where the run names the
// emulator, since the plugin would then call another address or have no credential.
func (p *PolicyPlugin) Configure(run PluginRun) (PluginRun, error) {
	if p == nil || len(p.Config) == 0 {
		return run, nil
	}
	config := maps.Clone(run.Config)
	if config == nil {
		config = map[string]string{}
	}
	for _, key := range slices.Sorted(maps.Keys(p.Config)) {
		for _, own := range slices.Sorted(maps.Keys(run.Config)) {
			switch {
			case plainKey(own) != plainKey(key):
			case own != key:
				return run, fmt.Errorf("config: %s", tooAlike(key, own))
			case variable.MatchString(run.Config[own]):
				return run, fmt.Errorf("config.%s: the run %s of the plugin's e2e/plugin.yaml has the emulator's address or a credential there, which stays", key, run.Name)
			}
		}
		config[key] = p.Config[key]
	}
	run.Config = config
	return run, nil
}

// ParsePolicyPlugin reads a scenarios/plugin.yaml.
func ParsePolicyPlugin(name string, data []byte) (*PolicyPlugin, error) {
	return parse[PolicyPlugin](name, data)
}
