package specs

import (
	"fmt"
	"slices"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// ProjectChecks copies into the checks.json of a policy repo what a policy check needs of the plan.
func ProjectChecks(plan Plan, repo string) (*contract.PolicyChecks, error) {
	var repos []string
	for _, r := range plan.Repos.Policies {
		repos = append(repos, r.Name)
	}
	if !slices.Contains(repos, repo) {
		return nil, fmt.Errorf("the plan has no policy repo %s: it has %s", repo, strings.Join(repos, ", "))
	}
	out := plan.PolicyChecks(repo)
	if len(out.Checks) == 0 {
		return nil, fmt.Errorf("the plan has no check in %s", repo)
	}
	out.Manifest = &contract.ScopeSource{Commit: plan.Commit, SHA256: plan.SHA256}
	data, err := contract.JSON(out)
	if err != nil {
		return nil, err
	}
	return contract.ParsePolicyChecks("the checks of "+repo, data) // the harness reads a plan less strictly
}

// checksAgain repairs a checks.json that is not as the plan has it.
const checksAgain = "write it anew: harness scope project --manifest FILE --commit SHA --policies NAME --out " + contract.ChecksFile

// CheckChecks derives the checks.json of a policy repo from the plan again, and compares the two. As with a scope, it does not look
// at the commit or the hash of the plan, which a change of its other parts moves too.
func CheckChecks(have *contract.PolicyChecks, plan Plan, repo string) error {
	want, err := ProjectChecks(plan, repo)
	if err != nil {
		return err
	}
	const file = contract.ChecksFile
	var problems []string
	add := func(format string, args ...any) { problems = append(problems, file+": "+fmt.Sprintf(format, args...)) }
	differ := func(what, inPlan, inFile string) {
		if inPlan != inFile {
			add("%s", bothWays(what, inPlan, inFile, "the file"))
		}
	}
	differ("plugin", want.Plugin, have.Plugin)
	differ("repo", want.Repo, have.Repo)
	if have.ByHand() {
		add("it names no plan under manifest, so harness policy check takes it for one that is written by hand")
	}
	compareByName(want.Subjects, have.Subjects, "subject type", func(s contract.SubjectType) string { return s.Type }, add, func(at string, want, have contract.SubjectType) {
		differ(at+": identityLabels", listed(want.IdentityLabels), listed(have.IdentityLabels))
		differ(at+": labels", listed(want.Labels), listed(have.Labels))
	})
	compareByName(want.Checks, have.Checks, "check", func(c contract.PolicyOfRepo) string { return c.ID }, add, func(at string, want, have contract.PolicyOfRepo) {
		differ(at+": package", want.Package, have.Package)
		differ(at+": subject", want.Subject, have.Subject)
		differ(at+": violations", listed(want.Violations), listed(have.Violations))
	})
	if len(problems) == 0 {
		return nil
	}
	return &MismatchError{Problems: append(problems, checksAgain)}
}

// compareByName tells what is in one list only, and has the others compared. The order counts too, when nothing else differs.
func compareByName[T any](want, have []T, kind string, name func(T) string, add func(string, ...any), compare func(at string, want, have T)) {
	same := len(want) == len(have)
	for _, w := range want {
		i := slices.IndexFunc(have, func(h T) bool { return name(h) == name(w) })
		if i < 0 {
			add("the %s %s of the plan is missing", kind, name(w))
			same = false
			continue
		}
		compare(kind+" "+name(w), w, have[i])
	}
	for _, h := range have {
		if !slices.ContainsFunc(want, func(w T) bool { return name(h) == name(w) }) {
			add("the %s %s is not in the plan", kind, name(h))
			same = false
		}
	}
	if same && !slices.EqualFunc(want, have, func(a, b T) bool { return name(a) == name(b) }) {
		add("the %ss are not in the plan's order", kind)
	}
}
