package policyrepo

import (
	"fmt"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
)

// Advice says in one sentence what the author of a policy can do about a scenario that is not as expected. The details stand in the
// lines of harness policy check before it.
func Advice(r contract.PolicyResult) string {
	unread := r.Expected == contract.PolicySkipped || r.Expected == contract.PolicyNotSent
	got := r.Got
	if got == contract.PolicyNotSatisfied && len(r.Violations) > 0 {
		got += " (" + strings.Join(r.Violations, ", ") + ")"
	}
	switch {
	case r.Status > 0 && (r.Got == contract.PolicySatisfied || r.Sent == contract.PolicySatisfied):
		return fmt.Sprintf("%s is satisfied when the call under faults fails with %d and not with the status that the file has. The plugin has to give an error for it, and not take it for an empty answer, and the policy has to skip what is missing or null. "+
			"If all is well with that status, say so in a scenario of its own beside this one, with the same op, status: %d and outcome: pass", r.Check, r.Status, r.Status)
	case r.Status > 0:
		return fmt.Sprintf("%s could not be judged when the call under faults fails with %d and not with the status that the file has, and the lines above say why", r.Check, r.Status)
	case unread && r.Got == contract.PolicySatisfied:
		return fmt.Sprintf("%s is satisfied on data that nobody could read. Give the policy a skip_reason that holds when what it reads is missing or null", r.Check)
	case unread && r.Got == contract.PolicyNotSatisfied:
		return fmt.Sprintf("%s is %s on data that nobody could read. Give the policy a skip_reason that holds when what it reads is missing or null. If it is meant to fail when nobody knows, write outcome: fail", r.Check, got)
	case unread && r.Reason == "scenario-not-reached":
		return "the plugin did not come to the failure of this scenario. Look at op under faults: it has to be a call that the plugin makes"
	case unread && r.Reason == "agent-failed":
		if r.Evidence == 0 {
			return "the plugin sends nothing of the policy and ends with an error when it cannot read this. If that is right, write outcome: not-sent and agent: fails under check"
		}
		return "the plugin ends with an error when it cannot read this. If that is right, add agent: fails under check"
	case r.Expected == contract.PolicySkipped && r.Result == contract.NoEvidence:
		return "the plugin does not ask the policy when it cannot read this. If that is right, write outcome: not-sent"
	case r.Expected == contract.PolicyNotSent && r.Got == contract.PolicySkipped, r.Expected == contract.PolicyNotSent && r.Reason == "skipped":
		return "the plugin asks the policy, and the policy skips. Write outcome: skip"
	case r.Reason == "skipped" || r.Got == contract.PolicySkipped:
		return fmt.Sprintf("%s skips here, and the scenario expects %s. The policy did not find in its input what it reads: compare the names of the fields with what the plugin sends", r.Check, r.Expected)
	case r.Reason == "other-violation":
		return fmt.Sprintf("%s fails with %s, which is no violation of its own in %s", r.Check, strings.Join(r.Violations, ", "), contract.ChecksFile)
	case r.Got != "" && r.Got != r.Expected:
		return fmt.Sprintf("%s is %s, and the scenario expects %s. Either the state of the scenario is not what it says, or the policy does not find it: compare the names of the fields with what the plugin sends", r.Check, got, r.Expected)
	}
	return fmt.Sprintf("%s is not as the scenario expects (%s), and the lines above say why", r.Check, strings.TrimSpace(r.Result+" "+r.Reason))
}
