package contract

import "time"

// PolicyReportFile is the report of harness policy check in --out.
const PolicyReportFile = "policy-report.json"

// The outcomes of a policy for a subject, as the evaluator that the agent and the API share has them.
const (
	PolicySatisfied    = "satisfied"
	PolicyNotSatisfied = "not-satisfied"
	PolicySkipped      = "skipped"
)

// PolicyNotSent is what a scenario expects when nothing may come of a policy. No evaluator has it.
const PolicyNotSent = "not-sent"

// The results of a scenario.
const (
	AsExpected   = "as-expected"
	OtherOutcome = "other-outcome"
	NoEvidence   = "no-evidence"
	NotJudged    = "not-judged"
)

// UnnamedViolation stands in a report for the id of a violation that is no fixed name, because it can hold a value of an input.
const UnnamedViolation = "an id that is not a fixed name"

// PolicyTime says whether a policy can be evaluated at a time: it counts in nanoseconds since 1970, in 64 bits.
func PolicyTime(t time.Time) bool { return time.Unix(0, t.UnixNano()).Equal(t) }

// PolicyReport is policy-report.json: what the policies made of each scenario. It has names, ids and times, and no value
// of an input.
type PolicyReport struct {
	Result    string         `json:"result" enum:"passed|failed|not-judged" doc:"not-judged when a scenario could not be judged, whatever the others gave"`
	Agent     string         `json:"agent" doc:"The version of the agent, or empty when its program does not say it"`
	Library   string         `json:"library" doc:"The version of the agent's library in the plugin, which evaluated the policies, or empty"`
	Evaluator string         `json:"evaluator" doc:"The version of the evaluator that evaluated them again: pkg/policyeval of the module api"`
	Coverage  string         `json:"coverage" enum:"read|all|none" doc:"Which operations of the scope all scenarios together had to exercise"`
	Reasons   []string       `json:"reasons" doc:"Why the gate on the calls of a scenario, or the coverage of all of them, did not pass. Either fails the run, also when every scenario is as expected"`
	Scenarios []PolicyResult `json:"scenarios" doc:"One for each scenario, in the order of the command line"`
}

// PolicyResult is what one scenario gave.
type PolicyResult struct {
	Scenario   string            `json:"scenario" doc:"The file"`
	Status     int               `json:"status,omitempty" min:"400" max:"599" doc:"The scenario was run once more with this status in its faults, as harness policy test does with unreadable.yaml. Every outcome but satisfied is then as expected"`
	Check      string            `json:"check" rule:"label" doc:"The id of the check in the plan, as the scenario names it"`
	Package    string            `json:"package" rule:"package" doc:"The package of the check's policy, as the plan has it"`
	Subject    map[string]string `json:"subject" keys:"label" doc:"The labels by which the scenario tells the subject. The evidence can have more"`
	At         *time.Time        `json:"at,omitempty" doc:"The time that the scenario names, when it names one"`
	Sent       string            `json:"sent" enum:"satisfied|not-satisfied|" doc:"The outcome of the evidence that the agent sent, at the time of the run, or empty without evidence"`
	Expected   string            `json:"expected" enum:"satisfied|not-satisfied|skipped|not-sent" doc:"What the scenario expects: satisfied for the outcome pass, not-satisfied for fail, skipped for skip, and not-sent for not-sent"`
	Got        string            `json:"got" enum:"satisfied|not-satisfied|skipped|" doc:"The outcome at the time that the scenario names, or else what was sent. Empty when there is none, also when the scenario expects not-sent"`
	Violations []string          `json:"violations" doc:"The ids of the violations behind got. One that neither the plan nor the source of the policies names can hold a value of the input, so a sentence stands in its place"`
	Result     string            `json:"result" enum:"as-expected|other-outcome|no-evidence|not-judged" doc:"How got compares with expected. no-evidence and not-judged have a reason, other-outcome has one when only the violations are others or the agent did not fail, and as-expected has one when the scenario expects skipped or not-sent"`
	Reason     string            `json:"reason" enum:"other-violation|agent-ended-well|skipped|skipped-or-never-for-subject|outside-compliance-framework|no-such-package|never-for-subject|nothing-evaluated|not-sent|other-labels|other-subject-types|evaluation-differs|no-inputs|sandbox|skip-by-time|labels-by-time|evaluation-failed|several-outcomes|agent-failed|calls-not-judged|actor-not-used|other-credential|scenario-not-reached|" doc:"Why there is no evidence, why the scenario could not be judged, that the violations are none of the check's, or that the agent ended well and the scenario says that it fails"`
	Notes      []string          `json:"notes" doc:"What else is good to know about the outcome, without values"`
	Evidence   int               `json:"evidence" min:"0" doc:"How many pieces of evidence were for this check and subject"`
	Compared   bool              `json:"compared" doc:"The policy was evaluated again at the time of the evidence, and gave the same"`
	Gate       string            `json:"gate" enum:"passed|failed|not-judged|not-run" doc:"The gate on the calls of this scenario"`
	Reports    string            `json:"reports" doc:"The folder with the proxy's reports of this scenario, in --out"`
}

// ParsePolicyReport reads a policy-report.json.
func ParsePolicyReport(name string, data []byte) (*PolicyReport, error) {
	return parse[PolicyReport](name, data)
}
