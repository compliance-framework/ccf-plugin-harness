# policy-report

<!-- Written by go generate ./internal/docs from the types in contract/. Do not edit. -->

What harness policy check found, policy-report.json. The schema is [contract/schemas/policy-report.schema.json](../../contract/schemas/policy-report.schema.json).

`[]` stands for an item of a list, and `<name>` for a key that the writer chooses.

| Field | Value | Needed | Meaning |
|---|---|---|---|
| `result` | `passed`, `failed`, `not-judged` | yes | not-judged when a scenario could not be judged, whatever the others gave |
| `agent` | text | yes | The version of the agent, or empty when its program does not say it |
| `library` | text | yes | The version of the agent's library in the plugin, which evaluated the policies, or empty |
| `evaluator` | text | yes | The version of the evaluator that evaluated them again: pkg/policyeval of the module api |
| `coverage` | `read`, `all`, `none` | yes | Which operations of the scope all scenarios together had to exercise |
| `reasons` | list: text | yes | Why the gate on the calls of a scenario, or the coverage of all of them, did not pass. Either fails the run, also when every scenario is as expected |
| `scenarios` | list: object | yes | One for each scenario, in the order of the command line |
| `scenarios[].scenario` | text | yes | The file |
| `scenarios[].status` | integer, 400 to 599 |  | The scenario was run once more with this status in its faults, as harness policy test does with unreadable.yaml. Every outcome but satisfied is then as expected |
| `scenarios[].check` | text | yes | The id of the check in the plan, as the scenario names it |
| `scenarios[].package` | text | yes | The package of the check's policy, as the plan has it |
| `scenarios[].subject` | by name: text | yes | The labels by which the scenario tells the subject. The evidence can have more |
| `scenarios[].at` | date-time |  | The time that the scenario names, when it names one |
| `scenarios[].sent` | `satisfied`, `not-satisfied`, `` | yes | The outcome of the evidence that the agent sent, at the time of the run, or empty without evidence |
| `scenarios[].expected` | `satisfied`, `not-satisfied`, `skipped`, `not-sent` | yes | What the scenario expects: satisfied for the outcome pass, not-satisfied for fail, skipped for skip, and not-sent for not-sent |
| `scenarios[].got` | `satisfied`, `not-satisfied`, `skipped`, `` | yes | The outcome at the time that the scenario names, or else what was sent. Empty when there is none, also when the scenario expects not-sent |
| `scenarios[].violations` | list: text | yes | The ids of the violations behind got. One that neither the plan nor the source of the policies names can hold a value of the input, so a sentence stands in its place |
| `scenarios[].result` | `as-expected`, `other-outcome`, `no-evidence`, `not-judged` | yes | How got compares with expected. no-evidence and not-judged have a reason, other-outcome has one when only the violations are others or the agent did not fail, and as-expected has one when the scenario expects skipped or not-sent |
| `scenarios[].reason` | `other-violation`, `agent-ended-well`, `skipped`, `skipped-or-never-for-subject`, `outside-compliance-framework`, `no-such-package`, `never-for-subject`, `nothing-evaluated`, `not-sent`, `other-labels`, `other-subject-types`, `evaluation-differs`, `no-inputs`, `sandbox`, `skip-by-time`, `labels-by-time`, `evaluation-failed`, `several-outcomes`, `agent-failed`, `calls-not-judged`, `actor-not-used`, `other-credential`, `scenario-not-reached`, `` | yes | Why there is no evidence, why the scenario could not be judged, that the violations are none of the check's, or that the agent ended well and the scenario says that it fails |
| `scenarios[].notes` | list: text | yes | What else is good to know about the outcome, without values |
| `scenarios[].evidence` | integer, at least 0 | yes | How many pieces of evidence were for this check and subject |
| `scenarios[].compared` | boolean | yes | The policy was evaluated again at the time of the evidence, and gave the same |
| `scenarios[].gate` | `passed`, `failed`, `not-judged`, `not-run` | yes | The gate on the calls of this scenario |
| `scenarios[].reports` | text | yes | The folder with the proxy's reports of this scenario, in --out |
