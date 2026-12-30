# e2e-report

<!-- Written by go generate ./internal/docs from the types in contract/. Do not edit. -->

The result of an end-to-end run, e2e-report.json. The schema is [contract/schemas/e2e-report.schema.json](../../contract/schemas/e2e-report.schema.json).

`[]` stands for an item of a list, and `<name>` for a key that the writer chooses.

| Field | Value | Needed | Meaning |
|---|---|---|---|
| `result` | `passed`, `failed` | yes | passed when every assertion passed and every check is right |
| `phase` | `build`, `assert` | yes | Where the run ended: build when a repo did not build, and assert when everything was judged |
| `versions` | object | yes | What ran |
| `versions.plugin` | text | yes | The commit of the plugin's checkout, followed by the words with changes when it has some that are not committed; unknown when it is no git checkout. Files that git ignores are not built |
| `versions.policies` | by name: text | yes | The same for each policy repo, by its name |
| `versions.emulator` | text | yes | The tag of the emulator's image, or the words a folder when it was built from one |
| `versions.harness` | text | yes | The release of the harness, or unreleased |
| `versions.api` | text | yes | The release of the CCF API |
| `versions.agent` | text | yes | The release of the agent |
| `mode` | `endpoint`, `forward` | yes | How the plugin found the vendor: endpoint at the address of the proxy, with every other one an escape, and forward at the vendor's own, for a plugin whose address is fixed |
| `rounds` | list: object | yes | One for each time that the agent ran |
| `rounds[].n` | integer, at least 1 | yes | The round |
| `rounds[].run` | text | yes | The configuration, by its name in e2e/plugin.yaml |
| `rounds[].repeat` | boolean |  | The first round again, for the ids of the evidence |
| `rounds[].scenarios` | list: text | yes | The scenarios that held at the same time, as check/outcome |
| `rounds[].without` | list: text |  | Those of them that were not judged here, because e2e/plugin.yaml has their checks under without for this configuration |
| `rounds[].reports` | text | yes | The folder with the proxy's reports and the agent's log, under --out |
| `checks` | object | yes | How many checks of the plan were right |
| `checks.total` | integer, at least 0 | yes | The checks of the plan |
| `checks.passed` | integer, at least 0 | yes | Checks with both scenarios right, in every round and configuration that judges them, and with no failure that names them, such as risk-missing |
| `checks.failed` | integer, at least 0 | yes | The other checks. After a build that failed both numbers are 0 |
| `assertions` | object | yes | The outcome of each of the six assertions |
| `assertions.evidence` | object | yes | Each scenario gave exactly one record of evidence, with the outcome that it wants and for fail with a violation that the plan has for the check, and the agent ended without an error |
| `assertions.evidence.result` | `pass`, `fail`, `not-run` | yes | fail also when there was nothing to judge; not-run after a build that failed |
| `assertions.evidence.passed` | integer, at least 0 | yes | How many things were judged and right |
| `assertions.evidence.failed` | integer, at least 0 | yes | How many failures below belong to it |
| `assertions.subjects` | object | yes | The API has the template of each subject type with its identity labels, one component for each subject of a scenario, and the evidence of each check belongs to it |
| `assertions.subjects.result` | `pass`, `fail`, `not-run` | yes | fail also when there was nothing to judge; not-run after a build that failed |
| `assertions.subjects.passed` | integer, at least 0 | yes | How many things were judged and right |
| `assertions.subjects.failed` | integer, at least 0 | yes | How many failures below belong to it |
| `assertions.risks` | object | yes | The API has a risk template for each violation of a check with its CWEs, and a risk for each scenario that failed as it should |
| `assertions.risks.result` | `pass`, `fail`, `not-run` | yes | fail also when there was nothing to judge; not-run after a build that failed |
| `assertions.risks.passed` | integer, at least 0 | yes | How many things were judged and right |
| `assertions.risks.failed` | integer, at least 0 | yes | How many failures below belong to it |
| `assertions.stream-ids` | object | yes | The first round and its repeat gave evidence in the same streams, for each configuration |
| `assertions.stream-ids.result` | `pass`, `fail`, `not-run` | yes | fail also when there was nothing to judge; not-run after a build that failed |
| `assertions.stream-ids.passed` | integer, at least 0 | yes | How many things were judged and right |
| `assertions.stream-ids.failed` | integer, at least 0 | yes | How many failures below belong to it |
| `assertions.proxy` | object | yes | The gate on the proxy's reports holds for every round, every operation with use: read was exercised in one of them, and each that has pages beyond the first |
| `assertions.proxy.result` | `pass`, `fail`, `not-run` | yes | fail also when there was nothing to judge; not-run after a build that failed |
| `assertions.proxy.passed` | integer, at least 0 | yes | How many things were judged and right |
| `assertions.proxy.failed` | integer, at least 0 | yes | How many failures below belong to it |
| `assertions.issues` | object | yes | Every item of the plan was seen |
| `assertions.issues.result` | `pass`, `fail`, `not-run` | yes | fail also when there was nothing to judge; not-run after a build that failed |
| `assertions.issues.passed` | integer, at least 0 | yes | How many things were judged and right |
| `assertions.issues.failed` | integer, at least 0 | yes | How many failures below belong to it |
| `failures` | list: object | yes | Everything that was not as expected, in the order of the assertions |
| `failures[].kind` | `build-failed`, `agent-failed`, `evidence-missing`, `evidence-duplicate`, `evidence-state`, `evidence-violation`, `evidence-other-subject`, `scenario-not-applied`, `subject-template-missing`, `component-missing`, `risk-template-missing`, `risk-cwe`, `risk-missing`, `stream-id-changed`, `proxy-verdict`, `proxy-escape`, `operation-not-exercised`, `page-not-followed`, `gate`, `item-not-seen` | yes | What went wrong |
| `failures[].reason` | `token`, `credential`, `errors`, `coverage` |  | Only for the kind gate: which part of the gate failed |
| `failures[].check` | text |  | The check that it is about |
| `failures[].repo` | text |  | The repo that does not build, or the policy repo of the check |
| `failures[].subject` | by name: text |  | The identity labels of the subject |
| `failures[].round` | integer |  | The round in which it was seen first; absent when it is about the whole run |
| `failures[].expected` | text |  | What had to be there |
| `failures[].got` | text |  | What was there |
| `failures[].facts` | object | yes | What the cause can be worked out from. They differ by the kind; for evidence they are the scenario, whether the emulator had what it writes, the worst verdict of each operation that the check decides by, and the last errors of the agent |
| `notes` | list: text |  | What is no failure and still worth knowing |
| `items` | list: object | yes | Every item of the plan, and whether the run saw it. Operations with use: seed are left out: only a conformance run calls them |
| `items[].kind` | `operation`, `subject`, `check` | yes | What the item is in the plan |
| `items[].id` | text | yes | The id of an operation or a check, or the type of a subject |
| `items[].seen` | boolean | yes | An operation was answered rightly at least once; a check has evidence; a subject has evidence of one of its checks |
