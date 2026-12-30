# policy-checks

<!-- Written by go generate ./internal/docs from the types in contract/. Do not edit. -->

What harness policy check has to know of the plan, scenarios/checks.json of a policy repo. The schema is [contract/schemas/policy-checks.schema.json](../../contract/schemas/policy-checks.schema.json).

`[]` stands for an item of a list, and `<name>` for a key that the writer chooses.

| Field | Value | Needed | Meaning |
|---|---|---|---|
| `apiVersion` | `harness.ccf.dev/v1alpha1` | yes | The version of the format |
| `kind` | `PolicyChecks` | yes | What the file is |
| `plugin` | text | yes | The plugin that gives the policies their input |
| `repo` | text | yes | The repo of the policies |
| `manifest` | object |  | The plan this was projected from. A file that is written by hand has none, and is judged more strictly for it |
| `manifest.commit` | text | yes | Of the repo with the plan |
| `manifest.sha256` | text | yes | Of the scope.yaml |
| `subjects` | list: object | yes | Every subject type that the plugin registers, also those that no policy here is for. Without one of them its evidence could count for another subject |
| `subjects[].type` | text | yes | Its name, for checks[].subject |
| `subjects[].identityLabels` | list: text | yes | The labels that tell one subject of the type from all others, as the plugin's subject template has them |
| `subjects[].labels` | list: text |  | Only in a file that is written by hand: the other labels that evidence of the type has, such as provider, which tell no subject from another |
| `checks` | list: object | yes | The policies of the repo |
| `checks[].id` | text | yes | The id of the check, as check.id of a scenario has it |
| `checks[].package` | text | yes | The Rego package of the policy |
| `checks[].subject` | text | yes | The subject type that the policy is for |
| `checks[].violations` | list: text | yes | The ids of its violations. A scenario with the outcome fail needs one of them |
