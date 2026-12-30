# expectations

<!-- Written by go generate ./internal/docs from the types in contract/. Do not edit. -->

What the rounds of an end-to-end run have to give, expectations.json. The schema is [contract/schemas/expectations.schema.json](../../contract/schemas/expectations.schema.json).

`[]` stands for an item of a list, and `<name>` for a key that the writer chooses.

| Field | Value | Needed | Meaning |
|---|---|---|---|
| `[].round` | integer, at least 1 | yes | The round whose evidence has to show it |
| `[].check` | text | yes | The check, by its id in the plan |
| `[].repo` | text | yes | The policy repo that the check is in |
| `[].policy` | text | yes | The package of the check's policy, which is the label _policy on the evidence |
| `[].labels` | by name: text | yes | The identity labels of the subject |
| `[].expect` | `pass`, `fail` | yes | pass wants evidence that is satisfied, fail wants evidence that is not-satisfied |
| `[].scenario` | text | yes | The file with the scenario, in the policy repo |
