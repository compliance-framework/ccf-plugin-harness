# violations

<!-- Written by go generate ./internal/docs from the types in contract/. Do not edit. -->

What broke the specification or the plan, violations.json. The schema is [contract/schemas/violations.schema.json](../../contract/schemas/violations.schema.json).

`[]` stands for an item of a list, and `<name>` for a key that the writer chooses.

| Field | Value | Needed | Meaning |
|---|---|---|---|
| `violations` | list: object | yes | The findings that the bar fails |
| `violations[].verdict` | `request-violation`, `response-violation` | yes | Whether the client or the emulator broke it |
| `violations[].spec` | text | yes | The id of the specification |
| `violations[].op` | text | yes | The operation |
| `violations[].kind` | text | yes | As in a finding of the transcript |
| `violations[].at` | text | yes | Where, as in a finding of the transcript |
| `violations[].rule` | text | yes | What is broken, as in a finding of the transcript |
| `violations[].count` | integer, at least 1 | yes | How many times |
| `violations[].sampleSeq` | integer, at least 1 | yes | The seq of the first record that has it |
| `recorded` | list: object | yes | The findings that the bar only records |
| `recorded[].verdict` | `request-violation`, `response-violation` | yes | Whether the client or the emulator broke it |
| `recorded[].spec` | text | yes | The id of the specification |
| `recorded[].op` | text | yes | The operation |
| `recorded[].kind` | text | yes | As in a finding of the transcript |
| `recorded[].at` | text | yes | Where, as in a finding of the transcript |
| `recorded[].rule` | text | yes | What is broken, as in a finding of the transcript |
| `recorded[].count` | integer, at least 1 | yes | How many times |
| `recorded[].sampleSeq` | integer, at least 1 | yes | The seq of the first record that has it |
| `escapes` | list: object | yes | Connections that missed the configured endpoint |
| `escapes[].host` | text | yes | The host that the client wanted, with the port |
| `escapes[].count` | integer, at least 1 | yes | How many connections there were |
| `escapes[].firstTime` | date-time | yes | When the first one came |
| `escapes[].hint` | text |  | What the calls can be, such as those for a token whose address is not that of harness.yaml |
| `bar` | integer | yes | The version of the fidelity bar |
| `failOn` | text | yes | The gate of the run: bar, none, or a list of verdicts and kinds |
