# gap-report

<!-- Written by go generate ./internal/docs from the types in contract/. Do not edit. -->

What the emulator or the plan lacks, gap-report.json. The schema is [contract/schemas/gap-report.schema.json](../../contract/schemas/gap-report.schema.json).

`[]` stands for an item of a list, and `<name>` for a key that the writer chooses.

| Field | Value | Needed | Meaning |
|---|---|---|---|
| `gaps` | list: object | yes | One for each verdict, operation and set of fields |
| `gaps[].verdict` | `unknown-operation`, `unscoped-operation`, `not-implemented` | yes | Which of the three it is: not in the specification, not in the plan, or without a handler |
| `gaps[].spec` | text | yes | The id of the specification; empty when none answers for the address |
| `gaps[].op` | text | yes | The operation; empty when the call is in no specification |
| `gaps[].fields` | list: text | yes | GraphQL: the fields that are not in the scope, or have no resolver |
| `gaps[].count` | integer, at least 1 | yes | How many calls there were |
| `gaps[].sampleSeq` | integer, at least 0 | yes | The seq of the sample's record; 0 for a call to a host that is not mapped, which has none |
| `gaps[].sample` | object | yes | The first of them |
| `gaps[].sample.method` | text | yes | The HTTP method |
| `gaps[].sample.host` | text | yes | The host that the client meant |
| `gaps[].sample.path` | text | yes | As in a record of the transcript |
| `gaps[].sample.query` | list: text | yes | The names of its parameters |
| `gaps[].hint` | text |  | What the call is likely to be, such as an operation without the basePath of harness.yaml |
