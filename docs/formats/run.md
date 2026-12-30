# run

<!-- Written by go generate ./internal/docs from the types in contract/. Do not edit. -->

How harness run ended, run.json. The schema is [contract/schemas/run.schema.json](../../contract/schemas/run.schema.json).

`[]` stands for an item of a list, and `<name>` for a key that the writer chooses.

| Field | Value | Needed | Meaning |
|---|---|---|---|
| `command` | text | yes | The program's name, without its arguments |
| `exitCode` | integer | yes | The command's own |
| `gate` | `passed`, `failed`, `not-judged` | yes | What the harness makes of the calls, whatever the command says of itself |
| `reasons` | list: text | yes | Why the gate did not pass |
| `failOn` | text | yes | What the run had to pass: bar, none, or a list of verdicts and kinds of finding |
| `coverage` | `read`, `all`, `none` | yes | Which operations of the scope had to be exercised, with every list read to its end |
| `started` | date-time | yes | When the command started |
| `finished` | date-time | yes | When it had ended |
