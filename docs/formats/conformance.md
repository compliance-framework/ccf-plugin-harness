# conformance

<!-- Written by go generate ./internal/docs from the types in contract/. Do not edit. -->

The result of a conformance run, conformance.json. The schema is [contract/schemas/conformance.schema.json](../../contract/schemas/conformance.schema.json).

`[]` stands for an item of a list, and `<name>` for a key that the writer chooses.

| Field | Value | Needed | Meaning |
|---|---|---|---|
| `emulator` | object | yes | What was driven |
| `emulator.scopeSha256` | text | yes | Of scope.json |
| `emulator.lockSha256` | text | yes | Of spec.lock |
| `emulator.configSha256` | text | yes | Of harness.yaml |
| `summary` | object | yes | How many cases there were, and how they ended |
| `summary.cases` | integer, at least 0 | yes | All of them |
| `summary.passed` | integer, at least 0 | yes | Those that passed, with a note or without |
| `summary.failed` | integer, at least 0 | yes | Those that did not. One is enough to fail the run |
| `summary.noted` | integer, at least 0 | yes | Those that passed and say what they did not look at |
| `coverage` | object | yes | Counts over all uses |
| `coverage.scoped` | integer, at least 0 | yes | The operations of the scope |
| `coverage.exercised` | integer, at least 0 | yes | Those that a case called with a right answer |
| `coverage.missing` | integer, at least 0 | yes | The others. One is enough to fail the run |
| `cases` | list: object | yes | Every case with its result |
| `cases[].id` | text | yes | The name of the case, such as teams/list/paginated |
| `cases[].op` | text | yes | The operation it is about |
| `cases[].result` | `pass`, `fail` | yes | Whether the emulator and the library did what the case wants |
| `cases[].verdicts` | list: text | yes | Of each exchange of the case, in their order |
| `cases[].seqs` | list: integer | yes | The records of the transcript |
| `cases[].reason` | text | yes | Why it failed; for one that passed, wary and notes in one text |
| `cases[].wary` | list: text |  | Of a case that passed: what can be a mistake, and somebody has to look at |
| `cases[].notes` | list: text |  | Of a case that passed: what was not looked at |
| `unchecked` | list: object | yes | What cases.yaml says is not checked |
| `unchecked[].op` | text | yes | The operation |
| `unchecked[].param` | text | yes | The parameter whose effect no case shows |
| `unchecked[].reason` | text | yes | Why, in the words of cases.yaml |
| `unused` | by name: list: text | yes | By operation, the optional parameters that its binding never reads, and whose effect no case shows |
| `unmapped` | by name: list: text | yes | By operation, the fields of the answer that the SDK's type lacks |
| `undeclared` | by name: list: text |  | By operation, the fields of the SDK's type that neither the answer has nor the specification declares |
