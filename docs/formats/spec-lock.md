# spec-lock

<!-- Written by go generate ./internal/docs from the types in contract/. Do not edit. -->

The pinned specifications, emulator/spec.lock. The schema is [contract/schemas/spec-lock.schema.json](../../contract/schemas/spec-lock.schema.json).

`[]` stands for an item of a list, and `<name>` for a key that the writer chooses.

| Field | Value | Needed | Meaning |
|---|---|---|---|
| `apiVersion` | `harness.ccf.dev/v1alpha1` | yes | The version of the format |
| `kind` | `SpecLock` | yes | What the file is |
| `specs` | list: object | yes | The pinned specifications, one for each API of the vendor |
| `specs[].id` | text | yes | How scope.json and harness.yaml name it. Its files are spec/&lt;id>.* |
| `specs[].format` | `openapi`, `graphql`, `protobuf`, `smithy` | yes | What the file is written in |
| `specs[].version` | text | yes | As the vendor names it |
| `specs[].source` | object | yes | Where the full file is from |
| `specs[].source.url` | text |  | An address whose content does not change |
| `specs[].source.file` | text |  | A path from the root of the repo that the plan is in. Whoever has not got that repo has the subset only when it is vendored |
| `specs[].source.upstream` | text |  | The address that moves with the vendor's newest version; a file has none |
| `specs[].source.revision` | text | yes | The commit in the URL; empty when the vendor has no immutable address |
| `specs[].source.sha256` | text | yes | Of the full file |
| `specs[].source.bytes` | integer, at least 1 | yes | The size of the full file |
| `specs[].licence` | object | yes | What lets its subset be committed, or forbids it |
| `specs[].licence.spdx` | text | yes | Its name in the list of SPDX, such as MIT |
| `specs[].licence.source` | text | yes | The licence's page; empty when it was not given |
| `specs[].licence.attribution` | text | yes | Who made the specification, for a licence that asks for it |
| `specs[].licence.text` | object |  | The licence itself, which stays with every copy. There is one when the subset is vendored |
| `specs[].licence.text.url` | text |  | Where the text was downloaded |
| `specs[].licence.text.file` | text |  | As for a source |
| `specs[].licence.text.path` | text | yes | Relative to the folder of spec.lock |
| `specs[].licence.text.sha256` | text | yes | Of the file. harness spec verify compares it |
| `specs[].vendored` | boolean | yes | false: the licence or the plan does not let the subset be committed, and harness spec fetch builds it again |
| `specs[].subset` | object | yes | The scoped operations and what they reach |
| `specs[].subset.path` | text | yes | Relative to the folder of spec.lock |
| `specs[].subset.sha256` | text | yes | Of the file. harness spec verify compares it |
| `specs[].index` | object | yes | Every operation of the full specification |
| `specs[].index.path` | text | yes | Relative to the folder of spec.lock |
| `specs[].index.sha256` | text | yes | Of the file. harness spec verify compares it |
| `specs[].transforms` | list: `graphql-strip-deprecated` | yes | What was changed in the file before the subset was taken. graphql-strip-deprecated: @deprecated is left out, because vendors put it where GraphQL forbids it |
| `specs[].uncheckedPatterns` | list: text | yes | JSON pointers in the subset of the patterns that Go cannot compile, which nothing checks |
