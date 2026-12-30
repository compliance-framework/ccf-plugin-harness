# spec-diff

<!-- Written by go generate ./internal/docs from the types in contract/. Do not edit. -->

How two versions of a specification differ, the output of harness spec diff. The schema is [contract/schemas/spec-diff.schema.json](../../contract/schemas/spec-diff.schema.json).

`[]` stands for an item of a list, and `<name>` for a key that the writer chooses.

| Field | Value | Needed | Meaning |
|---|---|---|---|
| `from` | object | yes | The older version |
| `from.version` | text | yes | As the lock or the address has it, or as the specification calls itself; empty when nothing says it |
| `from.sha256` | text | yes | Of the full file |
| `to` | object | yes | The newer version |
| `to.version` | text | yes | As the lock or the address has it, or as the specification calls itself; empty when nothing says it |
| `to.sha256` | text | yes | Of the full file |
| `compared` | `all`, `scope` | yes | all: every operation that both versions have, because there was no scope, or it has none of this specification. Whatever is not compared and differs is in notes. scope: only the operations of the scope, so nothing is said of a change in another one |
| `changed` | boolean | yes | Something differs in what was compared |
| `scoped` | list: object | yes | What changed in the operations of a scope; empty when every operation was compared |
| `scoped[].op` | text | yes | The operation |
| `scoped[].change` | `operation-removed`, `param-added`, `param-removed`, `param-changed`, `body-changed`, `security-changed`, `status-added`, `status-removed`, `response-field-added`, `response-field-removed`, `response-field-changed`, `undecided` | yes | What sort of change it is. undecided: nobody can compare the operation, and notes says why |
| `scoped[].at` | text | yes | Such as query/per_page, body/name or 200/some_field, of an AWS model input/Filters/[]/Name, output/Users/[]/Arn or 404 NoSuchEntityException/message, of a GraphQL schema Type.field, and of a protobuf specification the full name of a field, as in depot.v1.Crate.name, or rest; [] is an item of a list |
| `scoped[].breaking` | boolean | yes | A client or an emulator of the older version can be wrong now |
| `unscoped` | list: object |  | Only when every operation was compared: what changed in the operations that both versions have. A plugin may use none of them. A place in a GraphQL schema is there once, with the operation that is nearest to it |
| `unscoped[].op` | text | yes | The operation |
| `unscoped[].change` | `operation-removed`, `param-added`, `param-removed`, `param-changed`, `body-changed`, `security-changed`, `status-added`, `status-removed`, `response-field-added`, `response-field-removed`, `response-field-changed`, `undecided` | yes | What sort of change it is. undecided: nobody can compare the operation, and notes says why |
| `unscoped[].at` | text | yes | Such as query/per_page, body/name or 200/some_field, of an AWS model input/Filters/[]/Name, output/Users/[]/Arn or 404 NoSuchEntityException/message, of a GraphQL schema Type.field, and of a protobuf specification the full name of a field, as in depot.v1.Crate.name, or rest; [] is an item of a list |
| `unscoped[].breaking` | boolean | yes | A client or an emulator of the older version can be wrong now |
| `added` | list: object | yes | Operations that only the newer version has |
| `added[].id` | text | yes | The operation, as the scope would name it |
| `added[].method` | text | yes | The HTTP method, when the specification has one |
| `added[].path` | text | yes | Its path, when the specification has one |
| `added[].summary` | text | yes | The vendor's own text |
| `removed` | list: object | yes | Operations that only the older version has |
| `removed[].id` | text | yes | The operation, as the scope would name it |
| `removed[].method` | text | yes | The HTTP method, when the specification has one |
| `removed[].path` | text | yes | Its path, when the specification has one |
| `removed[].summary` | text | yes | The vendor's own text |
| `notes` | list: text |  | What else a reader has to know: which parts are not compared and differ, and why an operation is undecided |
