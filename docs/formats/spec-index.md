# spec-index

<!-- Written by go generate ./internal/docs from the types in contract/. Do not edit. -->

Every operation of a specification, emulator/spec/<id>.index.json. The schema is [contract/schemas/spec-index.schema.json](../../contract/schemas/spec-index.schema.json).

`[]` stands for an item of a list, and `<name>` for a key that the writer chooses.

| Field | Value | Needed | Meaning |
|---|---|---|---|
| `format` | `openapi`, `graphql`, `protobuf`, `smithy` | yes | The format of the specification, which says which of the other fields there are |
| `operations` | list: object |  | openapi, protobuf and smithy: every operation, sorted by id |
| `operations[].id` | text | yes | The operationId, or the method and the path when it has none or shares it with another operation; for protobuf &lt;package>.&lt;Service>/&lt;Method>; for smithy the name of the operation |
| `operations[].method` | `GET`, `PUT`, `POST`, `DELETE`, `OPTIONS`, `HEAD`, `PATCH`, `TRACE` | yes | The HTTP method; for protobuf and smithy it is POST |
| `operations[].path` | text | yes | The path's template. Every operation of a smithy index has /, because a header names the operation |
| `operations[].multiSegment` | list: text |  | The path parameters that can hold a / |
| `operations[].stream` | `server`, `client`, `bidi` |  | protobuf: who sends more than one message; left out when nobody does |
| `operations[].rest` | list: object |  | protobuf: the REST calls that google.api.http has for the method, the first one first |
| `operations[].rest[].method` | `GET`, `PUT`, `POST`, `DELETE`, `PATCH` | yes | The HTTP method of the call |
| `operations[].rest[].path` | text | yes | The path's template, such as /v1/{parent=projects/*}/assets |
| `operations[].rest[].body` | text |  | The field of the request that the body holds, or * for all that the path does not have |
| `roots` | by name: text |  | graphql: the root types by operation, such as query: Query |
| `fields` | by name: text |  | graphql: the type of every Type.field |
| `kinds` | by name: text |  | graphql: the kind of every type |
| `possible` | by name: list: text |  | graphql: the object types of every interface and union |
