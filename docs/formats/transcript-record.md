# transcript-record

<!-- Written by go generate ./internal/docs from the types in contract/. Do not edit. -->

One exchange, a line of transcript.ndjson. The schema is [contract/schemas/transcript-record.schema.json](../../contract/schemas/transcript-record.schema.json).

`[]` stands for an item of a list, and `<name>` for a key that the writer chooses.

| Field | Value | Needed | Meaning |
|---|---|---|---|
| `seq` | integer, at least 1 | yes | The number of the exchange. Other reports name an exchange by it |
| `time` | date-time | yes | When the request came |
| `durationMs` | integer, at least 0 | yes | From the request until the answer was judged |
| `mode` | `endpoint`, `forward` | yes | By which listener the request came: endpoint, or forward for a client that has the vendor's own address |
| `case` | text | yes | The conformance case that made the request |
| `spec` | text | yes | Empty when no specification answers for the address |
| `op` | text | yes | Empty when the operation is unknown |
| `fields` | list: text | yes | GraphQL fields that are not in the scope |
| `verdict` | `unknown-operation`, `unscoped-operation`, `not-implemented`, `request-violation`, `response-violation`, `ok`, `` | yes | Empty when error is set: such an exchange was not judged |
| `request` | object | yes | What the client sent, by its names |
| `request.method` | text | yes | The HTTP method |
| `request.host` | text | yes | The vendor's host |
| `request.path` | text | yes | Of the operation, as the specification writes it, such as /orgs/{org}. As it was sent when the operation is unknown, but for what has the shape of a credential |
| `request.query` | list: text | yes | The names of its parameters |
| `request.headers` | list: text | yes | The names of its headers |
| `request.fields` | list: text | yes | The fields of the body that the specification declares, as JSON pointers without the numbers of items |
| `request.otherFields` | integer, at least 0 | yes | How many fields it has that the specification does not declare: their names can be data |
| `request.auth` | object | yes | How the client signed in |
| `request.auth.kind` | text | yes | As in the scope, such as pat or basic; empty when it is none of the emulator's credentials |
| `request.auth.scheme` | text | yes | In lower case; empty when there is no Authorization header, other when it is none that is known |
| `request.auth.wellFormed` | boolean | yes | The credential has the form that the scope and harness.yaml want |
| `request.values` | object |  | Only at the log level debug |
| `request.values.path` | text |  | As it was sent |
| `request.values.query` | by name: list: text |  | Every parameter with its values |
| `request.values.headers` | by name: list: text | yes | Every header with its values |
| `request.values.body` | any | yes | null when there is none; a text when it is no JSON, or when truncated |
| `request.values.truncated` | boolean | yes | The body was longer than what a record holds |
| `response` | text, number or boolean | yes | null when there was none |
| `response.status` | integer | yes | The HTTP status |
| `response.fault` | boolean | yes | The emulator says that it was told to answer so |
| `response.errors` | integer, at least 1 |  | GraphQL: how many errors an answer with the status 200 has |
| `response.headers` | list: text | yes | The names of its headers |
| `response.fields` | list: text | yes | As for the request |
| `response.otherFields` | integer, at least 0 | yes | As for the request |
| `response.values` | object |  | Only at the log level debug |
| `response.values.path` | text |  | As it was sent |
| `response.values.query` | by name: list: text |  | Every parameter with its values |
| `response.values.headers` | by name: list: text | yes | Every header with its values |
| `response.values.body` | any | yes | null when there is none; a text when it is no JSON, or when truncated |
| `response.values.truncated` | boolean | yes | The body was longer than what a record holds |
| `findings` | list: object | yes | What was wrong; empty when nothing was |
| `findings[].kind` | text | yes | What sort of mistake it is, such as res.body-invalid. contract/bar.yaml has all of them |
| `findings[].level` | `fail`, `record` | yes | fail: it makes the exchange a violation. record: it is only listed |
| `findings[].at` | text | yes | Where: a JSON pointer in the body, with * for a name that the specification does not declare unless the log level is debug, or query/&lt;name>, path/&lt;name>, header/&lt;name>, status |
| `findings[].rule` | text | yes | What it breaks. It never holds the value |
| `gap` | text, number or boolean | yes | What the emulator said it does not have |
| `gap.op` | text | yes | The operation without a handler |
| `gap.fields` | list: text | yes | GraphQL: the fields without a resolver |
| `goodFor` | integer, at least 1 |  | Of an answer with a token: the seconds until it expires, as expires_in says |
| `error` | text | yes | Why the exchange could not be judged, such as emulator-unreachable |
| `failed` | text |  | With the error emulator-failed: what the emulator says of it, and the line of its code, such as panic at handlers/teams.go:42, and behind message the field that a message cannot hold |
