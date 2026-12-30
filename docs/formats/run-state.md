# run-state

<!-- Written by go generate ./internal/docs from the types in contract/. Do not edit. -->

Whether the reports of a run are complete, state.json. The schema is [contract/schemas/run-state.schema.json](../../contract/schemas/run-state.schema.json).

`[]` stands for an item of a list, and `<name>` for a key that the writer chooses.

| Field | Value | Needed | Meaning |
|---|---|---|---|
| `complete` | boolean | yes | The proxy has ended and accounted for every connection |
| `exchanges` | integer, at least 0 | yes | The lines of transcript.ndjson, when the run is complete |
| `escapes` | integer, at least 0 | yes | The connections that missed the endpoint, when the run is complete |
