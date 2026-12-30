# bar

<!-- Written by go generate ./internal/docs from the types in contract/. Do not edit. -->

The fidelity bar, contract/bar.yaml. The schema is [contract/schemas/bar.schema.json](../../contract/schemas/bar.schema.json).

`[]` stands for an item of a list, and `<name>` for a key that the writer chooses.

| Field | Value | Needed | Meaning |
|---|---|---|---|
| `apiVersion` | `harness.ccf.dev/v1alpha1` | yes | The version of the format |
| `kind` | `FidelityBar` | yes | What the file is |
| `version` | integer, at least 1 | yes | Goes up with every change of a value |
| `verdicts` | object | yes | The verdicts that fail a run |
| `verdicts.fail` | list: `unknown-operation`, `unscoped-operation`, `not-implemented`, `request-violation`, `response-violation` | yes | Each of these fails a run. Only ok is not among them |
| `findings` | by name: `fail`, `record` | yes | fail: the finding makes the exchange a violation. record: it is only listed. Every kind is here |
