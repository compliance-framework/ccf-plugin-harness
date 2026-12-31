# policy-plugin

<!-- Written by go generate ./internal/docs from the types in contract/. Do not edit. -->

Which version of the plugin a policy repo is tested with, its scenarios/plugin.yaml. The schema is [contract/schemas/policy-plugin.schema.json](../../contract/schemas/policy-plugin.schema.json).

`[]` stands for an item of a list, and `<name>` for a key that the writer chooses.

| Field | Value | Needed | Meaning |
|---|---|---|---|
| `apiVersion` | `harness.ccf.dev/v1alpha1` | yes | The version of the format |
| `kind` | `PolicyPlugin` | yes | What the file is |
| `version` | text | yes | A release of the plugin that checks.json names, such as v1.2.0, or a full commit. What gets the checkout for harness policy test reads it here |
| `run` | text |  | The run of the plugin's e2e/plugin.yaml that is for these policies. Without it each check goes to the first run that can decide it |
| `config` | by name: text |  | What these policies need in the plugin's configuration, by the plugin's own keys, such as the limits that a policy reads from its input. Each value takes the place of the one that the run has. The address and the credentials stay those of the run |
