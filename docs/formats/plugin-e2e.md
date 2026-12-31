# plugin-e2e

<!-- Written by go generate ./internal/docs from the types in contract/. Do not edit. -->

How an end-to-end run configures the plugin, e2e/plugin.yaml. The schema is [contract/schemas/plugin-e2e.schema.json](../../contract/schemas/plugin-e2e.schema.json).

`[]` stands for an item of a list, and `<name>` for a key that the writer chooses.

| Field | Value | Needed | Meaning |
|---|---|---|---|
| `apiVersion` | `harness.ccf.dev/v1alpha1` | yes | The version of the format |
| `kind` | `PluginE2E` | yes | What the file is |
| `emulator` | text |  | The folder of the emulator's main program, from the root of the plugin's repo, for an emulator that needs more beside it, such as a host for downloads. harness policy test builds it. The default is emulator/cmd |
| `runs` | list: object | yes | The configurations of the plugin. Every operation with use: read has to be reached by one of them |
| `runs[].name` | text | yes | The name of the configuration, for the reports and for the label _e2e_run on its evidence |
| `runs[].rounds` | `all`, `first` |  | all runs this configuration in every round, first only in the first one and in its repeat. all is the default |
| `runs[].config` | by name: text | yes | By the plugin's own keys. ${EMU_URL} and the other EMU_ names are filled in |
| `runs[].without` | list: text |  | The checks that this configuration cannot decide, such as one on what its credential may not read. What it says of them is not judged, and another run with rounds: all has to decide them |
| `runs[].policyData` | object |  | What the policies read as data.&lt;key>, over the data of their bundle: the agent's policy_data |
| `runs[].policyBehavior` | by name: list: text |  | For a plugin that evaluates each bundle on some of its subjects only: the agent's policy_behavior |
