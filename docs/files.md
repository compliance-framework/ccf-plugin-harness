# Files

What stands in the folder of an emulator, and what a run writes. A table of the fields of each file is in [formats/](formats/README.md).

## An emulator's folder

An emulator's folder has these, and `harness` refuses a folder in which they do not agree:

| File | What | Written by |
|---|---|---|
| [`scope.json`](formats/scope.md) | The operations the emulator has so far, from the plugin's plan | `harness` |
| [`spec.lock`](formats/spec-lock.md) | Which version of each specification is pinned, by address and SHA-256 | `harness` |
| `spec/<id>.json`, `.graphql` or `.proto.txt` | The part of a specification that the scope needs | `harness` |
| [`spec/<id>.index.json`](formats/spec-index.md) | The names of every operation of the full specification | `harness` |
| `spec/<id>.licence.txt` | The licence of a specification of which a part is committed | `harness` |
| [`harness.yaml`](harness-yaml.md) | What the vendor documents and its specifications leave out: hosts, the form of an error, rate limits, what the emulator stores, and what the parameters of pages hold, where their names do not tell | a person |

A policy repo has [`scenarios/checks.json`](formats/policy-checks.md), for [`harness policy check`](policy-check.md#without-the-plan) where the plan cannot be read. `harness` writes it from the plan, or a person does when there is none. [`scenarios/plugin.yaml`](formats/policy-plugin.md) names the version of the plugin that [`harness policy test`](policy-test.md) takes.

The plan itself, `scope.yaml`, is often in another repo. For an editor that checks YAML, `contract/schemas/` has a JSON Schema for each file.

## The reports of a run

A run writes these to its `--out` folder, which must have no file of these names yet. How much stands in them is a matter of the [log level](log-levels.md):

| File | What |
|---|---|
| [`transcript.ndjson`](formats/transcript-record.md) | Every exchange, one to a line, with its verdict and its findings |
| [`gap-report.json`](formats/gap-report.md) | Calls that the emulator has no handler for, or that are not in the plan or in the specification |
| [`violations.json`](formats/violations.md) | What broke the specification or the plan, and the connections that missed the endpoint |
| [`coverage.json`](formats/coverage.md) | Which operations of the scope were exercised |
| [`state.json`](formats/run-state.md) | Whether the reports are complete |
| `NOT-FOR-SHARING.txt` | Only at `debug`: that the other files hold values |
| [`run.json`](formats/run.md) | How the command ended, for `harness run` |

`contract/bar.yaml` is the fidelity bar. It says which verdicts and which findings fail a run. It is built into the binary, and no flag and no file of another repo replaces it.
