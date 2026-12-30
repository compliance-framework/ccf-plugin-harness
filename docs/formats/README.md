# File formats

<!-- Written by go generate ./internal/docs from the types in contract/. Do not edit. -->

Every file that the harness reads or writes, with a table of its fields. A key that is not in the table is refused in a file that the harness reads.

| Page | File |
|---|---|
| [bar](bar.md) | The fidelity bar, contract/bar.yaml |
| [conformance-cases](conformance-cases.md) | What the conformance driver makes its cases from, cases.yaml |
| [conformance](conformance.md) | The result of a conformance run, conformance.json |
| [coverage](coverage.md) | What a run exercised of the scope, coverage.json |
| [creds](creds.md) | The credentials of one start of an emulator, creds.json |
| [e2e-report](e2e-report.md) | The result of an end-to-end run, e2e-report.json |
| [expectations](expectations.md) | What the rounds of an end-to-end run have to give, expectations.json |
| [gap-report](gap-report.md) | What the emulator or the plan lacks, gap-report.json |
| [harness](harness.md) | What the specifications leave out, emulator/harness.yaml |
| [plugin-e2e](plugin-e2e.md) | How an end-to-end run configures the plugin, e2e/plugin.yaml |
| [policy-checks](policy-checks.md) | What harness policy check has to know of the plan, scenarios/checks.json of a policy repo |
| [policy-plugin](policy-plugin.md) | Which version of the plugin a policy repo is tested with, its scenarios/plugin.yaml |
| [policy-report](policy-report.md) | What harness policy check found, policy-report.json |
| [run-state](run-state.md) | Whether the reports of a run are complete, state.json |
| [run](run.md) | How harness run ended, run.json |
| [scenario](scenario.md) | A state of the vendor's product, baseline.yaml or a check's scenario |
| [scope](scope.md) | The operations an emulator has, emulator/scope.json |
| [spec-diff](spec-diff.md) | How two versions of a specification differ, the output of harness spec diff |
| [spec-index](spec-index.md) | Every operation of a specification, emulator/spec/&lt;id>.index.json |
| [spec-lock](spec-lock.md) | The pinned specifications, emulator/spec.lock |
| [transcript-record](transcript-record.md) | One exchange, a line of transcript.ndjson |
| [violations](violations.md) | What broke the specification or the plan, violations.json |
