# harness report gate

Makes an exit code of the reports of a run. Every flag is in [commands.md](commands.md#harness-report-gate).

```
harness report gate --out DIR [--fail-on bar|none|KIND,...] [--coverage read|all|none]
```

`report gate` judges the reports in a folder again, without running anything. It counts the transcript and refuses reports that do not agree with it. A run that did not end by itself is not judged: exit code 3.

- `--fail-on bar`, the default, fails on what `contract/bar.yaml` says. `none` only records. A list of verdicts and kinds of finding takes the bar's place, for debugging. A foreign credential and a connection that missed the endpoint fail under every value.
- `--coverage` says which operations of the scope have to be exercised with the verdict `ok` at least once: those with `use: read`, `all` of them, or `none`, the default. With `read` or `all`, a list of these operations with a next page that no call of the run asked for fails too, see [harness run](run.md#the-note-about-pages-that-nobody-asked-for), unless the plan has [`stopsEarly`](scope.md#stop-before-the-end-of-a-list) for the operation. `harness run` takes the flag too.

A run with an exchange that nobody could judge, because the emulator did not answer for example, exits 3, whatever else is in it.
