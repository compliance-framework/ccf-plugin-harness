# harness scope project, harness scope check

The scope is the part of the plugin's plan that its emulator needs: the operations, the kinds of auth and the faults. Every flag is in [commands.md](commands.md#harness-scope-check). The fields of `scope.json` are in [formats/scope.md](formats/scope.md).

```
harness scope project --manifest scope.yaml --commit SHA --out emulator/scope.json [--operations ID,...]
harness scope check   --dir emulator                                               # no network
harness scope check   --manifest scope.yaml                                        # downloads the specifications
harness scope check   --dir emulator --manifest scope.yaml [--operations ID,...]   # no network
harness scope project --manifest scope.yaml --commit SHA --policies NAME --out scenarios/checks.json
harness scope check   --manifest scope.yaml --policies NAME --checks scenarios/checks.json   # no network
```

## Names of configuration keys

The keys of the plugin's configuration are in the plan as the plugin has them: lower-case words that are joined by `_` or `-`, such as `included-repositories`. That goes for `key` under `config`, for `configKeys` under `auth`, for `config` of a policy repo and for `config` in `e2e/plugin.yaml`. Two keys that differ only in `-` and `_` are refused as too alike. The parameters of a check keep `_`, because Rego reads them as `data.<key>`.

## Take the scope from the plan

`scope project` copies into the plugin repo the part of the plan that the emulator needs. The plan's repo can be private and a plugin's CI has to read the scope, so `scope.json` holds operations, kinds of auth and faults, and nothing of the plan's checks or reasons.

When a plan has several emulator issues, each names its operations with `--operations`. They are written as the plan has them now, and the ones that are there already stay as they are. An operation that the plan no longer has goes. `--operations ""` names none, for an issue that only sets up the folder.

A kind of auth whose token exchange is not in the scope yet is left out, because nothing could answer it. When no other kind is left, `scope.json` has it under `authPending`, and the emulator takes a token of its own until the exchange is there. An empty `auth` without it is a server that wants no sign-in, and is refused when `harness.yaml` says how clients sign in.

## Take the checks of a policy repo from the plan

With `--policies`, `scope project` writes a file for one policy repo of the plan: the ids, packages and violations of its checks, and the subject types of the whole plan with their identity labels. [`harness policy check`](policy-check.md#without-the-plan) takes it in the place of the plan, in a CI that cannot read that. It has no other text of the plan. The same plan and commit give the same bytes.

`scope check` with `--policies` and `--checks` derives it again and compares. It names each field that differs, with both values, and exits 1. As with `scope.json`, the commit and the hash of the plan do not count.

## Stop before the end of a list

A plugin that takes the latest item only, or goes on until the items are older than 90 days, is right and does not read a list to its end. The plan says so at the operation, with the reason:

```yaml
- { id: audit/list-events, spec: rest, use: read, docs: "https://example.com/docs/events", pagination: cursor-param, stopsEarly: "newest first, until older than 90 days", errors: [401] }
```

`scope project` copies the key into `scope.json`, so write that anew when the plan gets it; `scope check` with both says what differs until then. A harness that is older than the key refuses a `scope.json` that has it, so move the version that the emulator and its CI use first. The emulator gives such a list as it was asked for, also in [`harness e2e run`](e2e.md#pages), which has others on more pages than they need. A next page of such an operation that nobody asked for is a note with the reason then, and fails neither [`harness report gate`](report-gate.md) nor [`harness e2e run`](e2e.md#pages). Everything else is judged as before: the operation has to be called and answered rightly, and the evidence has to be right. The reason cannot be empty, and an operation with `pagination: none` cannot have one.

The key is for the operation, so it goes for each of its lists, also for one that the plugin should read to its end. A note says when every list was read to its end and the key was not needed.

## Check it

`scope check` exits 1 when it finds something:

- With `--dir`, the scope, the lock, the subsets and the routes of a folder have to agree. A plugin's CI runs this.
- With `--manifest`, the plan is checked before anything is built from it: the hash of every specification, that every operation is in it, that an error status it does not list has an `errorDocs`, and that every field that comes from one REST operation is in that operation's answer. Then the emulator of the plan is built in a folder that goes away again, so whatever `harness init emulator` would refuse is told here, and exit code 0 means that the plan can be built.
  - The first step of a field's path is the plugin's own name for the answer, with `[]` for a list, and the rest is the path in the answer. The path is also the one in the policy's input.
  - Many vendors wrap the answer, as in `{"data": {"email": ...}}` or `{"total": 2, "values": [...]}`. The path may name the wrapper or leave it out, as the plugin's input has it: `user.data.email` and `user.email` are both right.
  - A wrapper is the only field of an answer, or one that has the plugin's name for it (`user` or `users` for `user.email`), or one of the usual names: `data`, `entries`, `items`, `records`, `resource`, `resources`, `result`, `results`, `value` and `values`. Any other object in the answer is a part of the thing, and the path has to name it.
  - A plugin can put an answer deeper into its input, as the workflows of each project under `projects[].workflows[].name`. When the answer has the end of the path only, a note says from where on the names are the plugin's own. A name that is wrong there looks the same, so read the note.
  - Vendors publish files in which several operations have one id, which OpenAPI does not allow. Each of them goes by its method and path then, such as `GET /orgs/{org}/members`, as an operation without an id does.
- With both, the scope has to be what the plan gives. It names each field that differs, with both values, and the command that writes the scope anew. With `--operations` only the operations of one issue have to be, and the plan has to have all others; a pin that is not the plan's gives a warning then, which says what differs, and fails without it. When the pin is the plan's, whether the subset is committed has to be as the plan says too, unless the licence forbids it.

In a clone of this repo you can try it on `internal/refemu`. No output means that nothing was found:

```sh test
go run ./cmd/harness scope check --dir internal/refemu
```
