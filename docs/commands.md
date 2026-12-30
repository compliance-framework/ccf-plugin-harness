# Every command and its flags

<!-- Written by go generate ./cmd/harness from the program. Do not edit. -->

`harness help` and `harness COMMAND -h` print the same.

## harness proxy

Judge the calls to an emulator until it is stopped. See [proxy.md](proxy.md).

```
harness proxy --contract DIR --upstream URL --out DIR [--log-level debug|info|warn] [flags]
```

| Flag | Meaning |
|---|---|
| `--allow-private-upstream` | the emulator may be on a private network, as in compose |
| `--ca-out` | where to write the certificates that a client of --forward has to trust (default: ca.pem in --out) |
| `--contract` | the folder with scope.json, spec.lock, spec/ and harness.yaml |
| `--creds` | the creds.json that the emulator wrote; without it a token exchange cannot be judged and is refused |
| `--fail-on` | bar, none, or a list of verdicts and kinds of finding that takes the bar's place; a foreign credential and an escape always fail (default "bar") |
| `--forward` | the address that HTTPS_PROXY points to; empty: there is none, and a call that misses the endpoint goes unseen (default "127.0.0.1:18081") |
| `--listen` | the address that clients use as the vendor's (default "127.0.0.1:18080") |
| `--log-level` | debug, info or warn (default info). Below debug no value of a request or an answer is written, neither to a file nor to the terminal. At warn the terminal has only failures and notes. The gate is the same at every level |
| `--manifest` | a plugin's scope.yaml: judge by the whole plan, and leave the folder's scope.json unread |
| `--mode` | what --forward is for. endpoint: a trap, where every connection is an escape. forward: a way in, for a client whose hosts are fixed (default "endpoint") |
| `--name` | a name of this proxy for clients on its network, such as its service in compose. The certificate of --listen has it beside localhost. It is one word without a dot, and the flag can stand more than once |
| `--out` | the folder for the reports, which has none yet |
| `--own-addresses` | the certificate of --listen has the private addresses of this machine too, for clients on a network without names |
| `--public-url` | how clients reach the proxy, when that is another address (default: the one that they send) |
| `--upstream` | the emulator's address, such as http://127.0.0.1:18090 |

## harness spec pin

Pin a specification, or take the pinned ones again for a changed scope. See [spec.md](spec.md).

```
harness spec pin --dir DIR [--scope FILE] [--spec ID --url URL --version V --licence SPDX [--sha256 HASH] [--upstream URL] [--licence-source URL] [--licence-text URL] [--no-vendor]] [--manifest FILE [--spec ID]] [--source-root DIR]
```

| Flag | Meaning |
|---|---|
| `--dir` | the emulator's folder |
| `--licence` | the licence's SPDX id |
| `--licence-source` | the page that states the licence |
| `--licence-text` | the address or the path of the licence's text, which goes with a copy (default: looked for at the root of a GitHub repo, at the same commit) |
| `--manifest` | the plugin's scope.yaml: pin what it says of each specification of the scope, or of the one of --spec; the files of the plan's repo are found by themselves |
| `--no-vendor` | keep the subset out of the repo, for a plan with vendored: false; a licence that does not allow a copy does that by itself |
| `--scope` | the scope (default: scope.json in --dir) |
| `--sha256` | the hash that the file has to have, such as the plan's; with any other nothing is written |
| `--source-root` | for a specification that is a file: the root of the repo that has it, which is the one of the plan |
| `--spec` | pin this specification; without it, those of the lock are derived again |
| `--upstream` | the address that moves with the newest version (default: worked out from --url) |
| `--url` | an https address whose content does not change: of a commit or a tag, never of a branch; or the path of a file below --source-root |
| `--version` | the version, as the vendor names it |

## harness spec fetch

Build the subsets that are not vendored. See [spec.md](spec.md).

```
harness spec fetch --dir DIR [--source-root DIR]
```

| Flag | Meaning |
|---|---|
| `--dir` | the emulator's folder |
| `--source-root` | for a specification that is a file: the root of the repo that has it, which is the one of the plan |

## harness spec verify

Check that scope, lock, subsets and indexes agree; --upstream derives them again. See [spec.md](spec.md).

```
harness spec verify --dir DIR [--upstream] [--source-root DIR]
```

| Flag | Meaning |
|---|---|
| `--dir` | the emulator's folder |
| `--source-root` | for a specification that is a file: the root of the repo that has it, which is the one of the plan |
| `--upstream` | download the pinned specifications and derive the files again |

## harness spec latest

The newest version behind an address (JSON). See [spec.md](spec.md).

```
harness spec latest --url URL
```

| Flag | Meaning |
|---|---|
| `--url` | the address of a specification |

## harness spec diff

Compare two versions by their operations and shapes; exit code 1 when they differ. See [spec.md](spec.md).

```
harness spec diff --from LOCK|URL --to LOCK|URL [--spec ID] [--scope FILE] [--source-root DIR] [--json]
```

| Flag | Meaning |
|---|---|
| `--from` | the older version: a spec.lock or an address |
| `--json` | print JSON |
| `--scope` | compare only the operations of this scope.json; without it, or when it has none of the specification, every operation that both versions have |
| `--source-root` | for a specification that is a file: the root of the repo that has it, which is the one of the plan |
| `--spec` | the specification's id, when a lock or the scope has several |
| `--to` | the newer version: a spec.lock or an address |

## harness scope project

Write the scope of an emulator from the plugin's plan, or with --policies the checks.json of a policy repo. See [scope.md](scope.md).

```
harness scope project --manifest FILE --commit SHA --out FILE [--operations ID,... | --policies NAME]
```

| Flag | Meaning |
|---|---|
| `--commit` | the commit that scope.yaml was read at |
| `--manifest` | the plugin's scope.yaml |
| `--operations` | only these operations of the plan, separated by commas; the others of --out stay (default: the whole plan) |
| `--out` | the scope.json to write, or with --policies the checks.json |
| `--policies` | a policy repo of the plan: write its checks.json, which harness policy check takes in the place of the plan |

## harness scope check

Check a scope against its specifications, whether a plan can be built, or a scope or a checks.json against the plan. See [scope.md](scope.md).

```
harness scope check [--dir DIR] [--manifest FILE [--operations ID,...] [--licence-text ID=URL] [--policies NAME --checks FILE]]
```

| Flag | Meaning |
|---|---|
| `--checks` | with --manifest and --policies: the checks.json, which has to be what the plan gives |
| `--dir` | the emulator's folder; alone, its scope is checked against its own files, without the network |
| `--licence-text` | with --manifest alone: as for harness init emulator, which will need it too |
| `--manifest` | the plugin's scope.yaml; alone, it is checked against the specifications that it names, which are downloaded |
| `--operations` | with both: only these operations have to be as the plan has them (default: all, and the pins too) |
| `--policies` | with --manifest and --checks: the policy repo that the file is of |

## harness run

Judge the calls that one command makes. It gets EMU_URL, and by the plan's auth EMU_TOKEN, EMU_USER and EMU_PASSWORD, EMU_KEY_&lt;NAME> for an API key in a header or in the query, EMU_CLIENT_ID, EMU_CLIENT_SECRET and EMU_TOKEN_URL for client credentials, or for a signed JWT GOOGLE_APPLICATION_CREDENTIALS, or EMU_CLIENT_ID, EMU_CLIENT_KEY_FILE, EMU_CLIENT_KEY_ID and EMU_TOKEN_URL. See [run.md](run.md).

```
harness run --contract DIR --upstream URL --out DIR [--coverage read|all|none] [--log-level debug|info|warn] [flags] -- COMMAND [ARGS]
```

| Flag | Meaning |
|---|---|
| `--allow-private-upstream` | the emulator may be on a private network, as in compose |
| `--ca-out` | where to write the certificates that a client of --forward has to trust (default: ca.pem in --out) |
| `--contract` | the folder with scope.json, spec.lock, spec/ and harness.yaml |
| `--coverage` | which uses must have every operation exercised, and no list with a next page that nobody asked for: read, all or none (default "none") |
| `--creds` | the creds.json that the emulator wrote; without it a token exchange cannot be judged and is refused |
| `--fail-on` | bar, none, or a list of verdicts and kinds of finding that takes the bar's place; a foreign credential and an escape always fail (default "bar") |
| `--forward` | the address that HTTPS_PROXY points to; empty: there is none, and a call that misses the endpoint goes unseen (default "127.0.0.1:0") |
| `--keep-env` | variables that the command gets although their name says that they hold a credential, separated by commas |
| `--listen` | the address that clients use as the vendor's (default "127.0.0.1:0") |
| `--log-level` | debug, info or warn (default info). Below debug no value of a request or an answer is written, neither to a file nor to the terminal. At warn the terminal has only failures and notes. The gate is the same at every level |
| `--manifest` | a plugin's scope.yaml: judge by the whole plan, and leave the folder's scope.json unread |
| `--mode` | what --forward is for. endpoint: a trap, where every connection is an escape. forward: a way in, for a client whose hosts are fixed (default "endpoint") |
| `--out` | the folder for the reports, which has none yet |
| `--public-url` | how clients reach the proxy, when that is another address (default: the one that they send) |
| `--upstream` | the emulator's address, such as http://127.0.0.1:18090 |

## harness init emulator

Write the first files of an emulator into a plugin's repo. See [emulator.md](emulator.md).

```
harness init emulator --plugin NAME --manifest FILE --commit SHA [--operations ID,...] [--harness VERSION|DIR] [--licence-text ID=URL] [--root DIR]
```

| Flag | Meaning |
|---|---|
| `--commit` | the commit that scope.yaml was read at |
| `--harness` | the harness that the emulator is built with: a version, or the path of a checkout (default: the version of this program) |
| `--licence-text` | ID=ADDRESS or ID=PATH of the licence's text of a specification, for one that is not on GitHub; can be given several times |
| `--manifest` | the plugin's scope.yaml |
| `--operations` | only these operations of the plan, separated by commas, for the first of several emulator issues (default: the whole plan) |
| `--plugin` | the plugin's name, such as plugin-github-settings |
| `--root` | the root of the plugin's repo (default ".") |

## harness init conformance

Write an empty conformance suite, and propose objects from the examples of the specification. See [conformance.md](conformance.md).

```
harness init conformance --dir DIR | --from-emulator DIR --out DIR
```

| Flag | Meaning |
|---|---|
| `--dir` | the emulator's folder: write conformance/ into it when it has none, and print the proposal |
| `--from-emulator` | the folder of an emulator that somebody else wrote: write a suite that is apart from it, without a look at its own |
| `--out` | with --from-emulator: the folder for that suite, which does not exist yet |

## harness init scenarios

Write the scenarios that the policies of a repo lack, for their author to fill in, and bring its checks.json up to date. See [policy-test.md](policy-test.md).

```
harness init scenarios [--repo DIR] --plugin DIR [--policies FOLDER] [--subject TYPE] [POLICY...]
```

| Flag | Meaning |
|---|---|
| `--plugin` | a checkout of the plugin's repo, with emulator/ and e2e/plugin.yaml, at the version that scenarios/plugin.yaml of the policy repo names |
| `--policies` | the folder of --repo with the policies (default "policies") |
| `--repo` | the checkout of the policy repo (default ".") |
| `--subject` | what a new policy is about, one of the subject types in scenarios/checks.json. It is needed when there are several |

## harness dev

Build an emulator and run it with the proxy, until it is stopped. See [emulator.md](emulator.md).

```
harness dev --dir DIR [--out DIR] [--emulator ADDRESS] [--listen ADDRESS] [--forward ADDRESS] [--log-level debug|info|warn]
```

| Flag | Meaning |
|---|---|
| `--dir` | the emulator's folder, which is a Go module or in one |
| `--emulator` | the address for the emulator (default "127.0.0.1:18090") |
| `--forward` | the address that HTTPS_PROXY points to, a trap (default "127.0.0.1:18081") |
| `--listen` | the address that clients use as the vendor's (default "127.0.0.1:18080") |
| `--log-level` | debug, info or warn (default info). Below debug no value of a request or an answer is written, neither to a file nor to the terminal. At warn the terminal has only failures and notes. The gate is the same at every level |
| `--out` | the folder for the reports, which has none yet (default: they are not kept) |

## harness env up

Start an emulator with the proxy, or the whole end-to-end stack, and leave it running. See [env.md](env.md).

```
harness env up emulated|ccf-e2e --plugin NAME [--root DIR] [--commit SHA|BRANCH|HEAD] [--emulator image|source|none] [--emulator-dir DIR | --emulator-image REF] [--api VERSION --agent VERSION] [--harness-image REF | --harness-binary FILE] [--engine docker|container] [--log-level debug|info|warn]
```

| Flag | Meaning |
|---|---|
| `--agent` | ccf-e2e: the released version of the agent (default: FACTORY_VERSION_AGENT) |
| `--api` | ccf-e2e: the released version of the CCF API (default: FACTORY_VERSION_API) |
| `--commit` | the commit of that repo whose emulator is wanted: 40 hex digits, a branch, or HEAD for its default branch (default: FACTORY_VERSION_PLUGIN_COMMIT) |
| `--emulator` | image: the published one, or what --emulator-dir and --emulator-image name. source: a program built from ROOT/repo/emulator or --emulator-dir, for work on it. none: no emulator (default: FACTORY_VERSION_EMULATOR) |
| `--emulator-dir` | build the emulator from this folder |
| `--emulator-image` | take this image of an emulator |
| `--engine` | what runs the containers: docker, or container, which is Apple's (default: HARNESS_ENGINE, else the first one that works, docker before container) |
| `--harness-binary` | ccf-e2e: take this build of harness for Linux for the proxy |
| `--harness-image` | ccf-e2e: take this image for the proxy (default: the one of this release) |
| `--log-level` | debug, info or warn (default info). Below debug no value of a request or an answer is written, neither to a file nor to the terminal. At warn the terminal has only failures and notes. The gate is the same at every level |
| `--plugin` | the name of the plugin's repo (default: FACTORY_VERSION_PLUGIN) |
| `--root` | the folder in which harness env has its folder emu. reload and down need the one that up had (default "/work") |

## harness env reload

Build the emulator of env up --emulator source again, and start it and the proxy anew. See [env.md](env.md).

```
harness env reload [--root DIR]
```

| Flag | Meaning |
|---|---|
| `--root` | the folder in which harness env has its folder emu. reload and down need the one that up had (default "/work") |

## harness env down

Stop what env up started, and nothing else. See [env.md](env.md).

```
harness env down [--root DIR]
```

| Flag | Meaning |
|---|---|
| `--root` | the folder in which harness env has its folder emu. reload and down need the one that up had (default "/work") |

## harness env no-emulator

Answer at the ready address while there is no emulator; env up starts it. See [env.md](env.md).

```
harness env no-emulator [--id ID] [--state no-emulator|emulator-does-not-build]
```

| Flag | Meaning |
|---|---|
| `--id` | the start that this belongs to |
| `--state` | what the ready address says: no-emulator or emulator-does-not-build (default "no-emulator") |

## harness env wait

Run a command when env put has brought the files of a folder; env starts it in a container. See [env.md](env.md).

```
harness env wait [--relay ADDRESS=URL] DIR COMMAND...
```

| Flag | Meaning |
|---|---|
| `--relay` | ADDRESS=URL: listen there for the command, and send its calls on to the CCF API at URL, whose clock can be behind |

## harness env put

Open a tar from the standard input in the folder of env wait; env runs it in a container. See [env.md](env.md).

```
harness env put DIR
```

## harness env get

Write files of the folder to the standard output as a tar; env runs it in a container. See [env.md](env.md).

```
harness env get [--end] DIR NAME...
```

| Flag | Meaning |
|---|---|
| `--end` | end the command of env wait first, and wait for its end |

## harness e2e run

Build a plugin and its policies, run them with the agent on the stack of env up ccf-e2e, and judge evidence, subjects, risks and calls. See [e2e.md](e2e.md).

```
harness e2e run --manifest FILE --plugin DIR --policies DIR [--policies DIR ...] --out DIR [--root DIR] [--mode endpoint|forward] [--keep] [--wait TIME] [--agent-timeout TIME]
```

| Flag | Meaning |
|---|---|
| `--agent-timeout` | how long one run of the agent may take (default 15m) |
| `--keep` | leave what was built, the configurations of the agent, and the state of the emulator after the last round |
| `--manifest` | the plan of the plugin, a scope.yaml |
| `--mode` | how the plugin finds the vendor. endpoint: at ${EMU_URL} of e2e/plugin.yaml, and a call to any other address is an escape. forward: at the vendor's own address, for a plugin that has it fixed in its code; the hosts of harness.yaml are answered there, and any other is an escape (default "endpoint") |
| `--out` | the folder for expectations.json, e2e-report.json, the logs and the reports of each round |
| `--plugin` | the folder of the plugin's repo, with e2e/plugin.yaml |
| `--policies` | the folder of a policy repo of the plan, once for each. The name of the folder is the repo's; NAME=DIR says another |
| `--root` | the folder in which harness env has its folder emu. reload and down need the one that up had (default "/work") |
| `--wait` | how long evidence and risks have to arrive after the agent has ended (default 3m) |

## harness scenario check

Check that scenarios apply on an emulator's baseline. See [scenarios.md](scenarios.md).

```
harness scenario check --contract DIR FILE...
```

| Flag | Meaning |
|---|---|
| `--contract` | an emulator's folder, with its baseline |

## harness conformance run

Drive an emulator with the client library of its suite. See [conformance.md](conformance.md).

```
harness conformance run --dir DIR [--suite DIR] [--out DIR] [--json] [--log-level debug|info|warn]
```

| Flag | Meaning |
|---|---|
| `--dir` | the emulator's folder |
| `--json` | print conformance.json on standard output |
| `--log-level` | debug, info or warn (default info). Below debug no value of a request or an answer is written, neither to a file nor to the terminal. At warn the terminal has only failures and notes. The gate is the same at every level |
| `--out` | the folder for the reports, which has none yet (default: they are not kept) |
| `--suite` | the folder of the Go package with TestConformance (default: conformance in --dir) |

## harness policy check

Run the plugin and the CCF agent once for each scenario, and compare what the policy makes of it with the scenario's check, at the time that check.at names. See [policy-check.md](policy-check.md).

```
harness policy check --contract DIR --upstream URL --creds FILE --manifest scope.yaml|--checks checks.json --agent FILE --plugin FILE --policies DIR [--policies DIR ...] --config e2e/plugin.yaml [--run NAME] --out DIR [--mode endpoint|forward] [--coverage read|all|none] [--log-level debug|info|warn] SCENARIO...
```

| Flag | Meaning |
|---|---|
| `--agent` | the program of the CCF agent. It is started as FILE agent --config FILE, once for each scenario |
| `--allow-private-upstream` | the emulator may be on a private network, as in compose |
| `--ca-out` | where to write the certificates that a client of --forward has to trust (default: ca.pem in --out) |
| `--checks` | the checks.json of the policy repo, in the place of --manifest: for a CI that cannot read the plan. The calls are judged by the scope.json of --contract then |
| `--config` | the plugin's e2e/plugin.yaml, with its configuration |
| `--contract` | the folder with scope.json, spec.lock, spec/ and harness.yaml |
| `--coverage` | which uses must have every operation exercised, and no list with a next page that nobody asked for: read, all or none. All scenarios together have to do it (default "none") |
| `--creds` | the creds.json that the emulator wrote; without it a token exchange cannot be judged and is refused |
| `--fail-on` | bar, none, or a list of verdicts and kinds of finding that takes the bar's place; a foreign credential and an escape always fail (default "bar") |
| `--forward` | the address that HTTPS_PROXY points to; empty: there is none, and a call that misses the endpoint goes unseen (default "127.0.0.1:0") |
| `--keep-env` | variables that the agent gets although their name says that they hold a credential, separated by commas |
| `--listen` | the address that clients use as the vendor's (default "127.0.0.1:0") |
| `--log-level` | debug, info or warn (default info). Below debug no value of a request or an answer is written, neither to a file nor to the terminal. At warn the terminal has only failures and notes. The gate is the same at every level |
| `--manifest` | a plugin's scope.yaml: judge by the whole plan, and leave the folder's scope.json unread |
| `--mode` | what --forward is for. endpoint: a trap, where every connection is an escape. forward: a way in, for a client whose hosts are fixed (default "endpoint") |
| `--out` | the folder for the reports, which has none yet |
| `--plugin` | the plugin's program |
| `--policies` | a folder with policies, or a bundle.tar.gz: one bundle of the agent. Give the flag once for each |
| `--public-url` | how clients reach the proxy, when that is another address (default: the one that they send) |
| `--run` | which run of --config has the configuration (default: the first) |
| `--upstream` | the emulator's address, such as http://127.0.0.1:18090 |

## harness policy test

Check that the policies of a repo have their scenarios, and then build the plugin, its emulator and the agent, and run harness policy check on all of them. See [policy-test.md](policy-test.md).

```
harness policy test [--repo DIR] --plugin DIR [--policies FOLDER] [--agent FILE] [--out DIR] [--log-level debug|info|warn] [POLICY...]
```

| Flag | Meaning |
|---|---|
| `--agent` | the program of the CCF agent (default: it is built, at the version that the plugin's go.mod has) |
| `--log-level` | debug, info or warn (default info). Below debug no value of a request or an answer is written, neither to a file nor to the terminal. At warn the terminal has only failures and notes. The gate is the same at every level |
| `--out` | the folder for the reports, which has none yet (default: they are kept in a temporary folder when something fails) |
| `--plugin` | a checkout of the plugin's repo, with emulator/ and e2e/plugin.yaml, at the version that scenarios/plugin.yaml of the policy repo names |
| `--policies` | the folder of --repo with the policies (default "policies") |
| `--repo` | the checkout of the policy repo (default ".") |

## harness report gate

Judge the reports of a run again. See [report-gate.md](report-gate.md).

```
harness report gate --out DIR [--fail-on bar|none|KIND,...] [--coverage read|all|none]
```

| Flag | Meaning |
|---|---|
| `--coverage` | which uses must have every operation exercised, and no list with a next page that nobody asked for: read, all or none (default "none") |
| `--fail-on` | bar, none, or a list of verdicts and kinds of finding that takes the bar's place; a foreign credential and an escape always fail (default "bar") |
| `--out` | the folder with the reports of a run |

## harness version

Print the build.

```
harness version
```
