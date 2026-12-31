# ccf-plugin-harness

`harness` runs a CCF plugin against an emulator of its vendor's API, and judges every call and every answer by the vendor's published specification. The calls of the plugin go to the emulator and not to the vendor, and no real credential is needed or accepted. [Only `harness e2e run`](docs/e2e.md#what-the-plugin-can-reach) also closes the network, for a client that would take neither the address nor the proxy.

## Test a plugin

You need Go 1.26 or later. Everything runs on your machine, macOS or Linux, without Docker.

A plugin that can be tested has a folder `emulator/` in its repo. In one terminal, at the root of that repo, install the harness at the version that the plugin wants, and start the emulator. Ctrl-c ends it:

```sh
go -C emulator install tool     # puts harness into $(go env GOPATH)/bin
go -C emulator run ./cmd        # writes emulator/creds.json
```

In a second terminal, run whatever of the plugin calls the vendor, such as its tests:

```sh
export PATH="$PATH:$(go env GOPATH)/bin"
harness run --contract emulator --upstream http://127.0.0.1:18090 --creds emulator/creds.json --out out/first -- go test ./...
```

- What comes after `--` has to take the vendor's address from `EMU_URL` and its token from `EMU_TOKEN`. [run](docs/run.md#what-the-command-finds-in-its-environment) has the variables for GraphQL, gRPC and the other ways to sign in.
- When the address is fixed in the plugin's code, add `--mode forward`. On macOS the plugin has to be built with Go 1.27 for that. `harness policy check` and `harness e2e run` have the same flag.
- To start the plugin yourself, in a debugger for example, use `harness dev --dir emulator` in the place of both terminals. It says which address and which credentials to use.
- To see what the plugin's policies say, with the real agent, use [`harness policy test`](docs/policy-test.md) in the repo of the policies. It writes the scenarios of a new policy too. [`harness policy check`](docs/policy-check.md) is the command behind it.
- To test it from end to end, with the CCF API too and every policy of the plan, use [`harness e2e run`](docs/e2e.md). That needs Docker, or Apple's `container` on a Mac: see [env.md](docs/env.md#docker-or-apples-container).

The last lines say what was wrong, and with exit code 0 nothing was. `0 exchanges` says that no call came through `EMU_URL`, so nothing was tested. When a run is right, add `--coverage read`: it fails when the plugin does not call everything that it should, or reads only the first page of a list.

When the plugin has no `emulator/` yet, [emulator](docs/emulator.md) says how to begin one. To see the harness at work without a plugin, take the [first run](#a-first-run-in-five-minutes) below.

## How it works

```
plugin  ->  proxy of the harness  ->  emulator in the plugin's repo
                 |
                 +-- compares each request and each answer with the vendor's specification and with the plugin's plan
```

- The **plan** is the plugin's `scope.yaml`: the operations that the plugin calls, how it signs in, and what its policies check.
- The **emulator** is a small server in the plugin's repo. It answers as the vendor would, from objects that a scenario describes.
- The **proxy** stands between the two and gives each call a verdict. The **gate** makes an exit code of all of them.

## A first run in five minutes

You need Go, `curl` and a clone of this repo. The emulator here is `internal/refemu`, for a small part of GitHub's API. It has the organization `example-org` with three teams.

Build both programs, and start the emulator in the background. It writes the credentials that it takes to `out/creds.json`:

```sh test
mkdir -p bin out
go build -o bin/harness ./cmd/harness && go build -o bin/refemu ./internal/refemu/cmd
bin/refemu --listen 127.0.0.1:18090 --creds-out out/creds.json > out/refemu.log 2>&1 &
```

Run a client behind the harness, here `curl`. It gets the address and the token from its environment:

```sh test
bin/harness run --contract internal/refemu --upstream http://127.0.0.1:18090 --creds out/creds.json --out out/first -- \
  sh -c 'curl -sS -H "Authorization: Bearer $EMU_TOKEN" "${EMU_URL%/}/orgs/example-org/teams?per_page=2"'
```

The run passes, with exit code 0, and it says what it noticed. The client read two of three teams:

```text output
harness: 1 exchanges, and 0 connections that missed the endpoint
harness: note: a next page that no call asked for: teams/list.
```

Now call something that is in GitHub's specification and not in the plan. The run fails, with exit code 1:

```sh test
bin/harness run --contract internal/refemu --upstream http://127.0.0.1:18090 --creds out/creds.json --out out/second -- \
  sh -c 'curl -sS -H "Authorization: Bearer $EMU_TOKEN" "${EMU_URL%/}/orgs/example-org/hooks"' || echo "exit code $?"
```

```text output
harness: unscoped-operation: orgs/list-webhooks, once
exit code 1
```

The emulator can be wrong too. With `--fault` this one makes a mistake for the harness to find. Stop the emulator, start it with a fault, and ask again:

```sh test
kill $!; wait $! || true
bin/refemu --listen 127.0.0.1:18090 --creds-out out/creds.json --fault field-missing > out/refemu.log 2>&1 &
bin/harness run --contract internal/refemu --upstream http://127.0.0.1:18090 --creds out/creds.json --out out/field-missing -- \
  sh -c 'curl -sS -H "Authorization: Bearer $EMU_TOKEN" "${EMU_URL%/}/orgs/example-org"' || echo "exit code $?"
kill $!
```

```text output
harness: response-violation: orgs/get: res.body-invalid at /url: required, once
exit code 1
```

The folder of each run, such as `out/second`, has the reports. [The reports of a run](docs/files.md#the-reports-of-a-run) says what is in which file. Each run needs a folder without reports.

## Which command answers which question

| Question | Command | Page |
|---|---|---|
| Does my plugin call what it should, and does it read the answers right? | `harness run` | [run](docs/run.md) |
| The same, for a client that I start myself | `harness proxy` | [proxy](docs/proxy.md) |
| How do I start an emulator for a plugin? | `harness init emulator`, then `harness dev` | [emulator](docs/emulator.md) |
| Does the emulator answer as the vendor's specification says? | `harness conformance run` | [conformance](docs/conformance.md) |
| Does a scenario fit the vendor's schema? | `harness scenario check` | [scenarios](docs/scenarios.md) |
| Do the plugin and its policies say what each scenario expects, with the real agent and API? | `harness e2e run` | [e2e](docs/e2e.md) |
| Is my new policy right on what the plugin sends, and what is missing for it? | `harness policy test` | [policy-test](docs/policy-test.md) |
| Do my policies say what each scenario expects, now or at another time, such as the day after a deadline? | `harness policy check` | [policy-check](docs/policy-check.md) |
| How do I get all of it running, on a laptop or in a task? | `harness env up` | [env](docs/env.md) |
| Can this plan be built, and does the emulator have what it says? | `harness scope check` | [scope](docs/scope.md) |
| Which version of the specification do we have, and what changed since? | `harness spec verify`, `latest`, `diff` | [spec](docs/spec.md) |
| What would the gate say of a run that is over? | `harness report gate` | [report-gate](docs/report-gate.md) |

Every command and every flag is in [docs/commands.md](docs/commands.md), and in `harness help`. `harness version` says which build it is. From a clone:

```sh test
go run ./cmd/harness help
go run ./cmd/harness version
```

The exit codes are the same for all of them:

| Exit code | Meaning |
|---|---|
| 0 | Clean |
| 1 | The gate failed, or two things that must agree do not |
| 2 | Usage, or a file that is missing or invalid |
| 3 | A source, the emulator or the stack was unreachable, or a run could not be judged |
| 4 | `harness run` only: the gate passed and the command failed |

A green `harness run` without a green conformance suite shows that the client and the emulator keep to the specification, and not that the emulator answers right.

## All pages

| Page | What is in it |
|---|---|
| **Commands** | |
| [commands](docs/commands.md) | Every command and its flags, generated |
| [run](docs/run.md) | One command behind the harness: its environment, how a run ends, what the notes say |
| [proxy](docs/proxy.md) | The verdicts, foreign credentials, the trap for calls that miss the endpoint, certificates |
| [emulator](docs/emulator.md) | The first files of an emulator, and running it from a checkout |
| [conformance](docs/conformance.md) | The suite that shows that an emulator is right, and what it cannot show |
| [scenarios](docs/scenarios.md) | States of the vendor's product, and failures that the emulator plays |
| [e2e](docs/e2e.md) | The end-to-end run: rounds, assertions, its report |
| [policy-test](docs/policy-test.md) | For authors of policies: a new policy with its scenarios, and one command that tests a repo |
| [policy-check](docs/policy-check.md) | What the policies make of a scenario, with the real agent and at a time of your choice |
| [env](docs/env.md) | The two Environments: an emulator with its proxy, and the whole stack |
| [scope](docs/scope.md) | From the plugin's plan to the scope of its emulator |
| [spec](docs/spec.md) | Pin a specification, check it, find a newer one, compare two |
| [report-gate](docs/report-gate.md) | Judge the reports of a run again |
| **Subjects** | |
| [plugin-tests](docs/plugin-tests.md) | An emulator inside a plugin's own Go tests |
| [auth](docs/auth.md) | Every way to sign in: tokens, API keys, OAuth 2.0 client credentials, signed JWTs, signatures of AWS, none |
| [graphql](docs/graphql.md) | A GraphQL API: plan, resolvers, suite |
| [grpc](docs/grpc.md) | A gRPC API, Google's for example: plan, handlers, suite |
| [aws](docs/aws.md) | An API of AWS: signatures, regions, objects, errors |
| [log-levels](docs/log-levels.md) | What is written down of a request and of an answer, and what never is |
| **Files** | |
| [files](docs/files.md) | The files of an emulator's folder and the reports of a run |
| [harness-yaml](docs/harness-yaml.md) | What a person writes about a vendor: addresses, errors, pages |
| [formats](docs/formats/README.md) | A table of the fields of every file, generated |

## Working on this repo

[AGENTS.md](AGENTS.md) has the checks and the rules.

## Licence

AGPL-3.0, see `LICENSE`. `internal/refemu/spec/` holds a part of GitHub's REST API description, which is under the MIT licence in `internal/refemu/spec/rest.licence.txt`, and a part of its GraphQL schema, which is under CC-BY-4.0 in `internal/refemu/spec/graphql.licence.txt`. `internal/refemu/spec/NOTICE` says where that part is from.
