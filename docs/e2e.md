# harness e2e run

Builds a plugin and its policies, runs them with the real agent and the real API against the emulator, and says whether every check of the plan finds what its two scenarios have. Every flag is in [commands.md](commands.md#harness-e2e-run).

```
harness env up ccf-e2e --plugin plugin-example --commit HEAD --api 0.23.0 --agent 0.10.0 --root DIR
harness e2e run --root DIR --manifest scope.yaml --plugin ../plugin-example --policies ../plugin-example-policies --out OUT
```

It needs the stack of `harness env up ccf-e2e`, for the same plugin and with the same `--root`. It uses the engine of that stack, Docker or Apple's `container`: see [env.md](env.md#docker-or-apples-container). The stack stays up afterwards, so a second run starts at once. Each run begins with an empty database of the API and with the emulator's baseline. When one was interrupted while it renewed the database, the next one says so: run `harness env down`, and then `harness env up ccf-e2e` again.

## A plugin with a fixed address

Most plugins have a setting for the vendor's address, or should have one: `${EMU_URL}` in `e2e/plugin.yaml` fills it in. For one that has the address in its code there is `--mode forward`:

```
harness e2e run --mode forward --root DIR --manifest scope.yaml --plugin ../plugin-example --policies ../plugin-example-policies --out OUT
```

| `--mode` | A call to the address of the proxy | A call to a host of `harness.yaml`, on port 443 | A call to any other host |
|---|---|---|---|
| `endpoint`, the default | is judged | is an escape, `proxy-escape` | is an escape |
| `forward` | is judged | is judged | is an escape |

- The stack is the same for both modes, and needs no new `harness env up`: each round starts a proxy of its own, in the mode of the run. After the run the stack has one in the mode `endpoint` again.
- The plugin finds the proxy by the variable `HTTPS_PROXY` of the agent's container and trusts it by `SSL_CERT_FILE`, which Go's default transport honours. One with a transport of its own that takes no proxy from the environment does not come through: see [below](#what-the-plugin-can-reach).
- The agent gets the plugin and the policies from the registry, and talks to the API, past the proxy in both modes.
- `${EMU_URL}` and the other `EMU_` names have what they have in [`harness policy check --mode forward`](policy-check.md): `${EMU_URL}` stays the address of the proxy, and a credentials file for a signed JWT has the vendor's own token address.
- Leave the mode at `endpoint` for a plugin that has a setting. With `forward` nobody sees that one of its clients does not use it.

In the mode `endpoint` a `proxy-escape` to a host of `harness.yaml` has a `hint` that names this mode.

## What the plugin can reach

The agent's container, and so the plugin in it, is in a network without a way out to the internet, with both engines and in both modes. So a client that does not take the proxy never reaches the vendor, whatever its credentials are. It gets a time-out, or an address that is not there, and no report has the call, because it did not come to the proxy. When the agent's log tells of such an error for a host of `harness.yaml`, or no call at all came to the proxy, the `hint` of `agent-failed` says so and what the client has to do.

A plugin can also get over such an error, and end with 0. Then it is a failure `proxy-escape`, because what the plugin did not see is in no evidence. That goes by the errors of Go in the agent's log, with the host in them:

- An address that was looked up or dialed is certain: a client that has the proxy does neither for the vendor.
- A time-out of an `http.Client` (`Client.Timeout exceeded while awaiting headers`) can be a slow answer too. It counts only when the proxy had no exchange with that host that was slow, had an error, or was refused with 403, 429 or a status from 500 on.
- A plugin that logs nothing of the error, or not the error itself, cannot be seen, and neither can a call to a host that `harness.yaml` does not have. Only when no call at all came to the proxy does a note say so. So log every error of a call.

This is how the network is closed, and what stays open:

- With Docker the agent is in the network `ccf-harness-e2e_closed` alone, where it finds the proxy, the API and the registry. These three are in the other network of the stack too, which has a way out, since Docker publishes no port of a container without one.
- With Apple's `container` the whole stack is in one network that has no way out.
- What is not guaranteed: with Docker the name of the vendor can still be looked up outside, though nothing can connect to it. The plugin can reach the other containers in its network, past the proxy too, and this machine at the gateway of that network. A program that listens on all addresses of this machine can be asked by the plugin.
- The builds of the plugin and the policies run on this machine, and not in that network.

A stack that an older harness started has an open network. `harness e2e run` refuses it with exit code 3, and says to run `harness env down` and `harness env up ccf-e2e` again.

## The time of the evidence

The API refuses evidence whose start or end is ahead of its clock, and then the agent fails: a plugin has to stamp what it has done, and not what is to come. With Docker all containers have one clock. With Apple's `container` each has its own, so the harness stands between the agent and the API there:

- A time that the clock of the agent's container has reached is right. When the API refuses it, its clock is behind, and the same call goes out again until the API takes it, for 5 seconds at most. Nothing is slower when the clocks fit. When the API took something only later, the last line of `agent.log` says how many requests that were and the longest wait, and a note in the report says it too. It changes nothing for the result.
- A time that is ahead of the agent's own clock is the plugin's mistake. The refusal goes on at once, and `agent.log` says how far ahead it was. Only when the API's clock is ahead too does it take such a time. So a mistake of less than about a second can stay unseen with `container`, and a bigger one does not.
- When 5 seconds are not enough the run is not judged: exit code 3, with a line that says that the clocks are too far apart. That is never a finding against the plugin.

## What it reads

- The plan, `scope.yaml`, which has to be the one that the emulator of the stack was made for. The proxy judges by the `scope.json` of that emulator, so an operation, a field, a status or a pagination that differs is exit code 2, and the line says what the plan and the emulator have, and how to start the stack again. An order, the address of a page of the documentation and a licence change nothing and may differ. It has the operations, the subjects with their identity labels, and the checks with their violations and CWEs.
- `e2e/plugin.yaml` in the plugin's repo: one or more configurations of the plugin, each a run. `${EMU_URL}` and the other `EMU_` names are filled in with what is right under the agent and for the [mode](#a-plugin-with-a-fixed-address). One configuration at least is for all rounds. `rounds: first` is for a second way to sign in that costs too much time in every round. The first round mostly has the scenarios `pass`, so such a run does not show that a check can fail with this configuration: one that signs in and sees nothing passes too. A note names these checks. Leave out `rounds: first` to have the run in every round. `policyData` and `policyBehavior` go to the agent as they are, and a note says that they were set, because who installs the plugin has the defaults. `without` names the checks that a configuration cannot decide, such as one on a field that the token of an App may not read; another configuration has to decide them.
- `scenarios/<check>/pass.yaml` and `fail.yaml` in the policy repo of each check. Each has a `check` with the id, the outcome and the subject's identity labels. All of them have to be there and to apply on the baseline. The plugin gets the credential that may do everything, so a scenario with `auth` or `check.as` is refused: it is for [`harness policy check`](policy-check.md#a-credential-that-may-do-less).

A folder of `--policies` is taken for the repo that has its name. `--policies NAME=DIR` is for a folder with another one.

## What it does

1. It copies the repos and builds them: `goreleaser release --snapshot --clean` for the plugin, and for each policy repo `opa test`, `opa check --strict`, and `opa build` and `opa check` on what goes into its image. What comes out goes to the registry of the stack. A build gets no variable that looks like a credential.
2. It plans the rounds and writes them to `expectations.json`.
3. For each round it resets the emulator, applies the scenarios, starts a new proxy, and runs the agent once for each configuration. Then it waits for the evidence and the risks, `--wait` at the most.
4. It runs the first round once more, for the ids of the evidence.
5. It judges the six assertions and writes `e2e-report.json`.

The image of a policy repo has one folder, `policies/`, which is the one that an agent opens: the `.rego` files and the data files (`data.json`, `data.yaml`, `data.yml`) as they are in the repo. That is what `cmd/policy-bundle` of the shared workflows packs for a release, so the version of `opa` makes no difference. A repo without data files is a normal case, and a link to a policy or a data file is refused, because `opa` skips it without a word. A release that uploads what `opa build` writes is another matter: it has the data files outside of `policies/`, where an agent does not look, and from `opa` 1.23.0 on the policies too. The report has a note when a repo has data files, so that you look at how its release is made. Another `.json` or `.yaml` file under `policies/` is not in the image, since neither `opa` nor an agent reads it, and a note names it when there is one.

Files that git ignores are not built, since a release has none of them. Changes that are not committed are built, and `versions` in the report says so.

One run at a time has the stack: a second one ends with exit code 3 and names the first. A run that was killed does not keep the next one out, and an agent that it left is removed before the next one begins. `harness` holds `ROOT/emu/run.lock` for that, and there is nothing to remove. Each run gives its images a tag of its own.

## Rounds

The plugin sees one state of the vendor at a time, so scenarios that can hold together share a round. Scenarios are taken in the order of the plan, pass before fail, and each goes into the first round where it conflicts with nothing. Two scenarios conflict when one of these is so:

- They write the same field or object, or one writes in what the other writes, and the values differ.
- One removes an object that the other changes, or both remove the same one.
- Their checks have the same package and they are for the same subject, as the two outcomes of one check always are: a policy sends one piece of evidence for a subject.
- One has a fault on an operation that the other's check decides by, or both have a fault on one operation.
- They give the tokens different lives, or both name the same credential.

The planner sees only what scenarios write. Two that change different objects and still disturb each other, such as one more owner in a check that counts them, are not found: the failure then says that the evidence has another state, with `scenarioApplied: true`. Give one of them another subject.

## Checks that share a package

A policy sends one piece of evidence for a subject, with all of its violations. So for a scenario that expects `fail` one of the violations has to be one that the plan has for this check: another one says nothing of it, and gives `evidence-violation`. For `pass` the evidence has to be `satisfied`, so all rules of the package have to hold in that scenario.

One violation is enough, as for [`harness policy check`](policy-check.md). So a note names the violations of the plan that no evidence had, since nothing shows that the policy finds them, and another one counts those that the plan does not have.

## Pages

A plugin that asks for 100 items gets everything on the first page of a small state, and nobody sees that it never asks for the second. So during a run the emulator gives a list on several pages that would fit on one, three or more when it has three items, where the vendor may give fewer items than were asked for: with a `Link` header, with a cursor, and for the connections of GraphQL. A list of one item stays on one page, so some scenario or the baseline needs two objects in every list that has pages. An operation with pages that no run followed beyond the first is a failure, `page-not-followed`. A list that was begun and not read to its end is one too, `gate` with the reason `coverage`: of one operation, a list with another filter or of another organization is another list. Of an operation with several lists, a note names each that never had a next page in any run while another one had: `Query.organization: in no run had the list Team.members a next page`. It has the names of the parameters and never their values, so it counts lists that differ only in these.

A vendor with `pagination: page-param`, or whose parameter is an offset or the id of the last item, forbids that: a client may count pages by itself there, and take a short page for the last. The emulator gives such a list as it was asked for. The author of a scenario then has to put more objects in the state than the plugin asks for on a page, or set a smaller page in `config` of `e2e/plugin.yaml` when the plugin has a key for it. The same goes for an emulator that was built with an older kit, and a note says so.

A plugin that wants the first items only, such as the last ten events, and stops there on purpose needs [`stopsEarly`](scope.md#stop-before-the-end-of-a-list) in the plan, with the reason. Its lists then come as they are asked for and not on several pages, or the plugin would see a part of what it wants. Neither `page-not-followed` nor `gate` with `coverage` fails for that operation, and a note says that a list ended early, or that the key was not needed. A document of GraphQL with such an operation comes whole, also the lists of its other operations. The emulator does this when its kit does, so move the version of the harness in `emulator/go.mod` too.

Of an operation with `pagination: none` nobody checks pages: when the vendor has some all the same, a plugin that reads the first one passes.

## A scenario with a time

A policy can compare with the present time, for a deadline that is longer at a weekend for example. A scenario with `check.at` says at which time its outcome is wanted. The run then takes the bundle, the input and the policy data from the API that the evidence was made of, and has the policy evaluated again: first at the time of the evidence, which has to give what was sent, and then at `check.at`. That second outcome is the one that counts. Only the policy gets that time, and the plugin has the real one. It needs the program `harness-policy` beside `harness` or in `PATH`, and without it the exit code is 2. When the two evaluations at the time of the evidence differ, or the evidence came without its inputs, the run cannot be judged: exit code 3. The same goes for a policy that skipped something in the run when its `skip_reason` goes by the time: nobody knows what it would say of that at `check.at`. With such a policy it cannot be judged either when the plugin writes nothing at the level debug, because then nothing tells whether something was skipped: have it log a line there. And a policy that gives its evidence other labels at `check.at` (`labels-by-time`) cannot be judged, since `check.subject` is other evidence then: leave `check.at` out, or give the subject labels that stay. [`harness policy check`](policy-check.md) does the same without a stack.

The API makes risks from what was sent, so a risk is wanted for such a scenario only when the evidence itself is `not-satisfied`.

## The six assertions

| Assertion | What has to be there | Kinds of failure |
|---|---|---|
| `evidence` | For each scenario and each configuration that decides it, one record in one stream, with the package of the check and the labels of the subject: `satisfied` for pass, and `not-satisfied` with a violation of the check for fail. The emulator had what the scenario writes. No evidence of a policy of the plan is about a subject of another type. The agent ended with exit code 0 | `evidence-missing`, `evidence-duplicate`, `evidence-state`, `evidence-violation`, `evidence-other-subject`, `scenario-not-applied`, `agent-failed` |
| `subjects` | The template of each subject type with its identity labels, one component for each subject, and the evidence of each check belongs to it | `subject-template-missing`, `component-missing` |
| `risks` | An active risk template for each violation of a check, with the CWEs that the plan has for it, and a risk after each scenario whose evidence is `not-satisfied` as it should be | `risk-template-missing`, `risk-cwe`, `risk-missing` |
| `stream-ids` | The first round and its repeat gave evidence in the same streams | `stream-id-changed` |
| `proxy` | No call that the specification or the scope does not have, none that missed the endpoint, as far as the proxy or the [log of the agent](#what-the-plugin-can-reach) tells, every operation with `use: read` answered rightly in one of the runs, and each that has pages followed beyond the first | `proxy-verdict`, `proxy-escape`, `operation-not-exercised`, `page-not-followed`, `gate` |
| `issues` | Every operation, subject and check of the plan was seen | `item-not-seen` |

Evidence is that of the subject when the API says that it belongs to the subject's component, and to none with more identity labels: evidence of a repository has the label of its organization too, and is no evidence of the organization. `forOtherSubjects` in the facts counts what a check sent for others. Evidence of a check about a subject of another type is a failure of its own, `evidence-other-subject`, also when the right one is there: the plugin evaluates the policy on a subject that it is not for. Evidence for a subject of the right type that no scenario names, and evidence of a policy that is not in the plan, are notes.

No evidence is never a success, and neither is an assertion that had nothing to judge. Evidence that comes after `--wait` counts as missing. A policy that skips a subject sends nothing, so its check fails too.

The last line of the output counts the checks that passed, such as `failed: 3 of 4 checks passed, 1 failures`. A check has passed when both of its scenarios are right and no failure names it, whatever the assertion is. A failure that names none, such as `proxy-verdict`, fails the run all the same, also with all checks passed.

`gate` has a `reason`. `token` and `credential`: the last sign-in was refused, or the last call had no good credential. `errors`: the last answer of an operation had errors with the status 200. `coverage`: a list was not read to its end, so an answer said that there is a next page and no call asked for it.

`notes` in the report have what is no failure: what was not judged or not shown, as said above, the notes of the gate, each once, and a run of the agent that ended with 0 and has errors in its log. Read them also after a run that passed. `rounds` say under `without` which scenarios a configuration left out.

## The files under --out

| File | What it is |
|---|---|
| `e2e-report.json` | The result, see [its format](formats/e2e-report.md) |
| `expectations.json` | The plan of the rounds, see [its format](formats/expectations.md) |
| `rounds/<n>-<run>/`, and `-repeat` for the second time | The reports of the proxy for one run of the agent, and `agent.log` |
| `build/<repo>.log` | What the build tools said |

Credentials are taken out of the logs. `--out` cannot have the files of another run.

`facts` of a failure are what a cause can be worked out from. `scenarioApplied: false` says that the emulator did not have what the scenario writes. `operationVerdicts` has the worst verdict of each operation that the check decides by, or `not called`. When these are right and the state of the evidence is not, look at the plugin's input and at the policy.

`--keep` leaves the copies of the repos, what was built, the configurations of the agent, and the state of the emulator after the last round, with its lists on several pages until the next reset. The configurations have the emulator's credentials, and `harness env down` leaves that folder too: remove it yourself.

## Exit codes

| Code | When |
|---|---|
| 0 | Every assertion passed |
| 1 | One failed, or a repo does not build. After a build that failed `phase` is `build` and every assertion is `not-run` |
| 2 | A wrong flag, a file that is missing or invalid, a plan that is not the one of the stack's emulator, or a scenario that does not apply |
| 3 | The stack is not up, or the one that is up is from another root, another run has it, or it, a tool or the network failed. There is no report then |
