# harness policy check

Runs a plugin as it ships, with the real CCF agent, against the emulator, and says what the policies make of each scenario: the outcome that the scenario expects, another one, or no evidence and why. A scenario can also expect that a policy skips, or that the plugin sends nothing, for data that nobody could read. The plugin gets the address of the emulator in the place of the vendor's, and the evidence goes to `harness` and not to a CCF API. It runs on this machine as any program does, so a client that ignores both that address and the proxy still gets out: see [What the plugin can reach](#what-the-plugin-can-reach). Nothing is added to the agent or to the plugin for it.

To test the policies of a repo with their plugin, begin with [`harness policy test`](policy-test.md): it builds and starts everything that this command needs, and calls it.

```
harness policy check --contract emulator --upstream http://127.0.0.1:18090 --creds creds.json --manifest scope.yaml \
  --agent bin/agent --plugin dist/plugin --policies ../my-policies/policies --config e2e/plugin.yaml --out DIR scenarios/*.yaml
```

## What do my policies make of it?

This example runs in a clone of this repo, on a Mac or on Linux, with Go and nothing else. Its plugin reads two organizations from [the reference emulator](../internal/refemu), and its policy wants the settings of each reviewed in the last five days, or six on a Saturday. All of it is in [examples/policy-check](../examples/policy-check).

Build the programs. The agent comes from its public source; a release of the agent for your system does as well.

```sh
mkdir -p bin out
go build -o bin/ ./cmd/harness
go build -C policycheck -o ../bin/ ./harness-policy
go build -o bin/refemu ./internal/refemu/cmd
go build -C examples/policy-check/plugin -o ../../../bin/plugin-example .
GOBIN="$PWD/bin" go install github.com/compliance-framework/agent@v0.10.0
```

A scenario says what is different in the emulator, and what the check has to find. This is `examples/policy-check/scenarios/saturday-in-time.yaml`:

```yaml
apiVersion: harness.ccf.dev/v1alpha1
kind: Scenario
metadata: { name: saturday-in-time, description: "Six days to the second, on a Saturday" }
extends: baseline
check:
  id: org_settings_reviewed
  outcome: pass
  subject: { organization: example-org }
  at: "2026-01-17T09:00:00Z"                 # the time for the policy; the plugin has the real one
state:
  organization:
    - { key: example-org, merge: { updated_at: "2026-01-11T09:00:00Z" } }
```

Start the emulator, and check the five scenarios:

```sh
bin/refemu --listen 127.0.0.1:18090 --creds-out out/creds.json &

bin/harness policy check --contract internal/refemu --upstream http://127.0.0.1:18090 --creds out/creds.json \
  --manifest examples/policy-check/scope.yaml --agent bin/agent --plugin bin/plugin-example \
  --policies examples/policy-check/policies --config examples/policy-check/plugin/e2e/plugin.yaml \
  --out out/policy-check examples/policy-check/scenarios/*.yaml

kill %1
```

```
harness: the agent is v0.10.0, the plugin has the agent's library v0.10.0, and the policies are evaluated again with v0.23.0 of the module api
harness: examples/policy-check/scenarios/friday-in-time.yaml: org_settings_reviewed is satisfied at Fri 2026-01-16T09:00:00Z, as expected
harness: examples/policy-check/scenarios/friday-late.yaml: org_settings_reviewed is not-satisfied (review_overdue) at Fri 2026-01-16T09:00:01Z, as expected
harness: examples/policy-check/scenarios/other-org-forbidden.yaml: org_settings_reviewed is not-sent, as expected: the policy was evaluated, and never for this subject. It was for [value]
harness: examples/policy-check/scenarios/other-org-forbidden.yaml: note: nothing came of any policy for this subject, and a wrong name in check.subject would look the same
harness: examples/policy-check/scenarios/saturday-in-time.yaml: org_settings_reviewed is satisfied at Sat 2026-01-17T09:00:00Z, as expected
harness: examples/policy-check/scenarios/saturday-late.yaml: org_settings_reviewed is not-satisfied (review_overdue) at Sat 2026-01-17T09:00:01Z, as expected
harness: 5 of 5 scenarios as expected; the report is out/policy-check/policy-report.json
```

Change `pass` to `fail` in one of them, take another folder for `--out`, and the check ends with exit code 1 and says what the policy found.

## With a plugin of your own

- **The plugin** has to be a build for the system that you are on. The program in a release's image is for Linux.
- **The policies** are a folder, or the `bundle.tar.gz` of a release. Give `--policies` once for each. A folder says nothing about the release that is built from it, so check the `bundle.tar.gz` too before you release. Of that file only the folder `policies/` is used, as an agent does with a release that it downloads. Most policies have no `data.json`, and need none. When yours have one, `opa build` puts its values beside that folder: the check says so, and evaluates without them, as in production. A bundle without the folder ends the check with exit code 2, because no agent can load it: OPA from 1.23.0 on builds it so with `opa build -b policies`, and `opa build policies` keeps the folder.
- **The configuration** is a run of the plugin's `e2e/plugin.yaml`; `--run` names another than the first. Its `config` is what the agent gives the plugin, with `${EMU_URL}` and `${EMU_TOKEN}` where the address and the credential belong. `policyData` and `policyBehavior` are the agent's `policy_data` and `policy_behavior`.
- **--manifest** is the plan of the plugin. In a CI that cannot read it, give `--checks` in its place: see [Without the plan](#without-the-plan).
- **check.id** is the id of a check in the plan. The package of its policy is `compliance_framework.<id>`, or what `package` says there.
- **check.outcome** is `pass` or `fail`, or for data that could not be read `skip` or `not-sent`. With `fail` at least one of the violations has to be one that the plan has for the check under `violations`. [Data that nobody could read](#data-that-nobody-could-read) has the other two.
- **check.agent** is `fails` when the plugin has to end with an error. Without it a run that ends so is not judged.
- **check.subject** has labels of the evidence, and as many as tell the subject from the others. The evidence can have more, but not all identity labels of a subject type of the plan that has more of them: evidence of a repository has the label of its organization too, and is not about the organization. At least one is needed. A note says when an identity label of the plan's subject is not among them.
- **check.as** is the name of a credential under `auth` of the scenario. The plugin gets it in the place of the one that may do everything: see [A credential that may do less](#a-credential-that-may-do-less).
- **--coverage read** fails the check when an operation that the plan reads was exercised by none of the scenarios.

For a plugin that has the vendor's address in its code there is `--mode forward`. The vendor's own hosts are then answered by the emulator, over the proxy that the agent and the plugin have in `HTTPS_PROXY`, and `${EMU_URL}` stays the address of the proxy. [proxy.md](proxy.md) says what the plugin has to trust for it. Leave the mode at `endpoint` for a plugin that has a setting.

A plugin that can only be reached through a program of yours, such as a translator, works too: `--agent` takes any program, and starts it as `FILE agent --config FILE`. A script can start the other program first and then the agent.

`harness` waits for the agent as long as it runs, so end it yourself when it hangs. When it has ended and a call of it, or of something that it started, is still open, `harness` waits 100 seconds more, and then the scenario is not judged.

Before each scenario the emulator goes back to its baseline. So do not share a running emulator with somebody else's tests.

## What the plugin can reach

The agent and the plugin run on this machine, with its network. Nothing closes that, so whether a call stays here is up to the plugin:

- A client that takes its address from the configuration, or its proxy from `HTTPS_PROXY`, comes to `harness`. A call of it to any other host is refused, and fails the run.
- A client that does neither, such as one with a fixed address and a transport of its own that takes no proxy, reaches the vendor. No report has the call. The credential that the plugin got from `harness` is made up, so the vendor refuses it, but the call was made.
- `--coverage read` tells when the calls of an operation never came to `harness`.

When no call may get out, use [`harness e2e run`](e2e.md#what-the-plugin-can-reach): there the plugin is in a network without a way out to the internet. Or run `harness policy check` itself on a machine or in a container that has none.

## Without the plan

The plan often stands in a private repo, and the CI of the plugin and of its policies cannot read it. A policy repo then has a small file of its own, `scenarios/checks.json`: which policies it has, and by which labels the plugin tells its subjects apart. Give it to `--checks` in the place of `--manifest`. The calls of the plugin are then judged by the `scope.json` in the folder of `--contract`, and `--coverage` goes by that too. When that is what the plan gives, the report is the same as with the plan. The fields are in [formats/policy-checks.md](formats/policy-checks.md).

**When there is a plan,** have the file written from it, and check it where the plan can be read. It has no title, reason, note, risk or parameter of the plan.

```
harness scope project --manifest scope.yaml --commit SHA --policies plugin-example-policies --out scenarios/checks.json
harness scope check   --manifest scope.yaml --policies plugin-example-policies --checks scenarios/checks.json
```

**When there is none,** write it by hand, without `manifest`. This is `examples/policy-check/scenarios/checks.json`, and the example above gives the same with it:

```json
{
  "apiVersion": "harness.ccf.dev/v1alpha1",
  "kind": "PolicyChecks",
  "plugin": "plugin-example",
  "repo": "plugin-example-policies",
  "subjects": [
    { "type": "organization", "identityLabels": ["organization"], "labels": ["type"] }
  ],
  "checks": [
    { "id": "org_settings_reviewed", "package": "compliance_framework.org_settings_reviewed", "subject": "organization", "violations": ["review_overdue"] }
  ]
}
```

- **plugin** is the name of the plugin's repo, and **repo** that of the policies.
- **subjects** has every subject type that the plugin registers, also one that none of your policies is for. Look for the `SubjectTemplate`s in the plugin's `Init`: `identityLabels` are the `IdentityLabelKeys` of a template. `type` is a name of your choice.
- **labels** of a type are the other labels that the plugin gives its evidence, when they are the same for every subject, such as `provider`. Look for the labels that the plugin gives to `NewPolicyProcessor`, and for `labels` in the policies. The agent's own begin with `_` and need no entry.
- **checks** has one entry for each policy. `id` is what `check.id` of your scenarios says: take the name of the policy's file without `.rego`. `package` is the first line of the policy. `subject` is the type that the policy is for.
- **violations** are the `id`s that the policy gives its violations. When a policy gives none, add them there before you write the file. Without one of them no scenario with `fail` can be as expected.

A mistake in the form is refused with exit code 2, and with the file, the place and the reason. A file without `manifest` is also held against each scenario and each run, because nobody has checked it against a plan. A label in `check.subject` that is neither in `identityLabels` nor in `labels` of the check's type is refused with exit code 2: with the wrong `subject` for a check, evidence that lost the name of its repository would pass `not-sent`. A scenario is not judged, with the reason `other-subject-types`, when the plugin registers other subject types than the file has, or when evidence for the subject has a label that neither `check.subject` nor `labels` names. Without this, evidence of a repository would count for its organization when the type repository is missing.

A file with `manifest` is believed as the plan is, until evidence for the subject has all identity labels of a type that the plugin registers and the file lacks. A plugin that registers no such type tells nobody, so have the file written anew when the plan changes, and run `harness scope check`.

## Data that nobody could read

A call of the plugin can fail, for a permission that is missing or a failure of the vendor. Then no policy may say `satisfied` or `not-satisfied` of what was not read: "there are no teams" is another thing than "the teams could not be read". Give such a call a [fault](scenarios.md#faults), and say what is right then. This is `examples/policy-check/scenarios/other-org-forbidden.yaml`:

```yaml
check:
  id: org_settings_reviewed
  outcome: not-sent                          # nobody could read it, so the plugin has nothing to say of it
  agent: fails                               # and it says so with an error
  subject: { organization: other-org }
faults:
  - { kind: status, op: orgs/get, status: 403, where: { org: other-org } }
```

| `check.outcome` | What is right | What is wrong |
|---|---|---|
| `skip` | The plugin gave the policy an input, and the `skip_reason` of the policy held for it | An outcome of the policy, and a plugin that did not ask the policy |
| `not-sent` | The plugin sent nothing of the policy for this subject: it did not evaluate it, or left the evidence out | An outcome of the policy, and a policy that skipped |

A policy that skipped and one that was never asked are two answers, so neither stands for the other. `reason` in the report says which one it was, also when it is as expected.

- When nobody knows which of the two it was, the scenario is not judged, with the reason `skipped-or-never-for-subject`. The agent sends nothing for a policy that skips, and its log tells of a skip without the subject. So for `skip` and `not-sent` the harness gives the agent a copy of each bundle with one more policy, `compliance_framework.harness_witness`, which never skips: its evidence has the input and the labels of the subject. It counts for nothing else, and at `--log-level debug` it is in `evidence.json`. When nothing came of that one either, the log has to say whether the policy skipped, and it does so only when the plugin logs at debug, with a line of its own there.
- With `skip`, `not-sent` and `agent: fails` the plugin has to come to what the scenario has. When one of its faults hit no call, or when it has none and the plugin called no operation that the plan reads, the scenario is not judged, with the reason `scenario-not-reached`: a plugin with a bug of its own gives the same there, and so does one that does nothing.
- A plugin that meets the fault and then fails for another reason cannot be told from one that is right. Its error is in `agent.log` at `--log-level debug`. Of a scenario without a fault, the harness knows that the plugin read something, and not that it read what `state` changes.
- With `not-sent` a wrong name in `check.subject` gives the same as the right one, and so does a plugin that sends the evidence under another name. A note says when no evidence of any policy came for the subject, and at `--log-level debug` the line names some of those that the policy had evidence for. Evidence of the policy whose identity labels are empty or missing can be that of the subject, so then the scenario is not judged, with the reason `other-labels`. For a check on a repository that goes for evidence with an organization and an empty `repository`. Without the label `repository` it is that of the organization, as from a policy that is evaluated for both. When there are two inputs under these same labels, one of them is of something else that lost its name, and the scenario is not judged. With one, a note says that nobody can tell the two apart.
- `check.at` goes with `skip`, and is judged as with the other outcomes. It does not go with `not-sent`, because the plugin does not have that time.

**The plugin ends with an error.** A plugin can go on after a call that failed, send what it has, and give the error at the end. With `agent: fails` such a run is judged by the evidence that came, as any other, and a run that ends without an error is a failed scenario (`agent-ended-well`). Without the key the run is not judged, and the line says how much evidence had been sent and what it said of the subject. Only an error that the plugin itself gives counts. These are not judged with the key either, with the reason `agent-failed`:

- The plugin crashed or was killed, or the agent failed by itself.
- The harness refused a call of the agent, or a call was still open long after the agent ended.
- The plugin gave the error before it called the vendor's API and sent nothing, as with a wrong configuration.

A vendor's API of GraphQL refuses with the status 200 and errors in the answer. When that is the last answer of an operation, and no fault of the scenario made it, the gate on the calls fails with the rule `errors`: a client that looks at the status alone goes on with nothing. With `agent: fails`, and a plugin that did end with an error, it does not count, and a note has it. Whether the error was about this refusal nobody can tell: a plugin that swallows the refusal, and then ends with an error over something else, gives the same. Its error is in `agent.log` at `--log-level debug`. For a plugin that ends well, and in a scenario without the key, it counts as ever.

[`harness e2e run`](e2e.md) has `pass` and `fail` only, and refuses the others and `check.agent`.

## A credential that may do less

A plugin often gets a token that may not read everything. The scenario has such a credential under `auth`, with a name and with what it may do, and `as` under `check` says that the plugin signs in with it:

```yaml
check:
  id: org_settings_reviewed
  outcome: not-sent
  agent: fails
  as: limited                                # the name under auth
  subject: { organization: example-org }
auth:
  - { token: limited, permissions: { administration: none } }
```

What is not under `permissions` is allowed. The names there are those that the handlers of the emulator ask for.

`e2e/plugin.yaml` stays as it is, and one run has scenarios with and without the key. For this scenario `${EMU_TOKEN}` has the value of `limited`, and so does each other place that the plugin can take a credential from: a key, the password or the key that stands in its place, and the secret of a client that gets its token with it. The key of a GitHub App and that of a client that signs a JWT stay as they are, and those may do everything.

- A name that neither the scenario nor the baseline has under `auth` ends the check with exit code 2, before anything runs. `harness scenario check` refuses it too.
- **When no call had the credential, the scenario is not judged,** with the reason `actor-not-used`. That is so without `as`, because the plugin then signed in with the credential that may do everything, and the line says what to write. It is also so with `as`, when the run of `--config` signs in as an App, for example.
- **Every call has to have it.** When `as` is there and a call signed in with a credential that may do everything, the scenario is not judged, with the reason `other-credential`, and the line names the operation. A plugin with a token for one API and an App for another gives this.
- **With `agent: fails` something has to be refused to it.** The emulator has to answer a call with this credential with the status 401 or 403, or with an error of GraphQL, and not for a fault. Otherwise the plugin can have ended with a bug of its own, and the scenario is not judged, with the reason `scenario-not-reached`. Nobody lists the areas that the handlers of an emulator ask for, so a name under `permissions` that is written wrong shows only so. A 404 does not count, because it is also the answer for what is not there. For a vendor that hides with a 404 what a credential may not see, write a [fault](scenarios.md#faults) with that status in the place of `auth`.
- Without `agent: fails` the scenario is judged also when nothing was refused, because a vendor can leave a field out instead, as GitHub does with some. A note then has the areas under `permissions`.
- Every credential under `auth` stands beside the one that may do everything, and none takes rights from that one. So a scenario with `auth` is always about another credential. One that the baseline has under `auth` need not be used.

[`harness e2e run`](e2e.md) gives the plugin the credential that may do everything, and refuses a scenario with `auth` or `check.as`.

## How it works

For each scenario `harness` loads the state, starts a proxy as [`harness run`](run.md) does, and runs the agent once. In the place of the CCF API it has a receiver on this machine, which takes the evidence, and with it the bundle, the input and the policy data that the policy was evaluated with.

`harness-policy` then evaluates the same bundle on the same input again, with the evaluator that the CCF API uses to play an evaluation back. It does so for all evidence of the run at the time when it was made, and the outcome has to be the one that was sent. When it is not, nothing is said about the scenario, and the exit code is 3: another version of the evaluator in the plugin, or a plugin that changes its evidence, would make every other answer worthless.

### What it cannot see

- **An evaluation that left no trace.** When a plugin leaves out one piece of evidence, that of another policy in the same bundle tells of it, and the scenario is not judged. When it leaves out all that a bundle gave for an input, nothing tells of it.
- **Whose input was skipped.** For a policy that skips, an agent sends nothing. The log says that it skipped something, and not for whom. A policy that skips by its input alone, such as an archived repository, skips it at every time, so nothing is missing. When its `skip_reason` goes by the time as well, also through another rule or a function, it could have an outcome for that input at the time of `check.at`. The scenario is then not judged, with the reason `skip-by-time`. The log has such lines only when the plugin logs at debug. When it has not one line of the plugin at that level, a scenario with `check.at` is not judged for such a policy.
- **A plugin that answers FAILURE without an error.** The agent takes that for a success and says nothing, so `harness` cannot know it either. An error of a policy that the plugin only logs is seen, and nothing is judged then.
- **A name that a policy puts together.** Calls that cannot be repeated here are found in the source, such as `json.match_schema` with a `$ref` to another document.
- **A plugin with a zone of its own.** `harness-policy` gets the `TZ` of the agent. A plugin that sets another zone in its own program has another `Local`.

`harness-policy` is a program of its own, so that neither `harness` nor your emulator needs the policy engine. `harness` takes the one beside itself, and otherwise the one in `PATH`. Both have to be of one release, or built from one commit. A `harness` of a release refuses another one, also one that does not say what it is. Builds of two commits run, with a note.

## The time of a check

`check.at` is the time that the policy is evaluated at. With it a deadline can be tried on any day: the last second before it and the first one after it, on a Friday and on a Saturday.

- Only the policy has this time. The agent, the plugin and the emulator have the real one, so what a plugin works out from its own clock, such as an age in days, is as of today.
- What the policy says today is in the report as `sent`, and does not count for the outcome.
- Without `check.at` what was sent counts, so the scenario holds on any day only when its policy has no deadline.
- It is from 1677-09-21T00:12:44Z to 2262-04-11T23:47:16Z, because a policy counts in nanoseconds.
- A check of certificates with `crypto.x509.parse_and_verify_certificates` looks at the real clock, so a policy with one is not judged with `check.at`. With `crypto.x509.parse_and_verify_certificates_with_options` and `CurrentTime: time.now_ns()` in the call it is.
- A policy can take the zone `Local`, which is that of the machine. `harness-policy` has the same one as the agent: that of `TZ`, or of the machine when `TZ` is not set. A note says which one it was, because the outcome can be another one in production. Better name the zone, as in `time.weekday([time.now_ns(), "Europe/Berlin"])`; without a name it is UTC.
- It needs the input. A plugin sends it when it is built with version 0.8.0 of the agent's library or later. With an older one a scenario with `check.at` is not judged, and one without it is judged by the evidence alone, with a note.

## The report

`policy-report.json` in the folder of `--out` has a result for each scenario, and a folder with [the reports of its run](files.md#the-reports-of-a-run) for each. Its fields are in [formats/policy-report.md](formats/policy-report.md).

| `result` | Meaning |
|---|---|
| `as-expected` | The run gives what `check` says. `reason` is there for the outcomes `skip` and `not-sent` |
| `other-outcome` | The policy gives another one, or fails for another reason than the check's own (`other-violation`), or the agent did not fail and `check.agent` says so (`agent-ended-well`) |
| `no-evidence` | There is no evidence for the subject, and the scenario expects some, or none for another reason. `reason` says why |
| `not-judged` | Nobody can tell. `reason` says why |

`reasons` of the whole report, and the last line in the terminal, tell when the gate on the calls or the coverage failed the run. Then the exit code is not 0 although every scenario can be as expected. Each reason of the gate begins with the file of its scenario.

`notes` has what else is good to know about an outcome. The terminal has the same notes.

| `reason` | What to do |
|---|---|
| `other-violation` | The scenario expects `fail`, and the policy fails with none of the violations that the plan has for the check. Look at what `violations` has: the state of the scenario broke something else, or the plan lacks an id |
| `agent-ended-well` | The scenario has `agent: fails`, and the agent ended without an error. Take the key away when the plugin is right to end so |
| `skipped` | The policy has a `skip_reason` for this subject |
| `skipped-or-never-for-subject` | The agent's log says that the policy skipped a subject, and nothing says which: look at `check.subject`, or give the check together with a policy that does not skip, as the harness does by itself for the outcomes `skip` and `not-sent`. With these the result is `not-judged`, also when the plugin writes nothing at debug, where the log would say it |
| `outside-compliance-framework` | The policy is in the bundle, in a package that no agent evaluates: it has to be below `compliance_framework` |
| `no-such-package` | No bundle has the package of the check |
| `never-for-subject` | The policy was evaluated for others only. The line names some of them at `--log-level debug` |
| `nothing-evaluated` | No evidence of any policy came, and the log tells of none that was skipped. The plugin found nothing to report on, or it left the evidence out |
| `not-sent` | The policy has an outcome for an input of the subject, and the plugin sent none. The result is `not-judged` when other evidence for the subject came |
| `other-labels` | Evidence of this policy came under the labels of another subject than that of another policy in the same bundle, or, for `not-sent`, without an identity label, so nobody knows whose it is |
| `other-subject-types` | The plugin tells its subjects apart by other labels than the plan or the file of `--checks` says, so nobody knows whose evidence it is. The line says which. Correct `subjects`, as [Without the plan](#without-the-plan) has it |
| `evaluation-differs` | The outcome that was sent is not that of the same evaluation here |
| `no-inputs` | `check.at` needs an input, and the plugin sends none |
| `sandbox` | The policy calls something that cannot be repeated here: it reaches outside, such as `http.send`, looks at the real clock, or gives something else each time. The line names the call. A call that reaches outside stops its whole bundle, and any other one only the policies that come to it. A file `*_test.rego` counts when a policy uses a rule of it, as an agent loads it too |
| `skip-by-time` | The policy skipped an input of which nothing was sent, or nobody knows whether it did, and at the time of `check.at` it could have an outcome for it. The line says which of the two. Leave `check.at` out, give the check together with a policy that does not skip, or have the plugin log at debug, with a line of its own there |
| `labels-by-time` | The policy gives its evidence `labels` that are others at the time of `check.at`, so `check.subject` is other evidence then. Leave `check.at` out, or name in `check.subject` only labels that stay |
| `evaluation-failed` | The policy could not be evaluated, by the plugin or here, or the evidence cannot be used. `agent.log` at `--log-level debug` says more |
| `several-outcomes` | More than one piece of evidence has these labels, with different outcomes: add labels to `check.subject` |
| `agent-failed` | The agent or the plugin ended with an error, or a call was still open long after. When the scenario is about an error of the plugin, it needs [`agent: fails`](#data-that-nobody-could-read). With `--log-level debug` its log is `agent.log` in the scenario's folder |
| `calls-not-judged` | The proxy could not judge what the plugin called |
| `actor-not-used` | The scenario has a credential under `auth`, or names one with `as`, and no call had it. Write `as` under `check` with its name. When it is there, take a run of `--config` that signs in with a token, a key, a password or a client's secret |
| `other-credential` | `as` names a credential, and the plugin called the operations that the line names with one that may do everything. Take a run of `--config` with one way to sign in |
| `scenario-not-reached` | The scenario has `skip`, `not-sent` or `agent: fails`, and the plugin did not come to what it has: a fault hit no call, which a note names, or the plugin read nothing, or nothing was refused to the [credential](#a-credential-that-may-do-less) of a plugin that has to fail. Look at `op` and `where` of the fault, and at the plugin's log. An emulator of an older kit does not say which faults hit: build it with the version of the harness |

| Exit code | Meaning |
|---|---|
| 0 | Every scenario is as expected, and no call broke the specification |
| 1 | One is not, or has no evidence; or the calls failed the gate or the coverage |
| 2 | Usage, a file that is missing or invalid, a `check.as` that names no credential, a scenario without `check` or with one that the plan or the file of `--checks` does not have, or no `harness-policy` of this version |
| 3 | One was not judged, or the emulator was unreachable |

At `--log-level debug` a scenario's folder also has the agent's log, the evidence, and the inputs of the policies. They have values in them, so they are readable for you only, and not for sharing. Credentials are masked. At the other levels none of it is written down.

The id of a violation can hold a value too, as with `sprintf("late_%s", [input.name])`. Only an id that the plan has for the check, or that stands as a text in the source of the policies, is written as it is. For another one the report has "an id that is not a fixed name", and the terminal shows it at `--log-level debug` only. The outcome does not depend on it.
