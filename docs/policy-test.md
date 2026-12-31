# harness policy test

For somebody who writes policies: checks that every policy of a repo has its scenarios, builds the plugin, its emulator and the agent, and runs [`harness policy check`](policy-check.md) on all of them. One command does the same on a laptop and in CI, and nobody has to know which programs are behind it.

```
harness init scenarios --repo . --plugin ../plugin-example my_policy
harness policy test --repo . --plugin ../plugin-example my_policy
```

Without a name both take all policies of the repo. A name is the policy's file, with or without its folder and its ending. Every flag is in [commands.md](commands.md#harness-policy-test).

## Add a policy

1. Write `policies/my_policy.rego`, and its tests for `opa test`. Every violation has an id: `violation[{"id": "mfa_not_enforced"}] if { ... }`.
2. `make scenarios POLICY=my_policy` writes three files into `scenarios/my_policy/`, and adds the policy to `scenarios/checks.json`. In a repo without [that target](#set-up-a-policy-repo) it is `harness init scenarios`.

   | File | The state of the vendor in it |
   |---|---|
   | `pass.yaml` | One that the policy passes on. Mostly that is the plugin's baseline as it is. For a policy that never passes, such as one that finds every open alert and skips the others, it is a state that it skips, with `outcome: skip` |
   | `fail.yaml` | One with what the policy has to find |
   | `unreadable.yaml` | The data of the policy cannot be read: a call fails, or the credential may not see it. The policy may then not pass, because "there are no teams" is another thing than "the teams could not be read" |

3. Write what each `FILL_IN` in them asks for. The comments say which objects the baseline has, and which calls the plugin makes. [scenarios.md](scenarios.md) has the whole format.
4. `make check POLICY=my_policy` runs it. When something is not as expected the last lines say what to do, and at `--log-level debug` where the input is that the policy got.

There can be more files in the folder, such as one for each kind of violation, or one with a time for a [deadline](policy-check.md#the-time-of-a-check). When the ids of the violations change, `make scenarios` brings `checks.json` up to date. It changes no scenario that is there, and no risk template: the ids in `violation_ids` are changed by hand.

A second repo is needed only when the policy reads something that the plugin does not collect yet. The plugin and its emulator get that first.

### When the data cannot be read

`check.outcome` in `unreadable.yaml` says what is right. `pass` is refused.

| `outcome` | When |
|---|---|
| `skip` | The plugin gives the policy its other data, and the `skip_reason` of the policy holds. Mostly this is what you want |
| `not-sent` | The plugin sends nothing of the policy after this failure |
| `fail` | The policy is meant to fail when nobody knows |

Add `agent: fails` when the plugin ends with an error, as it should when it could not read something. [Data that nobody could read](policy-check.md#data-that-nobody-could-read) has more about all of them.

A vendor can refuse a call with 401, 403 or 404, and a plugin that is right about one of them can take another for an empty answer. So `harness policy test` runs `unreadable.yaml` again with each of the three that the operation under `faults` can fail with, and that the file does not have. A `code` of the fault is not kept then: each status comes with its usual one. Nothing has to be written for that. The policy may then skip, fail or be left out, and the plugin may end with an error or not, whatever the file says. Only that the policy passes is wrong. A plugin that crashes is not judged, as in every scenario. This is done when the file itself is as expected, for faults with a status. It is not done for a scenario that keeps something from the credential under `auth`.

When one of the statuses does mean that all is well, such as a 404 for a feature that is off, write that down: a scenario of its own in the same folder, such as `pass-404.yaml`, with the same `op`, that status and `outcome: pass`. The status is then not tried again.

## What it finds before it runs anything

Each of these ends the command with exit code 1. In a workflow of GitHub they stand at the file in the pull request.

- A policy without one of the three scenarios, or with one in which `FILL_IN` is left.
- A policy that is not in `checks.json`, or that has other violations there than in its source. A file that was written [from the plan](policy-check.md#without-the-plan) is believed.
- A policy whose violations have no id, and one without any violation.
- A violation that no risk template of the policy names in `violation_ids`, since CCF would make no risk of it. A policy with a template without `violation_ids` is let through, because CCF takes that one for every violation, and so is one without templates.
- A scenario that does not apply on the emulator's baseline, or that has another check or outcome than its place says.
- A check in `checks.json` and a folder in `scenarios/` that no policy has.

A policy is a file with a package below `compliance_framework`, since the agent evaluates all of these. Helpers belong outside, such as in `ccf_libs`.

## Set up a policy repo

This is done once for each repo.

- `scenarios/checks.json` has the plugin's name and the labels of its subjects: see [Without the plan](policy-check.md#without-the-plan). When you write it by hand, begin with one check, and `harness init scenarios` adds the others.
- `scenarios/plugin.yaml` says which version of the plugin the policies are tested with, a release or a full commit. It is pinned, so that a pull request with a policy does not fail for a change of the plugin that has nothing to do with it. What a new version changes for the policies is then seen in the pull request that raises it. The fields are in [formats/policy-plugin.md](formats/policy-plugin.md).

  ```yaml
  apiVersion: harness.ccf.dev/v1alpha1
  kind: PolicyPlugin
  version: v1.2.0
  ```

- The `Makefile` gets the plugin at that version, and `.gitignore` has `/.plugin/`. The harness is the one of the plugin's emulator, so the version of the plugin decides all others too:

  ```make
  PLUGIN_REPO    := https://github.com/OWNER/plugin-example
  PLUGIN_VERSION := $(shell sed -n 's/^version: *//p' scenarios/plugin.yaml)
  PLUGIN         := .plugin/$(PLUGIN_VERSION)
  HARNESS         = go -C $(PLUGIN)/emulator tool harness
  FOR             = --repo $(CURDIR) --plugin $(abspath $(PLUGIN))

  .plugin/%:
  	rm -rf $@.new && git init -q $@.new
  	git -C $@.new fetch -q --depth 1 $(PLUGIN_REPO) $*
  	git -C $@.new -c advice.detachedHead=false checkout -q FETCH_HEAD && mv $@.new $@

  .PHONY: scenarios check
  scenarios: $(PLUGIN) ## Write the scenarios that a policy lacks (POLICY=name)
  	$(HARNESS) init scenarios $(FOR) $(if $(SUBJECT),--subject $(SUBJECT)) $(POLICY)
  check: $(PLUGIN) ## Test the policies with their plugin (POLICY=name)
  	$(HARNESS) policy test $(FOR) --log-level debug $(POLICY)
  ```

  With these two targets the messages of the harness name them, and not its own commands. `make check PLUGIN=../plugin-example` takes a checkout of yours.

A plugin with several policy repos has all of this in each. When they need different configurations, name the one of the repo in `run` of `scenarios/plugin.yaml`. Without it each check goes to the first run of the plugin's `e2e/plugin.yaml` that can decide it. A scenario runs once, with one way to sign in. Whether the others work is for the [tests of the plugin](plugin-tests.md).

**What the policies need in the plugin's configuration,** such as the limits that a plugin passes on into their input, is under `config` in `scenarios/plugin.yaml`, so that a new policy needs no pull request in the plugin's repo:

```yaml
version: v1.2.0
config:
  policy_input: '{"min_zones": 2}'
```

A key there takes the place of the whole value that the run has. The keys in which the run has the emulator's address or a credential cannot be changed. What a policy reads as `data.<key>` needs nothing here: it has its default in a `data.json` of the policies. `harness e2e run` does not read this file, and takes `e2e/plugin.yaml` as it is.

**In the plugin's own CI** the same command takes the checkout of the pull request for `--plugin`, and the default branch of the policy repo for `--repo`. A change of the plugin that takes a policy its input is then found there.

**A change that both repos need,** such as when the plugin sends nothing where it sent null: open the plugin's pull request, and name its commit in `scenarios/plugin.yaml` of the policies' pull request. Merge the policies first and then the plugin, and name the plugin's release when there is one.

## What it builds

The plugin and its emulator are built each time, from the checkout. When the emulator needs more beside it, such as a host for downloads, `emulator` in `e2e/plugin.yaml` names the folder of the program that starts both. The agent, at the version of its library in the plugin's `go.mod`, and [`harness-policy`](policy-check.md#how-it-works), when it is not beside `harness` or in `PATH`, are built once for each version and kept in the cache folder of the user. All it needs is Go, and the network for what Go downloads. `--agent` takes a program that is there already.

The reports go to `--out`, as [`harness policy check`](policy-check.md#the-report) writes them, with a folder for each run of `e2e/plugin.yaml` when there are several. Without the flag they are in a temporary folder, which is kept when something fails.

| Exit code | Meaning |
|---|---|
| 0 | Every policy has its scenarios, and each is as expected |
| 1 | Something is missing, or a scenario is not as expected |
| 2 | Usage, a file that is missing or invalid, or a program that does not build |
| 3 | A scenario was not judged, or the emulator did not answer |
