# Scenarios, and harness scenario check

What an emulator holds, and how it fails. The fields are in [formats/scenario.md](formats/scenario.md).

```
harness scenario check --contract emulator scenarios/*/*.yaml
```

A scenario is a state of the vendor's product, in the objects of its API. The emulator starts with `scenarios/baseline.yaml` of its folder, and the two scenarios of a policy's check change it.

The emulator has its scenarios built in, so build it again after you write one. `harness scenario check` checks their form, that every resource and object that they change is there, and that every object fits the vendor's schema. It needs no network. The exit code is 1 when one does not apply.

In a clone of this repo you can try it on `internal/refemu`:

```sh test
go run ./cmd/harness scenario check --contract internal/refemu internal/refemu/scenarios/*.yaml
```

```text output
harness: 1 of 1 scenarios apply on the baseline
```

## The form

```yaml
state:
  organization:                          # a resource of harness.yaml
    - object: { login: example-org }     # as the vendor's API has it
  team:
    - parent: example-org                # the key of the object that it belongs to
      repeat: 3                          # as many of them, and {{n}} counts
      object: { slug: "team-{{n}}" }
```

A scenario of a check has `extends: baseline`, and beside `object` its entries can change what is there: `key` with `merge`, for some of the fields, or with `remove: true`. A `null` in `merge` takes the field away, as in a JSON merge patch. Where the specification has the field as required and nullable, the `null` itself needs the whole object, with `object` in the place of `merge`. One that changes only its `faults`, its `auth` or its `tokenLife` needs no `state`, and one that changes nothing says so with `state: {}`.

## Faults

`faults` are failures that the emulator plays. Each is for an operation, or for all of them with `op: "*"`, and `where` makes it one for some objects only:

```yaml
faults:
  - { kind: status, op: repos/get-content, status: 403, where: { repo: app } }   # the token may not read this one repository
```

It hits the calls whose parameters have all of these values, and `times` and `after` count no other call.

Where the vendor has several codes for one status, `code` says which one comes: `{ kind: status, op: repos/get-content, status: 403, code: quota_exceeded }`. It needs [a place in the errors](harness-yaml.md#errors-errorenvelope), and in gRPC it is the name of a code, such as `FAILED_PRECONDITION`.

A parameter has the name that the specification gives it: for REST one of the path or the query, for GraphQL an argument, such as `login`, or `Organization.teams.first` for one of a field further down, and for gRPC a field of the request, such as `parent` or `asset.name`.

A value is compared as text with what the client sent, so `per_page: 100` fits `per_page=100` and does not fit a call that leaves it to the vendor's default. Of a list one item is enough, also when the client sends it as one text such as `state=open,fixed`, and that whole text fits too. In gRPC an enum has its name or its number. In gRPC a field that was left out has its default, which is empty, 0 or `false`.

A name that the operation does not have is refused, and with `op: "*"` every operation has to have it. `PUT /_emu/faults` and `env.Faults` in a plugin's test take the same.

## A fault that never hit

A fault that no call met tested nothing, and with a wrong value in `where` a run looks as green as with the right one. So `harness run`, `harness proxy` and `harness dev` ask the emulator at the end, and a note names each such fault: `a fault that never hit: status 403 for repos/get-content, where repo is app`. One whose `after` was not reached is among them. It is a note and no failure, because a fault for `*` or for a later call can rightly stay unused, and `coverage.json` has them as `neverHit`. `GET /_emu/faults` gives every fault with its `hits`.

The hits count from when the fault was planted: `POST /_emu/reset` before a run starts them again when one emulator serves several runs, and a fault that something else replaced before the end is not told of. An emulator of an older kit cannot say it, and then there is no note; `--log-level debug` has a line about it.

## Lists on several pages

`POST /_emu/reset` with `{"splitPages": true}` has the emulator give each list on several pages that would fit on one, until the next reset: one of two items on two, and a longer one on three or more, so that a client that reads two pages and stops is seen too. [`harness e2e run`](e2e.md#pages) does so, to see whether a client follows them to the end. Only lists with a `Link` header or a cursor and GraphQL connections are split, and none of an operation with [`stopsEarly`](scope.md#stop-before-the-end-of-a-list), and only those that come from `kit.List`, `kit.Page`, `kit.Cut` or `gql.Connection`.

## What a check has to say

`check: { id, outcome, subject, at, as, agent }` says what the check has to find for which subject, at which time, and for a plugin with which credential. The outcomes `skip` and `not-sent`, and `agent: fails` for a plugin that has to end with an error, are for [data that nobody could read](policy-check.md#data-that-nobody-could-read), and `as` is for [a credential that may do less](policy-check.md#a-credential-that-may-do-less). Only `harness policy check` knows these. [`harness e2e run`](e2e.md) and [`harness policy check`](policy-check.md) compare it with what the policy makes of the state. `harness run` and the conformance suite do not read it, so their green run is no statement about a policy.
