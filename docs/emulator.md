# harness init emulator, harness dev

An emulator is a Go module in `emulator/` of the plugin's repo. One command writes its first files, and another builds and runs it. Every flag is in [commands.md](commands.md#harness-init-emulator).

## Write the first files

```
harness init emulator --plugin NAME --manifest scope.yaml --commit SHA [--operations ID,...]
```

It starts from the plugin's plan, `scope.yaml`: which operations of which specification the plugin calls, and how it signs in. When there is none yet, write one after a full example: [REST](../contract/testdata/good/github-settings.scope.yaml), [GraphQL](graphql.md#the-plan) or [gRPC](grpc.md#the-plan). `harness scope check --manifest scope.yaml` says what is wrong with it. `--commit` is the commit of the repo that the plan is in.

Run the command at the root of the plugin's repo. It writes `emulator/`, a Go module of its own: the scope of the plan, the pinned specifications, a proposal for `harness.yaml`, empty handlers and bindings, and a Dockerfile. `cmd/` is the main package, and the module's root is what the plugin's tests import. The Makefile gets the targets `emulator-run` and `emulator-conformance` when it lacks them. When `emulator/` is there already, or anything fails, nothing is changed.

You write the rest, in this order:

1. The resources in `harness.yaml`, which are what the emulator stores. The comments there say what `parent` and `own` are for. For [a gRPC API](grpc.md) they are proposed.
2. The objects in `scenarios/baseline.yaml`. `harness init conformance --dir emulator` [proposes some](conformance.md#begin-a-suite).
3. The handlers, or the resolvers of [a GraphQL API](graphql.md#resolvers).
4. The cases and bindings in `conformance/`. `make emulator-conformance` then shows [what is still wrong](conformance.md).

A test of the module fails when its own code uses a package that is not known to call nobody; it cannot see what an allowed module does.

The image's build opens the contract files with `emulator --check`, so one without a subset that `harness spec fetch` has to build does not become an image. The credentials that `make emulator-run` writes are in `.gitignore`.

## Run it

```
harness dev --dir emulator
```

It builds the emulator of a checkout, starts it and the proxy, and says which address and which credentials a client has to use. Ctrl-c ends it, and judges what came through.
