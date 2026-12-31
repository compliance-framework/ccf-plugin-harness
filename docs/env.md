# harness env

Starts an emulator with the proxy before it, or the whole end-to-end stack, and leaves it running. A task of the factory and a person at a laptop use the same command. Every flag is in [commands.md](commands.md#harness-env-up).

| Environment | What runs |
|---|---|
| `emulated` | The emulator of a plugin, and the proxy as a process of this machine |
| `ccf-e2e` | A registry, postgres, the CCF API, the emulator and the proxy, in the compose project `ccf-harness-e2e`. The admin, the agent's key and the risk fixture are made. `harness e2e run` works on it |

```
harness env up emulated --plugin plugin-example --commit HEAD --root ./tmp
harness env down --root ./tmp
```

## Where the emulator comes from

- **The published image.** `--commit` is a commit of the plugin's repo, a branch, or `HEAD` for the head of its default branch. `gh` asks GitHub for the hash of the folder `emulator` there, and the image is `ghcr.io/compliance-framework/<plugin>-emulator:tree-<first 12 digits>`. When it cannot be pulled yet, `up` tries again for 10 minutes, since the merge that publishes it can be minutes old. It never builds one instead.
- **A folder.** `--emulator-dir DIR` builds the program with `go` and puts it into an image with its contract files. It does not use the folder's `Dockerfile`, which cannot see a harness that `go.mod` replaces by a checkout.
- **An image that you have.** `--emulator-image REF`. Its folder `/contract` can have no link, since that could lead to a file of this machine.
- **The source, for work on the emulator.** `--emulator source`, only with `emulated`. It builds and runs `ROOT/repo/emulator`, or the folder of `--emulator-dir`, as a process and needs neither Docker nor `container`. The folder can be read-only. While it does not exist, the ready address answers `{"state":"no-emulator"}`. After a change, `harness env reload` builds it again and starts it and the proxy anew. When it does not build, you see what the compiler says, and what ran goes on running. When the new one builds and ends at once, there is no emulator until the next `reload`. Both are failures of `reload`.
  `up` also comes up, with exit code 0, when the emulator does not build or ends at once, so that a branch that is broken can be repaired here. It prints why, starts no proxy, and the ready address answers `{"state":"emulator-does-not-build"}` until `harness env reload` works. That address answers 200 in all these states, so read the state: only `ready` is a working emulator. Any other call to the proxy's address gets 503 with the state, `env.sh` has no `EMU_*` variable, and `harness run` against the emulator's address fails and names the state. With an image a broken emulator is a failure of `up`.
- **None.** `--emulator none`, only with `emulated`. Only the ready address answers, with `{"state":"no-emulator"}`, and the tools are there. The plugin's repo does not have to exist.

```
harness env up emulated --plugin plugin-example --emulator source --emulator-dir ./emulator --root ./tmp
harness env reload --root ./tmp
```

## The whole stack

```
harness env up ccf-e2e --plugin plugin-example --emulator-dir ./emulator --root ./tmp --api 0.23.0 --agent 0.10.0
```

`--api` and `--agent` are released versions, and have no default. The first start pulls the images, and it can take minutes.

The proxy of this stack runs in a container. A released harness takes its own image. A build that is no release has none, so on a Mac name one: `--harness-image REF` for an image on this machine, or `--harness-binary FILE` for a program that you built for Linux. On Linux such a build uses itself.

```
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o harness-linux ./cmd/harness
harness env up ccf-e2e --harness-binary harness-linux --plugin plugin-example --emulator-dir ./emulator --root ./tmp --api 0.23.0 --agent 0.10.0
```

The CCF API makes a risk only for evidence that a filter ties to a system security plan through a control. So `up` makes a catalog with one control, a profile, a plan and a filter on the label `_plugin`, all called "harness fixture". They are made up for each database, belong to no framework, and go with it.

## Docker or Apple's container

The stack, and the image of an emulator, run with Docker or with [`container`](https://github.com/apple/container) of Apple. `--engine docker` or `--engine container` says which, or the variable `HARNESS_ENGINE`. Without them it is the first one that is installed and answers, Docker first, and `up` says in one line which it took. `reload`, `down` and `harness e2e run` take the one of `up`. A shell alias `docker=container` changes nothing, since a program does not see it.

On a Mac that has only `container`, start it once, and then use the commands of this page as they are:

```
container system start
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o harness-linux ./cmd/harness
harness env up ccf-e2e --harness-binary harness-linux --plugin plugin-example --emulator-dir ./emulator --root ./tmp --api 0.23.0 --agent 0.10.0
```

A released harness needs neither the second line nor `--harness-binary`. Each engine has images of its own: one that Docker built or pulled is not there for `container`, so an image for `--harness-image` or `--emulator-image` has to be built with the engine that runs it, or be in a registry.

`container` has to be 1.7.1 or later, started with `container system start`, on macOS 26 or later. The services are those of the compose file, which the harness reads itself then. These things are different:

- **Memory.** Each container is a virtual machine with a limit of its own: 256 MB for the registry, 512 MB each for postgres, the API, the emulator and the proxy, and 2 GB for the agent while it runs. That is 4.3 GB, and about 128 MB more for each machine. The builder of `container` takes 2 GB more by default, and stays after a build: `container builder stop` ends it. A build that takes longer than 10 minutes ends `up` with exit code 3, and `container builder status` is the place to look.
- **Files.** Nothing of the Mac is mounted, and there are no volumes. The proxy and the agent start as `harness env wait`, get their files through `container exec`, and begin then. So `up` builds a small image from the one of the agent, with `/harness` in it. The reports of the proxy come to `DIR/emu/reports` when it ends by `down`, `reload` or the next round. While it runs they are in its container only. When it crashes, or when its machine does not give them, they are lost: `down` waits for them for two minutes at most, says so, and removes the stack all the same. `harness e2e run` then ends with exit code 3 and the end of the proxy's log, and judges nothing.
- **Addresses.** Containers have no names for each other there, so they use their addresses in the network `ccf-harness-e2e`, which has [no way out to the internet](e2e.md#what-the-plugin-can-reach). `up` makes it, and fails when one of that name is there already. The images are pulled and built outside of it. The certificate of the proxy has its address: see `--own-addresses` in [proxy.md](proxy.md#tls-and-certificates).
- **Clocks.** Each container has a clock of its own, which differs from the others by up to a second until `container` sets it, some 15 to 30 seconds after the start. The API refuses evidence with a time ahead of its clock. So the agent reaches the API at `127.0.0.1:18000` in its own container, where `harness env wait --relay` sends a call on, and sends it again when it was refused for a time that the clock of the agent has reached. See [e2e.md](e2e.md#the-time-of-the-evidence).
- **Users.** The emulator and the proxy run as root of their own virtual machine, and their files can be written.

The workflows and the factory use Docker.

## Files and addresses

`--root DIR` is where the files are kept, in the folder `DIR/emu`. The default is `/work`, as in a task. `reload` and `down` need the same value as `up`. A folder `emu` with files of somebody else is refused.

| What | Where | In a task |
|---|---|---|
| The proxy, in the place of the vendor | `http://127.0.0.1:18080/` | `FACTORY_EMU_URL` |
| The same for GraphQL | `http://127.0.0.1:18080/graphql` | `FACTORY_EMU_GRAPHQL_URL` |
| The emulator's admin API | `http://127.0.0.1:18090/_emu` | `FACTORY_EMU_ADMIN_URL` |
| The trap: whatever comes here is an escape. While [`harness e2e run --mode forward`](e2e.md#a-plugin-with-a-fixed-address) works, it is the way in for the hosts of `harness.yaml` | `http://127.0.0.1:18081` | `FACTORY_EMU_FORWARD_PROXY` |
| What a client has to trust for TLS | `DIR/emu/ca.pem` | `FACTORY_EMU_CA` |
| The `EMU_*` variables of [`harness run`](run.md), and the tools that `up` installed on the `PATH`, for a shell | `DIR/emu/env.sh` | `FACTORY_EMU_ENV` |
| The reports, in one folder for each start of the proxy. The names begin with the time | `DIR/emu/reports` | `FACTORY_EMU_REPORTS` |
| The CCF API, `ccf-e2e` only | `http://127.0.0.1:18000` | `FACTORY_STACK_API` |
| The registry, `ccf-e2e` only | `localhost:18050` | |
| The sign-in of the API's admin and the agent's key, `ccf-e2e` only | `DIR/emu/stack.json` | |
| The logs of the processes, `emulated` only | `DIR/emu/logs` | |

`http://127.0.0.1:18080/_harness/ready` answers 200 with `{"state":"ready"}` when all is well. The credentials are made for each start. They are in files that only their owner can read, and `down` removes them, also those of an `up` that was killed. So does the next `up`. One of them is seen elsewhere for a moment: the command of the CCF API that makes the admin takes the password as an argument only, so while it runs the list of processes of this machine has it.

The ports are fixed and on this machine only, so one Environment runs at a time, whatever its root. When a port is in use, `up` says by what, and stops nothing. `reload` stops its own emulator and proxy, and when another program has their ports then, it fails and says which. Of two that start at once one comes up and the other one fails with exit code 3, and `down` with the root of that one leaves the first one alone. [`harness run`](run.md) takes free ports and works beside an Environment, with its emulator as `--upstream http://127.0.0.1:18090`.

## The end of it

`harness env down` stops what `up` started and nothing else. That is written in `DIR/emu/state.json` as it starts, so `down` also cleans up after an `up` that failed half-way. The reports, the logs and the tools stay. Without that file it removes the credentials that are still in `DIR/emu`, says that nothing is stopped, and ends with 0. When `DIR` itself is gone, `down` cannot know what ran for it: the next `up` of `ccf-e2e` says how to remove that stack by hand. Every container and network of `ccf-e2e`, and the volume that it has with Docker, has the label `ccf-harness.start` with the id in that file, and `down` removes only those. A stack of another start stays, and `down` says from which folder it is.

One command at a time works on a root: beside an `up` that still runs, `down` and `reload` fail with exit code 3. So does `down` beside a `harness e2e run` on its stack.

## The tools

`emulated` wants `opa`, and `ccf-e2e` wants `opa`, `goreleaser` and `gooci`, in the versions of `e2e/stack/tools.yaml`. One on the `PATH` with that version is taken. Otherwise `up` takes it out of the harness image, or builds it with `go install` where the programs of the image do not run, as on a Mac. That takes some minutes, once for each root.

## In a task

`env/emulated.sh` and `env/ccf-e2e.sh` are the setup scripts of the two Environments. They take the harness and its tools out of the harness image and call `harness env up`. The version components of the task take the place of the flags: `plugin`, `plugin-commit`, `emulator`, `api` and `agent`, as `FACTORY_VERSION_PLUGIN` and so on. A flag goes before its component.

`harness env no-emulator` is what `up` starts at the ready address when there is no emulator. You do not need it.

`harness env wait` is the first program of the proxy's and the agent's container with Apple's `container`. It starts the real one when its files are there. You do not need it.

`harness env put` opens a tar from its standard input in the folder of `env wait`. You do not need it.

`harness env get` writes files of that folder as a tar. With `--end` it ends the program first, so that what it writes last comes too. You do not need it.

| Exit code | When |
|---|---|
| 0 | It is ready, or it is down |
| 2 | A flag is wrong, the plugin has no such commit or no emulator there, the folder of `--emulator-dir` does not build as an image, `reload` has an emulator that does not build or ends at once, or an Environment is up under this root already |
| 3 | Neither Docker nor `container` answers, or the one that was asked for does not, a port is in use, an image is not there, something that was started does not answer, or another `harness env` works on this root |
