# ccf-plugin-harness

`harness` runs a CCF plugin against an emulator of its vendor's API, and judges every exchange by the vendor's published specification. No call reaches the vendor, and no real credential is needed or accepted.

It is one Go module with one binary. A plugin repo pins it in `emulator/go.mod`, so that its emulator and the program that judges it are always the same version.

## Commands

```
go run ./cmd/harness help       # every command and its flags
go run ./cmd/harness version    # the build
```

| Exit code | Meaning |
|---|---|
| 0 | Clean |
| 1 | The gate failed, or two things that must agree do not |
| 2 | Usage, or a file that is missing or invalid |
| 3 | A source, the emulator or the stack was unreachable, or a run could not be judged |
| 4 | `harness run` only: the gate passed and the command failed |

### Running a client

```
harness run --contract emulator --upstream http://127.0.0.1:18090 --creds creds.json --out DIR -- go test ./...
```

`harness run` starts a proxy of its own on free ports, runs one command behind it, and judges what the command called. The emulator has to be running: `harness run` waits 30 seconds for it, and for the file that `--creds` names. That file has to be of the same start: when another emulator answers, such as an older one that still has the port, the run ends with exit code 3 before the command starts. It takes the flags of `harness proxy`. `--out` must be a folder without the reports of another run.

The command gets its environment with these changes:

| Variable | Value |
|---|---|
| `EMU_URL` | The address to use as the vendor's, with a `/` at its end |
| `EMU_GRAPHQL_URL` | The same for GraphQL |
| `EMU_TOKEN` | The emulator's token, when `--creds` names its credentials and the plan's auth has a kind that takes one: `pat`, `bearer` or `github-app` |
| `EMU_APP_ID`, `EMU_INSTALLATION_ID`, `EMU_APP_KEY_FILE` | The same for the auth `github-app` |
| `EMU_USER`, `EMU_PASSWORD` | The same for the auth `basic` |
| `EMU_CLIENT_ID`, `EMU_CLIENT_SECRET`, `EMU_TOKEN_URL` | The same for the auth `oauth2-client-credentials`, and the address to use as the vendor's token address. |
| `EMU_KEY_<NAME>`, `EMU_API_KEY` | The same for the auth `api-key`: the key of each header, such as `EMU_KEY_X_API_KEY`, or of each parameter in the query, such as `EMU_KEY_API_KEY` for `api_key`, and the one key when there is only one |
| `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY` | The second listener: a trap, or the way in with `--mode forward` |
| `NO_PROXY` | This machine |
| `SSL_CERT_FILE`, `GODEBUG` | What a client has to trust in forward mode |
| `GOPROXY` | `off`. For a `go` command the modules are downloaded first |
| `AWS_*`, and every name that speaks of a credential: with a word such as `TOKEN`, `KEY`, `SECRET`, `PASSWORD`, `PASS`, `PAT`, `AUTH`, `SESSION`, `BEARER`, `COOKIE`, `OTP` or `CREDENTIALS`, as in `GH_TOKEN` and `DD_APP_KEY` | Removed, unless `--keep-env` names them |

A command must read these and use no fixed port. The trap works for clients that honour the proxy variables, as Go's default transport does.

When the gate passes and the command fails, `harness run` exits 4, and `run.json` has the command's own code. The line before says how many exchanges there were: a run without one passes too, unless `report gate --coverage` asks for more. A command that never started, that a signal ended, or that was running when somebody stopped the harness made only a part of its calls: that run is not judged, with exit code 3, also when `report gate` reads its folder later. What the command started and left behind is ended with it.

A run judges what the specification says, and many say little: a field that is not `required` can be missing, and a filter can be ignored, without a finding. So the last lines name, for each operation that was exercised, the fields that the specification declares and that no answer had, up to 20 of them; `coverage.json` has all as `unanswered`. `/errors/*` stands for everything in a list or an object that was always empty. This is a note and changes no exit code, because a vendor can leave out such a field. With `--manifest` the fields that the plan's policies read come first and are all named, and a path of the plan that fits no declared field is told. The conformance suite is what checks this, because it compares each answer with what the emulator holds. A green run without a green suite shows that the client and the emulator keep to the specification, and not that the emulator answers right.

With `--manifest scope.yaml` the run is judged by the whole plan and not by the operations that the emulator has so far. The emulator's scope is not compared with anything then, only its `spec.lock`.

### The proxy

```
harness proxy --contract emulator --upstream http://127.0.0.1:18090 --creds creds.json --out DIR [--listen 127.0.0.1:18080]
```

A client uses the proxy's address as the vendor's. The proxy sends every request to the emulator, and gives the emulator's answer back as it is. It opens no connection to any other address: `--upstream` has to be on this machine, or on a private network with `--allow-private-upstream`, and it is resolved once.

Every exchange gets the first verdict of these that holds:

| Verdict | Meaning |
|---|---|
| `unknown-operation` | The call is in no pinned specification |
| `unscoped-operation` | It is in the specification and not in the scope |
| `not-implemented` | The emulator has no handler for it, and says so with the header `X-Emulator-Gap` |
| `request-violation` | The client sent what the specification forbids |
| `response-violation` | The emulator answered what the specification forbids |
| `ok` | |

The emulator makes throwaway credentials when it starts, and `--creds` names the file that it wrote them to: `creds.json` in the folder it was started in, or where its `--creds-out` says, with `app-key.pem` beside it. It replaces the files of an emulator that ran before. When one of the two is somebody else's, such as the real key of an App, it writes neither, names the file and ends with exit code 2. What counts is whose a credential is, and not which header carries it. A value that the emulator made, or a JWT that its App's key signed, is accepted anywhere. `req.foreign-credential` is raised in two cases:

- In `Authorization` and in every header that carries a key of the scope's auth, for every value that the emulator did not make, with any scheme or none. Of `basic` that is the user as well as the password.
- In any other header, in a cookie, in the query, in the path or in the body, for a value with the shape of a credential of GitHub, GitLab, AWS, Google, Azure, Slack or Atlassian, or of a private key. Another unknown value there does not fail the run.

It fails the run under every gate, the request is not sent on, the client gets a 401, and the value is written nowhere.

Only the harness's own addresses are answered by the proxy itself: `GET /_harness/ready` is 200 when the emulator answers, has the same contract files and is the one that wrote `--creds`, and 503 with the reason otherwise. The emulator's admin API, `/_emu/`, cannot be reached through the proxy.

The proxy has a second listener, `--forward`, for a client that has it as its `HTTPS_PROXY`. `--mode` says what it is for:

- `endpoint`, the default: a trap. A client that has the proxy's address as the vendor's never comes there, so every connection to it is an escape, also to one of the vendor's own hosts. That is how a plugin that redirects one of its clients and forgets another is found.
- `forward`: a way in, for a client whose hosts are fixed. A connection to a host of the host map is answered, over HTTP/1.1 or HTTP/2. Any other host is an escape.

An escape gets a 403, dials nothing, and fails the run under every gate.

For `forward` the client has to trust `ca.pem` in `--out`: the certificates that this machine trusts, and one that was made for this run. A file of that name that the harness did not write is not replaced. The authority's key is never written, it is valid for a day, and it can sign for the hosts of the host map only.

`harness run` names this file in `SSL_CERT_FILE`. On macOS a Go client takes its roots from there only when it is built with Go 1.27 or later. One that is built with Go 1.26 refuses the certificate, so on macOS it cannot be tried in forward mode: the run says so and ends with exit code 3, and never passes. Build the client with a newer Go, run it on Linux, or use endpoint mode, which needs no certificate.

A run in which somebody opened a connection and nobody could read what came is not judged, with exit code 3: a path that is not escaped, a client that refuses `ca.pem` (`tls-failed`), or one that connects to a host and asks it nothing (`tunnel-without-request`). A call that a client takes back while it waits for the answer is none of these. One that it takes back earlier can be: when no other call went to that host (`tunnel-without-request`), and when the client left in the middle of a request body (`request-incomplete`). When a request breaks the specification and the operation has no status for that, the refusal of the kit (401, or 422) is no finding of its own beside that of the request. An answer in which the emulator says that it is broken, such as one whose handler panicked (`emulator-failed`), keeps the run from being judged too, whatever its status is. The run names the operation and the line of the handler, such as `panic at handlers/teams.go:42`. The text of the panic is in the emulator's own log, at `--log-level debug`; a suite and `kittest` show that log when a test fails.

When the proxy is stopped, with an interrupt or SIGTERM, it judges the run as `harness report gate` does and exits with that code. A client that still waits for an answer then gets it, for up to 100 seconds; when the emulator takes longer, the run is not judged. A client that has not ended its own request by then, or does not read its answer, has five seconds, and one that goes on reading has five from the last piece that it took, and thirty for all of it; after them the run is not judged either, and the error names the call. A call whose client gave up has two seconds more. When there is no answer by then, it is recorded as `client-gone`: it exercises nothing and does not fail the run, and what was wrong with its request counts as ever.

### Conformance

```
harness conformance run --dir emulator [--suite DIR] [--out DIR] [--json]
```

It shows that an emulator answers as its specifications say. The suite is a Go test, `TestConformance` in `emulator/conformance/`, which calls `conformance.Run` with the emulator and with one binding for each scoped operation, made of the plugin's own client library. `internal/refemu/conformance` is one. `cases.yaml` gives each operation a valid request, the seeded objects that it has to return, a request for something that is not there, and how to fill more than one page. The driver makes these cases of it:

| Case | What it shows |
|---|---|
| `<op>/valid/<auth>` | With each kind of credential the answer is right, has the seeded objects as they are, and the library reads them |
| `<op>/optional/<param>` | Every value of an enum, or the bounds, was sent and is taken. A text or an id is tried with what the cases have for it, and never with one that is made up. A cursor comes from the pages only |
| `<op>/effect/<param>` | The answer of a written case has other objects without the parameter, or with another value when it is required, so the emulator does not ignore it. One case that shows it is enough |
| `<op>/invalid/<param>` | A value that the specification forbids is refused. The status is judged only where the operation has a 400 or a 422 |
| `<op>/paginated` | Every object is seen once, in an order that stays, and the last page ends the list. Where a page starts behind an id, that is the id of the last item before it. An address of the next page, in the `Link` header or in the body, is called once as it stands, and has to give the next page. A number beside the list with a usual name, such as `count` or `total_items`, does not stay that of the page while the emulator holds more; `ofPage: [meta.count]` under `paginate` says that the vendor counts the page there, and beside a right total nobody has to say it |
| `<op>/error/<status>` | Every documented error has the vendor's form, and the library gives an error |
| `<op>/fault/<kind>` | The library gets over a rate limit or a failure of the server, or says so, within 30 seconds |
| `<token op>/error/401`, `<op>/error/401/expired`, `<op>/error/401/unsigned` | For client credentials: a wrong secret gives no token, and a token that has run out, or none at all, gives no answer |
| `<token op>/renewed` | For client credentials: the library gets another token when the first has run out, by `expires_in` or after a 401 |

```
harness init conformance --dir emulator > proposal.yaml
harness init conformance --from-emulator emulator --out DIR
```

The first proposes an object for every operation from the vendor's own examples, for `scenarios/baseline.yaml`. What does not fit the schema is repaired, and each repair is named. The second writes an empty suite that is a module of its own, for somebody who checks an emulator without a look at its suite. `conformance run --suite DIR` runs it.

More files in `conformance/cases/` have the form of `cases.yaml`. Each adds `valid` and `error/404` cases, and `paginated` when it says so, with the name of the file at the end, and it counts for `optional` and `effect`. The exit code is 1 when a case fails, when the bar does, or when an operation was never exercised. The suite has to be built with the emulator in `--dir`; one that is built with another copy is refused with exit code 2. A run that passes ends with notes, each once and with its operations: first what can be a mistake of the emulator or of the client and has to be looked at, then what no case looked at.

An emulator that takes a filter and ignores it breaks no specification. So every optional parameter that a binding reads, but for those of pages, needs a written case with an `expect` that shows its effect, or a line under `unchecked` in `cases.yaml` with the reason why there is none. So does every required parameter of the path and the query, because an emulator that answers with one organization whoever is asked for breaks no specification either. Its effect is shown by a `notFound` that changes this parameter alone, or by a case in `cases/` that has another value of it, everything else as it was, the optional ones too, and another `expect`. `notFound` is one set of parameters, or a list of them for an operation with several required ones. Without any of these the run fails and names the parameter and the ways out, with the line for `cases.yaml`. What counts are the objects that `expect` points at, and their order. What stands beside them, such as the filter repeated, a total or an id of the request, shows nothing. A parameter that changes only that goes under `unchecked`. One that is unchecked can still have a value in a case, which then only has to be taken. `conformance.HTTP`, the binding without a library, counts as one that reads every parameter; the parameters that another binding never reads are named, and fail nothing.

An optional parameter without which the vendor answers with an error, such as one of two that can name the same thing, is treated like a required one: the error shows that it has to be there, and not that its value is looked at. Either a `notFound` changes it alone, or another case has a second value and another `expect`.

An operation that is read needs an `expect` too. `where` and `fields` take the name of a field, or a path such as `attributes.status` for one inside an object. The objects are looked for in the answer itself, in its only list, or, for one with a `key`, in the field that has the schema of the resource. `at: /data` says where they are when none of that fits. It can say `empty: true`, for a filter that nothing fits, when another case of the operation has objects. What a case that passed did not look at, what is unchecked and what is not used is in `conformance.json` and in the last lines of the output.

The value that a binding gives is compared with the answer. The fields of the answer that its type lacks are told, up to 20 for each operation, and all are in `conformance.json` as `unmapped`. A field that the type has, and neither the answer nor the specification, is a note of the case, beside the fields of the same object that the type lacks: a name that is written wrong in the type is one of each, and the plugin reads an empty value there. It fails nothing, because a library can have fields that a specification forgets. A field with `omitempty` is not seen, and then only what the type lacks is told.

### Working on an emulator

```
harness init emulator --plugin NAME --manifest scope.yaml --commit SHA [--operations ID,...]
```

At the root of a plugin's repo it writes the first files of `emulator/`, a Go module of its own: the scope of the plan, the pinned specifications, a proposal for `harness.yaml`, empty handlers and bindings, and a Dockerfile. `cmd/` is the main package, and the module's root is what the plugin's tests import. The Makefile gets the targets `emulator-run` and `emulator-conformance` when it lacks them. When `emulator/` is there already, or anything fails, nothing is changed.

What is left to write are the resources in `harness.yaml`, whose comments say what `parent` and `own` are for, the objects of `scenarios/baseline.yaml`, the handlers, and the cases and bindings in `conformance/`. A test of the module fails when its own code uses a package that is not known to call nobody; it cannot see what an allowed module does. The image's build opens the contract files with `emulator --check`, so one without a subset that `harness spec fetch` has to build does not become an image. The credentials that `make emulator-run` writes are in `.gitignore`.

```
harness dev --dir emulator
```

It builds the emulator of a checkout, starts it and the proxy, and says which address and which credentials a client has to use. Interrupting it judges what came through.

### Scenarios

```
harness scenario check --contract emulator scenarios/*/*.yaml
```

A scenario is a state of the vendor's product, in the objects of its API. The emulator starts with `scenarios/baseline.yaml` of its folder, and the two scenarios of a policy's check change it. The emulator has them built in, so build it again after you write one. This checks their form, that every resource and object that they change is there, and that every object fits the vendor's schema. It needs no network. The exit code is 1 when one does not apply.

```yaml
state:
  organization:                          # a resource of harness.yaml
    - object: { login: example-org }     # as the vendor's API has it
  team:
    - parent: example-org                # the key of the object that it belongs to
      repeat: 3                          # as many of them, and {{n}} counts
      object: { slug: "team-{{n}}" }
```

A scenario of a check has `extends: baseline`, and beside `object` its entries can change what is there: `key` with `merge`, for some of the fields, or with `remove: true`.

### In a plugin's tests

`kit/kittest` starts an emulator with the proxy before it, on free ports of the test's own process:

```go
env := kittest.Start(t, emulator.Contract, emulator.Register)
client := newClient(env.URL, env.Creds.Token) // the plugin's own
```

`env.Seed`, `env.Reset` and `env.Faults` change what the emulator holds and how it fails, and `env.State` and `env.Transcript` show what came of it. The test fails at its end when an exchange breaks the specification or the plan. A client that uses another address than `env.URL` reaches nobody and fails the test too. That goes by the proxy variables, which Go reads once, so `Start` has to come before the first request of the process: when it comes later the test fails and says so. A package whose other tests make requests calls `kittest.Trap()` in its `TestMain`; requests to this machine go on as before. With `HARNESS_REPORT_DIR` the reports of every test are kept there. `env.Transcript` has all values at every [log level](#log-levels); the files have them only with `HARNESS_LOG_LEVEL=debug`.

### The scope

```
harness scope project --manifest scope.yaml --commit SHA --out emulator/scope.json [--operations ID,...]
harness scope check   --dir emulator                                               # no network
harness scope check   --manifest scope.yaml                                        # downloads the specifications
harness scope check   --dir emulator --manifest scope.yaml [--operations ID,...]   # no network
```

`scope project` copies into the plugin repo the part of the plan that the emulator needs. The plan's repo can be private and a plugin's CI has to read the scope, so `scope.json` holds operations, kinds of auth and faults, and nothing of the plan's checks or reasons.

When a plan has several emulator issues, each names its operations with `--operations`. They are written as the plan has them now, and the ones that are there already stay as they are. An operation that the plan no longer has goes. `--operations ""` names none, for an issue that only sets up the folder. A kind of auth whose token exchange is not in the scope yet is left out, because nothing could answer it.

`scope check` exits 1 when it finds something:

- With `--dir`, the scope, the lock, the subsets and the routes of a folder have to agree. A plugin's CI runs this.
- With `--manifest`, the plan is checked before anything is built from it: the hash of every specification, that every operation is in it, that an error status it does not list has an `errorDocs`, and that every field that comes from one REST operation is in that operation's answer. Then the emulator of the plan is built in a folder that goes away again, so whatever `harness init emulator` would refuse is told here, and exit code 0 means that the plan can be built.
- With both, the scope has to be what the plan gives. With `--operations` only the operations of one issue have to be, and the plan has to have all others; a pin that is not the plan's gives a warning then, which says what differs, and fails without it. When the pin is the plan's, whether the subset is committed has to be as the plan says too, unless the licence forbids it.

### Judging a run

```
harness report gate --out DIR [--fail-on bar|none|KIND,...] [--coverage read|all|none]
```

`report gate` judges the reports in a folder again, without running anything. It counts the transcript and refuses reports that do not agree with it. A run that did not end by itself is not judged: exit code 3.

- `--fail-on bar`, the default, fails on what `contract/bar.yaml` says. `none` only records. A list of verdicts and kinds of finding takes the bar's place, for debugging. A foreign credential and a connection that missed the endpoint fail under every value.
- `--coverage` says which operations of the scope have to be exercised with the verdict `ok` at least once: those with `use: read`, `all` of them, or `none`, the default.

A run with an exchange that nobody could judge, because the emulator did not answer for example, exits 3, whatever else is in it.

### Log levels

`run`, `proxy`, `dev` and `conformance run` take `--log-level debug|info|warn`. The verdicts, the exit code and the gate are the same at every level, and `report gate` judges the reports of each alike. A pipeline runs at `info` or `warn`.

- `info`, the default: no value of a request or an answer is written, neither to a file nor to the terminal. The transcript has a line for each exchange with the operation, the verdict, the findings, the method, the host, the status, the kind of sign-in, and the names of query parameters, headers and body fields. The path is the specification's, such as `/orgs/{org}`, and not the one that was sent. The fields are those that the specification declares; of others it says only how many there were, because an object can have data as its names, and `*` stands for such a name in the place of a finding.
- `warn`: the same files. The terminal has only failures and notes. The notes stay, because they say what was not checked. `proxy` and `dev` still print the address to use.
- `debug`: bodies, query values, paths and headers as they were sent, for use on your own machine. The run says that its reports are not for sharing, and so does `NOT-FOR-SHARING.txt` beside them. Hidden even here: `Authorization`, cookies, the headers and query parameters that the plan or the specification has for keys, what a token address is given and gives but for the grant, the scope, the audience and the life of the token (when such a body cannot be read, all of it), a body with a `client_secret` that went to an address nobody has, everything that the emulator made up as a credential, and every value with the shape of a JWT, of a private key, or of a token of GitHub, GitLab, AWS, Slack or Atlassian.

One thing is written at every level: the path of a call that matches no operation, because nobody could add the operation without it. Its query has names only, and what has the shape of a known token is taken out. A vendor whose paths hold a secret needs the operation in the plan before its reports are shared.

The levels are about what the harness writes. What your own command prints under `harness run` goes to the terminal as it is.

A conformance suite and `kittest` compare with all values, in memory. Under `go test` the variable `HARNESS_LOG_LEVEL` sets the level of their reports and of their reasons, where `[value]` stands for something that was sent or that came back. What the specification wants is said at every level, such as `minimum: 1` or `enum: one of all, admin, member`. An emulator that is built with the kit has `--log-level` too: below `debug` its log does not say what the error of a handler says.

### Specifications

```
harness spec pin    --dir emulator --spec rest --url https://... --version V --licence MIT --licence-source https://...
harness spec pin    --dir emulator              # again, after scope.json changed
harness spec pin    --dir emulator --manifest scope.yaml   # as the plan has it: address, hash, version and licence
harness spec fetch  --dir emulator              # build the subsets whose licence does not let them be committed
harness spec verify --dir emulator [--upstream] # scope, lock, subset and index agree
harness spec latest --url https://...           # the newest version behind an address
harness spec diff   --from emulator/spec.lock --to https://... --scope emulator/scope.json
```

`spec pin` downloads a specification over https and writes `spec.lock`, the subset and the index together. Only it writes them, and a file in `spec/` that the lock does not have is never replaced. The address must be one whose content does not change, such as a raw GitHub address with a commit or a tag. One that names a branch is refused. On GitHub `spec pin` asks what a name is, and when it cannot find out it refuses too; on GitLab, Bitbucket and in a gist only a commit is taken. The address stands in files that are committed, so it may hold no credential: no user, nothing behind `#`, and in its query only names that are known to be harmless, such as `ref` and `version`. With `--sha256`, the hash that the plan has, any other file is refused and nothing is written. `harness.yaml` has to be there first, because it names the schema of the vendor's errors, which goes into the subset too. A specification that has none needs `none: true` there.

A specification can also be a file: one that somebody wrote because the vendor has web pages only, or corrected. In the plan its `url` is a path from the root of the repo that the plan is in, which is at `plugins/<plugin>/scope.yaml` there, such as `plugins/plugin-x/contract/api.yaml`. `init emulator` and `scope check --manifest` find it from the plan. `spec pin`, `spec fetch` and `spec verify --upstream` need `--source-root`, the root of a checkout of that repo. The path may not leave the root, and no link is followed. `spec.lock` has the path and the hash. When the licence does not let the subset be committed, somebody who has the plugin's repo alone, such as its CI, cannot build it, and `spec pin` says so.

Whoever pins a specification states its licence. MIT, Apache-2.0, BSD, ISC, CC0-1.0, Unlicense and CC-BY-4.0 let the subset be committed. With any other one, and with `--no-vendor` for a plan that says `vendored: false`, git ignores it, and `spec fetch` builds it from the pinned address before the emulator is built.

The text of the licence goes with every subset that is committed, because the licences ask for that. `spec pin` looks for it at the root of the repo, at the commit of the address, for a specification on GitHub. For any other, or when it is not there, `--licence-text` gives its address, which may not name a branch either, or its path. For `init emulator` that is `--licence-text rest=https://...`, with the id of the specification. It has to be the whole text of that licence, without a condition that makes it another one, such as the Commons Clause. A subset that was committed before and may not be any more is taken away, because git goes on with a file that it knows. It goes on with it until `git rm --cached` took it out of the index too, so do that before `spec fetch` builds the subset again. Without the text nothing is pinned, and `spec verify` fails when it is gone or changed.

`spec verify` compares the files with each other and with their hashes. With `--upstream` it downloads the pinned specification and derives the files again, so a subset that was edited together with its hash fails too.

`spec latest` prints the address, the commit and the SHA-256 of the newest version. For a file on GitHub it asks which commit of the default branch touched the file last.

`spec diff` compares two versions by their operations and shapes, and ignores descriptions and examples. It lists the operations that came and went, and with `--scope` every change of the scoped ones. It exits 0 when nothing changed, 1 when something did, and 3 when a version cannot be read. `--json` prints the format of `contract/schemas/spec-diff.schema.json`. A change is `breaking` when a client or an emulator of the older version can be wrong now: something is gone, a request has to say more or may say less than before, or an answer differs in something that was there before. What is new in an answer is not breaking: a status, a media type, and a field or a header that may be missing. An operation that has another method or path now is listed as removed and as added. What the comparison does not understand counts as changed, and what it cannot judge as breaking. A change of a component is listed once for each body or answer, at the place nearest to its top.

## Trying it

`internal/refemu` is a small emulator of a part of GitHub's API, written by hand on this repo's kit. The harness is tested against it. It has the organization `example-org` with three teams, and `--fault` plants one mistake in its answers, for the harness to find. An unknown name lists them.

```
mkdir -p bin out
go build -o bin/harness ./cmd/harness && go build -o bin/refemu ./internal/refemu/cmd
bin/refemu --listen 127.0.0.1:18090 --creds-out out/creds.json --fault field-missing

# in a second terminal
bin/harness run --contract internal/refemu --upstream http://127.0.0.1:18090 --creds out/creds.json --out out/field-missing -- \
  sh -c 'curl -sS -H "Authorization: Bearer $EMU_TOKEN" "${EMU_URL%/}/orgs/example-org"'
```

## Files

`contract/` has every file format of the harness: a Go type, a strict loader, and a JSON Schema in `contract/schemas/` that is written from the type by `go generate ./contract`.

An emulator's folder has these, and `harness` refuses a folder in which they do not agree:

| File | What | Written by |
|---|---|---|
| `scope.json` | The operations the emulator has so far, from the plugin's plan | `harness` |
| `spec.lock` | Which version of each specification is pinned, by address and SHA-256 | `harness` |
| `spec/<id>.json` | The part of a specification that the scope needs | `harness` |
| `spec/<id>.index.json` | The names of every operation of the full specification | `harness` |
| `spec/<id>.licence.txt` | The licence of a specification of which a part is committed | `harness` |
| `harness.yaml` | What the vendor documents and its specifications leave out: hosts, the form of an error, rate limits, what the emulator stores, and what the parameters of pages hold, where their names do not tell | a person |

The emulator takes the kinds of auth that the plan lists, and only those: a token (`pat`, `bearer`), a GitHub App (`github-app`), a user with a password (`basic`), keys in headers of the vendor's own or in the query (`api-key`), and an id with a secret for which a client gets a token (`oauth2-client-credentials`). Which headers and parameters those are comes from the `securitySchemes` of the specification, where an operation can want several at once, or a key together with a token: then a request needs all of them. Where the specification does not say it, or says it wrong, `apiKeyHeaders: { X-Api-Key: "" }` in `harness.yaml` does, with what stands before the key, such as `{ Authorization: "SSWS " }`, and `apiKeyParams: [api_key]` for the query. When the plan says `api-key` and the operations name another way to sign in only, `harness init emulator` proposes the keys that the specification declares. The header of OAuth 1.0, whose parts are the keys and a signature, is not read. For a token the harness takes `Bearer`: a vendor that wants another word there, such as `Token`, has the kind `api-key` in the plan and `{ Authorization: "Token " }` here, and `harness init emulator` says so when the specification names such a word. In `Authorization` the letters of that word can be large or small. What a request needs beside the key stays as the specification has it. In such a parameter every value that the emulator did not make is a foreign credential, and it is hidden there at every [log level](#log-levels). A key in a cookie is not supported: a plan that needs one is refused, and where a request needs one beside something else, every run says that nobody looks for it. For a vendor that takes a key as the user of Basic there is `basicAuth: { keyAs: user, password: X }`. For one that has every request signed, with a key as the user and the signature as the password, there is `basicAuth: { user: key, password: signed }`. The client signs with `EMU_PASSWORD`, the user has to be the emulator's, and every run says that nobody checked the signature. A password with the shape of a real token still fails the run.

`{ Authorization: "" }` says that the key stands there alone. A client that sends `Bearer KEY` then breaks the form, `req.auth-shape`, because the vendor would refuse it. Where only the specification has the key in `Authorization`, and `harness.yaml` says nothing of it, any word before the key passes. `harness init emulator` says so.

**OAuth 2.0 client credentials.** Most vendors serve their token address on a host of its own and leave it out of their specifications. `harness.yaml` names it, and the rest has a default:

```yaml
oauth2:
  tokenUrl: https://auth.vendor.example/oauth/token
  clientAuth: [body]          # how the vendor takes the id and the secret: header (Basic), body (client_id, client_secret); default: both
  bodies: [form, json]        # default: form
  scopes: [read:things]       # only for a vendor that wants a scope: those that a client may ask for
  audience: api.vendor.example  # only for a vendor that wants one
  expiresIn: 3600             # seconds
```

`tokenUrl` can be left out when the specification has it in its `securitySchemes`. When it has a token address for another flow only, `harness init emulator` proposes that one and says so. When nothing says the address, it has to be written: until then `scope check --dir`, the suite, `harness run` and the emulator refuse the folder. When the plan names an operation of the specification as `exchange`, that one gives the tokens. The kit answers in both cases, and an emulator registers no handler for it. In the reports the call is `oauth2/token`, or the operation of the plan, with `use: auth`.

A client gets its id, its secret and the token address from `EMU_CLIENT_ID`, `EMU_CLIENT_SECRET` and `EMU_TOKEN_URL`. In forward mode one with the vendor's token address fixed in its code gets there too. Its request is judged as RFC 6749 has it (4.4), and wrong ones get the errors of the RFC, such as `invalid_client`. The API takes a token only that the token address gave, and only as long as it lasts. The secret in a call of the API is a violation, and an id, a secret or a token from elsewhere is a foreign credential, in a header and in a body. To find a client that never gets a second token, start the emulator with a scenario that has `tokenLife`, such as `scenarios/short.yaml`, and `--scenario short`: `{ apiVersion: harness.ccf.dev/v1alpha1, kind: Scenario, metadata: { name: short, description: Tokens that run out }, extends: baseline, state: {}, tokenLife: 5s }`. `POST /_emu/clock` with `{"advance": "2h"}` ends the tokens from before at once. The token of a scenario's actor can stand in the place of the secret, and what the client gets for it may do what the actor may.

A client that gets no token, goes on with one that has run out, or has its two keys the wrong way round can end without an error. So with every kind of auth a run does not pass when the last call for a token failed, or when the last call of an operation got a 401 that no fault asked for. A client that gets a new token and calls again passes. How many tokens a client got, for how many calls, and how long they were good for is a note at the end of the run: one that asks for a token before every call works here, and a vendor can refuse it. `--fail-on none` leaves this out, and the conformance suite judges such calls case by case.

`harness init emulator` writes `oauth2` into `harness.yaml`. Where nobody says the address, look it up in the vendor's documentation.

The harness has no authorization code, no refresh tokens, no password grant and no client that signs an assertion. A plan that says `oauth2-client-credentials` and means one of them is refused by `harness scope check` and by `harness init emulator`: its `configKeys` tell, such as `refresh_token`, `redirect_uri` or `private_key`, or the operation that it names as `exchange`, when that wants a `code` or has another `grant_type`. When the specification declares another flow only, both say so in a note, since many specifications leave client credentials out.

`routes` says which specification answers for which address. The paths are those of the specification, with what its `servers` has before them. When the vendor's addresses begin with something that the specification does not say, such as `/v2`, a route has it as `basePath: /v2`. `harness init emulator` writes it when the plan's endpoint has such a path. A call without it, or with it twice, is an `unknown-operation`, and the gate and `gap-report.json` name the operation that it is likely to be. The addresses that the harness gives out, `EMU_URL` and `Endpoint.URL`, stand for the vendor's host: the client puts the base path behind them, as its own configuration has it. A slash at the end of a path makes another path: a call that has one where the specification has none, or the other way round, is that operation with a violation that names the declared path.

The form of an error is there under `errorEnvelope`: a schema of the specification, and a `template` for the errors that the kit writes and for what every error has to have. The template is any JSON, such as `{ errors: ["{{.Message}}"] }` or `{ error: { code: "{{.Status}}", message: "{{.Message}}" } }`. In its texts `{{.Message}}`, `{{.DocsURL}}` and `{{.Status}}` are filled in, and a text that is `{{.Status}}` alone becomes a number where the schema wants one. `errorEnvelopes` has one for each specification that differs, or `none: true`. `harness init emulator` proposes a template that fits the schema, and says what to check.

What leads to the next page of a list is in `harness.yaml` under `pages`, by operation, where the specification does not tell. A number called `since` can be an offset or an id, and a list that is cut in the wrong way ends early without a word. So an emulator with such an operation does not start, and says which it is.

| `pages: { <op>: { ... } }` | The parameter holds | Names that tell it by themselves |
|---|---|---|
| `page` | the number of the page | `page`, `page_number`, `pageNumber` |
| `offset` | how many items come before the page | `offset`, `startAt` |
| `cursor` | a text that the page before gave | `cursor`, `after`, `page_token`, `pageToken`, `next_token`, `nextToken` |
| `lastId` | the id of the last item before the page, which is its field `idField`, or `id`. No two items may have the same. With numbers the list goes on with larger ids, so this does not fit a vendor that lists the newest first | none |
| `size` | how many items a page has | `per_page`, `page_size`, `pageSize`, `limit`, `maxResults`, `max_results`, `count`, `size` |

A name has to be in the specification, or in `undeclaredParams` when only the vendor's prose has it.

The first page has the number that the specification shows: 0 where that is the default of the parameter, or its smallest value and there is no default, and 1 otherwise. `first: 0` says it where the specification does not. `next: /meta/page/after` says where an answer has what leads to the next page. The conformance suite needs that for `conformance.HTTP`, the binding without a library, when it is neither in the `Link` header nor in a field with a usual name, such as `next_cursor`; pages with a number and offsets it counts.

The plan itself is a plugin's `scope.yaml`, which lives in another repo. `contract.ParseManifest` reads it.

The contract also has the formats of what comes next in this repo, and of the files that plugin and policy repos keep for it: scenarios, conformance cases, `e2e/plugin.yaml`, and the results of a conformance run and of an end-to-end run.

A run writes these to its `--out` folder, which must have no file of these names yet. How much stands in them is a matter of the [log level](#log-levels):

| File | What |
|---|---|
| `transcript.ndjson` | Every exchange, one to a line, with its verdict and its findings |
| `gap-report.json` | Calls that the emulator has no handler for, or that are not in the plan or in the specification |
| `violations.json` | What broke the specification or the plan, and the connections that missed the endpoint |
| `coverage.json` | Which operations of the scope were exercised |
| `state.json` | Whether the reports are complete |
| `NOT-FOR-SHARING.txt` | Only at `debug`: that the other files hold values |
| `run.json` | How the command ended, for `harness run` |

`contract/bar.yaml` is the fidelity bar. It says which verdicts and which findings fail a run. It is built into the binary, and no flag and no file of another repo replaces it.

## Licence

AGPL-3.0, see `LICENSE`. `internal/refemu/spec/` holds a part of GitHub's REST API description, which is under the MIT licence in `internal/refemu/spec/rest.licence.txt`.
