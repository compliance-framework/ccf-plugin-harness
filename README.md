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

A run of a real plugin should have `--coverage read`. It means what it means for [`harness report gate`](#judging-a-run): the run fails when an operation that the plan reads was never exercised, or when an answer said that there is a next page and no call asked for it. Without it both are at most a note, and the exit code is 0 for a plugin that reads the first 100 of 150 objects and passes them all. The default is `none`, because a client that is tried with a failure rightly stops in the middle of a list, and one test seldom calls everything. `run.json` says what the run was held to.

The command gets its environment with these changes:

| Variable | Value |
|---|---|
| `EMU_URL` | The address to use as the vendor's, with a `/` at its end |
| `EMU_GRAPHQL_URL` | The same for GraphQL |
| `EMU_GRPC_ENDPOINT` | The same address as `host:port`, for a client of gRPC and for `option.WithEndpoint` of a Google client, gRPC or REST. Only when the folder has a `protobuf` specification |
| `EMU_TOKEN` | The emulator's token, when `--creds` names its credentials and the plan's auth has a kind that takes one: `pat`, `bearer` or `github-app` |
| `EMU_APP_ID`, `EMU_INSTALLATION_ID`, `EMU_APP_KEY_FILE` | The same for the auth `github-app` |
| `EMU_USER`, `EMU_PASSWORD` | The same for the auth `basic` |
| `EMU_CLIENT_ID`, `EMU_CLIENT_SECRET`, `EMU_TOKEN_URL` | The same for the auth `oauth2-client-credentials`, and the address to use as the vendor's token address. |
| `GOOGLE_APPLICATION_CREDENTIALS`, `EMU_CREDENTIALS_FILE` | The same for the auth `jwt-bearer` with `credentialsFile: google-service-account`: the path of a service account file for this run, which is gone when the command has ended |
| `EMU_CLIENT_ID`, `EMU_CLIENT_KEY_FILE`, `EMU_CLIENT_KEY_ID`, `EMU_TOKEN_URL` | The same for the auth `jwt-bearer` without `credentialsFile`: the client, its private key as PEM, the id of the key, and the address to use as the vendor's token address, when there is one |
| `EMU_KEY_<NAME>`, `EMU_API_KEY` | The same for the auth `api-key`: the key of each header, such as `EMU_KEY_X_API_KEY`, or of each parameter in the query, such as `EMU_KEY_API_KEY` for `api_key`, and the one key when there is only one. Google's API key has two places, `EMU_KEY_X_GOOG_API_KEY` over gRPC and `EMU_KEY_KEY` over REST, and is one key |
| `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY` | The second listener: a trap, or the way in with `--mode forward` |
| `NO_PROXY` | This machine |
| `SSL_CERT_FILE`, `GODEBUG` | What a client has to trust in forward mode, and for TLS to the endpoint |
| `GCE_METADATA_HOST` | The second listener: a Google client without credentials asks the metadata server past the proxy variables |
| `GOOGLE_API_USE_CLIENT_CERTIFICATE`, `GOOGLE_API_USE_MTLS_ENDPOINT`, `GOOGLE_CLOUD_DISABLE_DIRECT_PATH` | `false`, `never`, `true`: they close other ways to Google |
| `*_EMULATOR_HOST` | Removed: an emulator of somebody else would answer |
| `GOPROXY` | `off`. For a `go` command the modules are downloaded first |
| `AWS_*`, and every name that speaks of a credential: with a word such as `TOKEN`, `KEY`, `SECRET`, `PASSWORD`, `PASS`, `PAT`, `AUTH`, `SESSION`, `BEARER`, `COOKIE`, `OTP` or `CREDENTIALS`, as in `GH_TOKEN` and `DD_APP_KEY` | Removed, unless `--keep-env` names them |

A command must read these and use no fixed port. The trap works for clients that honour the proxy variables, as Go's default transport does.

When the gate passes and the command fails, `harness run` exits 4, and `run.json` has the command's own code. The line before says how many exchanges there were: a run without one passes too, unless `--coverage` asks for more. A command that never started, that a signal ended, or that was running when somebody stopped the harness made only a part of its calls: that run is not judged, with exit code 3, also when `report gate` reads its folder later. What the command started and left behind is ended with it.

A run judges what the specification says, and many say little: a field that is not `required` can be missing, and a filter can be ignored, without a finding. So the last lines name, for each operation that was exercised, the fields that the specification declares and that no answer had, up to 20 of them; `coverage.json` has all as `unanswered`. `/errors/*` stands for everything in a list or an object that was always empty. This is a note and changes no exit code, because a vendor can leave out such a field. protobuf does not send a number that is 0 or a `false`: `defaults` in `coverage.json` has the fields that always had such a value in the answers, and `unsure` those that a request has to have and that one can have been sent without. With `--manifest` the fields that the plan's policies read come first and are all named, and a path of the plan that fits no declared field is told. An answer of GraphQL has only what the query asks for, so there the lines name nothing but what the plan reads: a field that no query asked for, or that was null in every answer, and a path to which the fields of the scope do not lead. The conformance suite is what checks this, because it compares each answer with what the emulator holds. A green run without a green suite shows that the client and the emulator keep to the specification, and not that the emulator answers right.

A client that never asks for the next page breaks no specification either, and reads a part. So one note names each operation with pages of which a right answer said that there is a next page while no call of the run asked for it, and for GraphQL the connection too: `a next page that no call asked for: teams/list, Query.organization (Team.members)`. An answer says it with a `Link`, and beside the list with a cursor, an address such as `next` or `links.next`, a field such as `has_more`, or a total that is larger than what the pages had so far. Of GraphQL it is `hasNextPage`, when the query asks for it. What stands in another object does not count, because it can belong to something else: `next: /response_metadata/next_cursor` under `pages` in `harness.yaml` names such a place. When no answer says it where the harness looks, and no call asks for a later page, another note says that nobody looked, `nobody looked for a next page: users/list`, and `coverage.json` has `nextUntold`. That one never fails a gate. `coverage.json` has them as `nextUnasked`. A call counts for its operation, or its connection, however it ends: a client that turns the page of one organization and not of another is not found, and one that stops early on purpose is named when it never goes on anywhere. An operation with `pagination: none` in the plan is left out.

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
- In any other header, in a cookie, in the query, in the path or in the body, for a value with the shape of a credential of GitHub, GitLab, AWS, Google, Azure, Slack or Atlassian, or of a private key, as it is or in base64, and also in a body that is compressed with gzip, of which the first 10 MiB are unpacked. Another unknown value there does not fail the run.

It fails the run under every gate, the request is not sent on, the client gets a 401, and the value is written nowhere.

Only the harness's own addresses are answered by the proxy itself: `GET /_harness/ready` is 200 when the emulator answers, has the same contract files and is the one that wrote `--creds`, and 503 with the reason otherwise. The emulator's admin API, `/_emu/`, cannot be reached through the proxy.

The proxy has a second listener, `--forward`, for a client that has it as its `HTTPS_PROXY`. `--mode` says what it is for:

- `endpoint`, the default: a trap. A client that has the proxy's address as the vendor's never comes there, so every connection to it is an escape, also to one of the vendor's own hosts. That is how a plugin that redirects one of its clients and forgets another is found.
- `forward`: a way in, for a client whose hosts are fixed. A connection to a host of the host map is answered, over HTTP/1.1 or HTTP/2. Any other host is an escape.

An escape gets a 403, dials nothing, and fails the run under every gate. The first one of each host is told on standard error at once, because a client of gRPC tries again until its deadline and can seem to hang.

The port of the endpoint speaks HTTP/1.1 and HTTP/2, with TLS and without. Its certificate is for `127.0.0.1`, `::1` and `localhost`, and for no other name, so a client in another container uses it without TLS.

For `forward` the client has to trust `ca.pem` in `--out`: the certificates that this machine trusts, and one that was made for this run. A file of that name that the harness did not write is not replaced. The authority's key is never written, it is valid for a day, and it can sign for the hosts of the host map and for this machine only.

`harness run` names this file in `SSL_CERT_FILE`. On macOS a Go client takes its roots from there only when it is built with Go 1.27 or later. One that is built with Go 1.26 refuses the certificate, so on macOS it cannot be tried in forward mode: the run says so and ends with exit code 3, and never passes. Build the client with a newer Go, run it on Linux, or use endpoint mode, where `EMU_URL` needs no certificate and a client of gRPC needs none with insecure transport credentials.

A run in which somebody opened a connection and nobody could read what came is not judged, with exit code 3: a path that is not escaped, a client that refuses `ca.pem` (`tls-failed`), one that connects to a host and asks it nothing (`tunnel-without-request`), or one that sets up TLS to the endpoint and asks nothing, when no other client came through by TLS (`connection-without-request`). A client that is ready to speak HTTP/2 and then calls nothing trusts `ca.pem`, so beside other calls it is none of these, whatever its host is: Google's libraries connect when a client is made. A call that a client takes back while it waits for the answer is none of these. One that it takes back earlier can be: when no other call went to that host (`tunnel-without-request`), and when the client left in the middle of a request body (`request-incomplete`). A call of gRPC that a client takes back before its request is whole is `client-gone`, and no reason not to judge the run. When a request breaks the specification and the operation has no status for that, the refusal of the kit (401, or 422) is no finding of its own beside that of the request. An answer in which the emulator says that it is broken, such as one whose handler panicked (`emulator-failed`), keeps the run from being judged too, whatever its status is. The run names the operation and the line of the handler, such as `panic at handlers/teams.go:42`. The text of the panic is in the emulator's own log, at `--log-level debug`; a suite and `kittest` show that log when a test fails.

When the proxy is stopped, with an interrupt or SIGTERM, it judges the run as `harness report gate` does and exits with that code. A client that still waits for an answer then gets it, for up to 100 seconds; when the emulator takes longer, the run is not judged. A client that has not ended its own request by then, or does not read its answer, has five seconds, and one that goes on reading has five from the last piece that it took, and thirty for all of it; after them the run is not judged either, and the error names the call. A call whose client gave up has two seconds more. When there is no answer by then, it is recorded as `client-gone`: it exercises nothing and does not fail the run, and what was wrong with its request counts as ever.

### Conformance

```
harness conformance run --dir emulator [--suite DIR] [--out DIR] [--json]
```

It shows that an emulator answers as its specifications say. The suite is a Go test, `TestConformance` in `emulator/conformance/`, which calls `conformance.Run` with the emulator and with one binding for each scoped operation, made of the plugin's own client library. `internal/refemu/conformance` is one. `cases.yaml` gives each operation a valid request, the seeded objects that it has to return, a request for something that is not there, and how to fill more than one page. For the last one the baseline needs an entry of that resource with `repeat`, and with `{{n}}` in its key. The driver makes these cases of it:

| Case | What it shows |
|---|---|
| `<op>/valid/<auth>` | With each kind of credential the answer is right, has the seeded objects as they are, and the library reads them. When the baseline holds more than fits on one page, the other pages are read too, with the same credential. A page of REST or of GraphQL that leads on has to be full, by the size in the request or the default of the specification. When the vendor gives fewer than that, `params` has to ask for a size that it gives, or the specification has to have the `maximum`. `fields` of `expect` is held against the first page, and a note names a field that has another value on a later one. A server of gRPC may give fewer, and a note says so, as it does where nothing tells the size |
| `<op>/answers/<status>/<auth>` | For an operation that says all by its status: the parameters that `answers` has for a status lead to this one and no other, the body is as the specification has it, which can be none, and the library takes the status for an answer |
| `<op>/optional/<param>` | Every value of an enum, or the bounds, was sent and is taken. A text or an id is tried with what the cases have for it, and never with one that is made up. A cursor comes from the pages only |
| `<op>/effect/<param>` | The answer of a written case has other objects without the parameter, or with another value when it is required, so the emulator does not ignore it. One case that shows it is enough. When the first page shows nothing, the pages after it are compared too |
| `<op>/invalid/<param>` | A value that the specification forbids is refused. The status is judged only where the operation has a 400 or a 422 |
| `<op>/paginated` | Every object is seen once, in an order that stays, and the last page ends the list. Where a page starts behind an id, that is the id of the last item before it. An address of the next page, in the `Link` header or in the body, is called once as it stands, and has to give the next page. A number beside the list with a usual name, such as `count` or `total_items`, does not stay that of the page while the emulator holds more; `ofPage: [meta.count]` under `paginate` says that the vendor counts the page there, and beside a right total nobody has to say it |
| `<op>/error/<status>` | Every documented error has the vendor's form, and the library gives an error, but for a status that `answers` lists |
| `<op>/fault/<kind>` | The library gets over a rate limit or a failure of the server, or says so, within 30 seconds |
| `<op>/error/not-found`, `<op>/error/errors` | For GraphQL: what is not there gives an error or a null, and an answer with `errors` and the status 200 gives an error of the library |
| `<token op>/error/401`, `<op>/error/401/expired`, `<op>/error/401/unsigned` | For client credentials: a wrong secret gives no token, and a token that has run out, or none at all, gives no answer |
| `<token op>/renewed` | For client credentials: the library gets another token when the first has run out, by `expires_in` or after a 401 |

```
harness init conformance --dir emulator > proposal.yaml
harness init conformance --from-emulator emulator --out DIR
```

The first proposes an object for every operation from the vendor's own examples, for `scenarios/baseline.yaml`. What does not fit the schema is repaired, and each repair is named. A GraphQL schema has no examples, so for its operations there is none. A `.proto` file has none either: there every field whose absence a client could not see gets a value that is made up, and the proposal says so and names the others. The second writes an empty suite that is a module of its own, for somebody who checks an emulator without a look at its suite. When the bindings use a client library, run `go get` for it and then `go mod tidy` in the module: without the second the suite does not build and says `missing go.sum entry`. `conformance run --suite DIR` runs it.

More files in `conformance/cases/` have the form of `cases.yaml`. Each adds `valid` and `error/404` cases, and `paginated` when it says so, with the name of the file at the end, and it counts for `optional` and `effect`. The exit code is 1 when a case fails, when the bar does, or when an operation was never exercised. The suite has to be built with the emulator in `--dir`; one that is built with another copy is refused with exit code 2. A client of which nothing comes to the emulator is given up after 10 seconds, or after 3 when it tried another address: the case says which, and the other cases of that operation with the same credential are not tried. When `go test` would stop the suite at its time limit, the cases that are left fail with that reason, and the results of the others are written. A run that passes ends with notes, each once and with its operations: first what can be a mistake of the emulator or of the client and has to be looked at, then what no case looked at. `go test` shows the notes of each case with `-v` only.

An emulator that takes a filter and ignores it breaks no specification. So every optional parameter that a binding reads, but for those of pages, needs a written case with an `expect` that shows its effect, or a line under `unchecked` in `cases.yaml` with the reason why there is none. So does every required parameter of the path and the query, because an emulator that answers with one organization whoever is asked for breaks no specification either. Its effect is shown by a `notFound` that changes this parameter alone, or by a case in `cases/` that has another value of it, everything else as it was, the optional ones too, and another `expect`. `notFound` is one set of parameters, or a list of them for an operation with several required ones. Without any of these the run fails and names the parameter and the ways out, with the line for `cases.yaml`. What counts are the objects that `expect` points at, and their order. What stands beside them, such as the filter repeated, a total or an id of the request, shows nothing. A parameter that changes only that goes under `unchecked`. One that is unchecked can still have a value in a case, which then only has to be taken. `conformance.HTTP`, the binding without a library, counts as one that reads every parameter; the parameters that another binding never reads are named, and fail nothing.

An optional parameter without which the vendor answers with an error, such as one of two that can name the same thing, is treated like a required one: the error shows that it has to be there, and not that its value is looked at. Either a `notFound` changes it alone, or another case has a second value and another `expect`.

An operation that is read needs an `expect` too. `where` and `fields` take the name of a field, or a path such as `attributes.status` for one inside an object. The objects are looked for in the answer itself, in its only list, or, for one with a `key`, in the field that has the schema of the resource. `at: /data` says where they are when none of that fits. It can say `empty: true`, for a filter that nothing fits, when another case of the operation has objects. What a case that passed did not look at, what is unchecked and what is not used is in `conformance.json` and in the last lines of the output.

Some operations have no body to compare, because their status is the answer: whether somebody is a member, whether a repository has a star, whether alerts are turned on. They have `answers` in the place of `expect`, with the parameters that lead to each status, put over `params`:

```yaml
  repos/check-vulnerability-alerts:
    params: { owner: example-org }
    answers: { 204: { repo: app }, 404: { repo: quiet } }
    notFound: { owner: no-such-org }
```

A status can have a list of such sets. It is one that the specification or the plan has for the operation, or else the suite does not start and names those that there are. A listed 404 is an answer, so a library that makes a `false` of it is right, in the case for `notFound` too. For any other request, such as one with another value of an optional parameter, it is an error as before. Two statuses whose parameters differ in one of them show that the emulator looks at that one, and two with the same parameters are refused, also in two files, or with those of an `expect`. So is a 401, which is about the credential. Each of these requests is asked twice, and with one credential it has to get the same status in the whole run.

An operation that needs no parameters, such as whether something is turned on for the account, has only one answer in the baseline. It lists the others with the same parameters, `answers: { 204: {}, 404: {} }`: one of them has to come, and for each other one the case passes with a note that nothing was asked for it. Where the operation can give an object too, the `404: {}` stands beside `expect`. The vendor's answer can depend on the credential: a request that gets 204 with one kind of `auth` and 404 with another is asked again with both, in turns, and when each kind keeps its status the case passes with a note that names them. For an operation with a required parameter, or with `expect` beside `answers`, the suite cannot tell this apart, and such an emulator fails. The library still meets the 404, which is played. The baseline should have the good answer, because without one the operation was never exercised. The suite uses the baseline only. A scenario in which the thing is off has the other answer for a run of the plugin. The cases that need any valid request take the first set of the lowest status, and `notFound` is put over that one. An operation that gives an object with 200 and nothing with 204 has both: `params` and `expect` for the 200, and `answers` for the 204. A status below 400 for which the specification declares a body is refused under `answers`. What the client makes of a status is not compared, and a note says so. `init conformance` proposes the form for each operation whose good answers all have no body.

The value that a binding gives is compared with the answer. The fields of the answer that its type lacks are told, up to 20 for each operation, and all are in `conformance.json` as `unmapped`. A field that the type has, and neither the answer nor the specification, is a note of the case, beside the fields of the same object that the type lacks: a name that is written wrong in the type is one of each, and the plugin reads an empty value there. It fails nothing, because a library can have fields that a specification forgets. A field with `omitempty` is not seen, and then only what the type lacks is told.

A list often has fewer fields than the item, so a binding can list, read each item by itself, and give what it has of both. A field that the answer of the list does not have is then looked for in the other answers of the same case, for the same object: the one with the same key, or the one that was asked for with that key. The `expect` of the cases says which resource an operation answers with, and the key is that of `harness.yaml`; over GraphQL it is the `id`. When none of them has the field, and an answer that nothing ties to the object has it with the same value, such as the team of a person, the case passes with a note that names the field and the operation. What the list has is always compared with the list.

A client that signs in as soon as it is made has the error for a wrong credential in `NewClient`. That is right in the cases that are for such an error, and a note says that the binding was not asked then.

A green suite does not show everything. It cannot find these mistakes of an emulator by itself, and some of them it names in its last lines:

| Mistake | Why the suite cannot find it, and what does |
|---|---|
| The objects of a list are in another order than the vendor's | No specification says the order. The suite only wants it to stay. A test of the handler shows it, with the order that the vendor's documentation gives |
| A list has the objects of every parent, and not those of the one that is asked for | The baseline has only one parent with objects. A second one with objects of its own shows it |
| A filter works for one of its values and not for the others | One case that shows an effect is enough. A file in `conformance/cases/` with another value and its own `expect` shows the others |
| A filter is applied after the list was cut into pages, so some pages have too few objects | Nothing shows it while the list fits on one page. A file in `conformance/cases/` with the filter shows it, when the baseline has more objects than fit on one page and the filter leaves some of them out. A server of gRPC may do so |
| An operation answers whatever the credential may do | The suite's credentials may do everything, and `error/403` is played before the handler is asked. A test of the handler shows it, with a scenario whose `auth` has a token that may do less |
| A field repeats what the request had, such as a login in the letters of the client | The case asks with the value that is stored. A case with other letters shows it, for a vendor that takes them |
| In a GraphQL list, what hangs on each object is wrong, missing, or another object's, such as the members of each team | The type tells that these are users, and not which of the stored ones: a field `members` and a field `maintainers` have the same. It is told as not compared. A file in `conformance/cases/` with `at: /teams/nodes/0/members/nodes` compares them, for the first team |
| A scalar of the vendor's own, such as a date, has another form | A GraphQL schema does not say the form. Such a field is compared where the emulator stores it: in the objects of `expect`, and beside a list only when `fields` of `expect` gives the value |
| `hasPreviousPage` is false on a later page | The rules for connections let a server say so. That it is true on the first page is found |
| `startCursor` or `endCursor` is not that of the first or the last item | It is found when the query asks for the cursors of the `edges` too, and `endCursor` also when the next page is wrong. Otherwise nothing in the answer says what they have to be |

### Working on an emulator

```
harness init emulator --plugin NAME --manifest scope.yaml --commit SHA [--operations ID,...]
```

At the root of a plugin's repo it writes the first files of `emulator/`, a Go module of its own: the scope of the plan, the pinned specifications, a proposal for `harness.yaml`, empty handlers and bindings, and a Dockerfile. `cmd/` is the main package, and the module's root is what the plugin's tests import. The Makefile gets the targets `emulator-run` and `emulator-conformance` when it lacks them. When `emulator/` is there already, or anything fails, nothing is changed.

What is left to write are the resources in `harness.yaml`, which are proposed for [a gRPC API](#a-grpc-api) only, whose comments say what `parent` and `own` are for, the objects of `scenarios/baseline.yaml`, the handlers, or the resolvers of [a GraphQL API](#a-graphql-api), and the cases and bindings in `conformance/`. A test of the module fails when its own code uses a package that is not known to call nobody; it cannot see what an allowed module does. The image's build opens the contract files with `emulator --check`, so one without a subset that `harness spec fetch` has to build does not become an image. The credentials that `make emulator-run` writes are in `.gitignore`.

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

A scenario of a check has `extends: baseline`, and beside `object` its entries can change what is there: `key` with `merge`, for some of the fields, or with `remove: true`. One that changes only its `faults`, its `auth` or its `tokenLife` needs no `state`, and one that changes nothing says so with `state: {}`.

`faults` are failures that the emulator plays. Each is for an operation, or for all of them with `op: "*"`, and `where` makes it one for some objects only:

```yaml
faults:
  - { kind: status, op: repos/get-content, status: 403, where: { repo: app } }   # the token may not read this one repository
```

It hits the calls whose parameters have all of these values, and `times` and `after` count no other call. A parameter has the name that the specification gives it: for REST one of the path or the query, for GraphQL an argument, such as `login`, or `Organization.teams.first` for one of a field further down, and for gRPC a field of the request, such as `parent` or `asset.name`. A value is compared as text with what the client sent, so `per_page: 100` fits `per_page=100` and does not fit a call that leaves it to the vendor's default. Of a list one item is enough, also when the client sends it as one text such as `state=open,fixed`, and that whole text fits too. In gRPC an enum has its name or its number. In gRPC a field that was left out has its default, which is empty, 0 or `false`. A name that the operation does not have is refused, and with `op: "*"` every operation has to have it. `PUT /_emu/faults` and `env.Faults` in a plugin's test take the same.

A fault that no call met tested nothing, and with a wrong value in `where` a run looks as green as with the right one. So `harness run`, `harness proxy` and `harness dev` ask the emulator at the end, and a note names each such fault: `a fault that never hit: status 403 for repos/get-content, where repo is app`. One whose `after` was not reached is among them. It is a note and no failure, because a fault for `*` or for a later call can rightly stay unused, and `coverage.json` has them as `neverHit`. `GET /_emu/faults` gives every fault with its `hits`. They count from when the fault was planted: `POST /_emu/reset` before a run starts them again when one emulator serves several runs, and a fault that something else replaced before the end is not told of. An emulator of an older kit cannot say it, and then there is no note; `--log-level debug` has a line about it.

`check: { id, outcome, subject }` says what the check has to find for which subject. Nothing reads it yet: `harness e2e run` will compare it with what the policy found, and that command is not built. Until then neither `harness run` nor the conformance suite says anything about what a policy made of a scenario, and a green run is no statement about it.

### In a plugin's tests

`kit/kittest` starts an emulator with the proxy before it, on free ports of the test's own process:

```go
env := kittest.Start(t, emulator.Contract, emulator.Register)
client := newClient(env.URL, env.Creds.Token) // the plugin's own
```

`env.Seed`, `env.Reset` and `env.Faults` change what the emulator holds and how it fails, and `env.State` and `env.Transcript` show what came of it. The test fails at its end when an exchange breaks the specification or the plan. A client that uses another address than `env.URL` reaches nobody and fails the test too. That goes by the proxy variables, which Go reads once, so `Start` has to come before the first request of the process: when it comes later the test fails and says so. A package whose other tests make requests calls `kittest.Trap()` in its `TestMain`; requests to this machine go on as before. It also makes the process trust its emulators over TLS, and has to come before the first TLS connection for that. With `HARNESS_REPORT_DIR` the reports of every test are kept there. `env.Transcript` has all values at every [log level](#log-levels); the files have them only with `HARNESS_LOG_LEVEL=debug`.

### A GraphQL API

An operation is a field of the root, such as `Query.organization`, and a request that asks for two is both. `EMU_GRAPHQL_URL`, `Endpoint.GraphQLURL` and `env.GraphQLURL` are the address. A vendor can have GraphQL alone or beside a REST API, with one emulator and one store for both.

The plan of such an API is a `scope.yaml` like any other. This is a full one, for organizations with their teams, and those with their members:

```yaml
apiVersion: plugins.ccf.dev/v1alpha1
kind: PluginScope
metadata: { name: plugin-teams, category: scm, mode: new }
vendor:
  product: Teams
  docs: [{ title: The API, url: "https://docs.example.com/graphql" }]
  specs:
    - id: graph
      format: graphql
      url: "https://raw.githubusercontent.com/example/api/2222222222222222222222222222222222222222/schema.graphql"
      version: "2026-01-01"
      sha256: 84a835a784030519e89a37a6866de728f30f0de0e9ccc46c49b87cecde3dcab4
      licence: MIT
      vendored: true
  auth: [{ kind: api-key, configKeys: [api_key] }]
  sdk: { language: go, modules: [github.com/shurcooL/graphql] }
  guidance: []
repos: { plugin: { name: plugin-teams, create: true }, policies: [{ name: plugin-teams-policies, subject: team, create: true }] }
config:
  - { key: endpoint, type: string, role: endpoint, required: true, default: "https://api.example.com/graphql", description: The address of the API }
  - { key: api_key, type: string, role: auth, required: true, secret: true, description: An API key }
emulator:
  path: emulator
  operations:
    - id: Query.organization
      spec: graph
      use: read
      docs: "https://docs.example.com/graphql/organization"
      fields: [Organization.teams, Team.members]
      pagination: graphql-connection
      errors: [401]
      errorDocs: "https://docs.example.com/graphql/errors"
  faults: [rate-limit]
subjects:
  - type: team
    template: { name: teams-team, title: "{{ .slug }}", description: "{{ .slug }}", purpose: One team, labels: [{ key: slug, description: The name of the team }] }
    identityLabels: [slug]
    input: { schema: schemas/input/team.schema.json, goldens: testdata/golden/team }
    fields:
      - { path: team.privacy, type: string, from: [Query.organization] }
      - { path: "members[].login", type: string, from: [Query.organization] }
checks:
  - id: team_not_empty
    repo: plugin-teams-policies
    subject: team
    title: A team has members
    practice: access
    why: Nobody looks after what an empty team owns
    inputs: ["members[].login"]
    violations: [{ id: empty, when: The team has no member }]
    cwe: [CWE-269]
    risk: { likelihood: low, impact: moderate }
    parameters: []
    scenarios: { pass: Every team has a member, fail: One team has none }
skipped: []
fidelityRisks: []
```

- An operation has the id of its root field. `fields` lists every field below it that a query asks for and that is no plain value, as the type and the name. What is in a connection, such as `nodes` and `pageInfo`, needs no line, but a list that is no connection does, such as `MemberCollection.nodes` for one with `limit` and `offset`. `scope check` refuses a line that nothing leads to and says which one is missing, and it has a note for such a list with nothing listed below it.
- A field of an interface is one line, such as `Account.members`. `harness init emulator` lists the resolvers to write for it, one for each type, such as `Collective.members`: `s.Field` takes only those.
- `pagination` is `graphql-connection` when the plugin goes through pages with `first` and `after`, there or in a list further down, and otherwise `none`. The harness cannot check pages of another kind, so `page-param` is refused here. With `none` nobody looks whether the client asks for the next page, or whether the pages together have every object once. `limit` and `offset` are then parameters like a filter: each needs a case that shows its effect. A count of the whole list beside one page is given in `cases.yaml`, such as `expect: { resource: member, fields: { members.totalCount: 4 } }`.
- No schema says how a client signs in. For `api-key` a person writes the header into `harness.yaml`, where `harness init emulator` leaves a place for it: `apiKeyHeaders: { X-Api-Key: "" }`, or `{ Authorization: "" }` for a key that stands there alone. Until then nothing runs. That is so for a REST API too whose specification does not say it.

Every request is checked by the schema before the emulator gets it: the rules of GraphQL, and the variables. That a vendor wants `first` or `last` of every connection no schema says, so a resolver has to want them, as `bounded` in `internal/refemu/handlers` does. A field that the vendor has and the scope lacks is `unscoped-operation`. In an answer every field is judged that the query asked for, and one that nobody asked for is wrong. So are a null that the schema forbids, and pages that do not fit together.

GraphQL tells of an error in the body, with the status 200, and a client that does not look there goes on with nothing. So an answer with `errors`, or with a null for the root field, exercises no operation, and a run does not pass when the last call of an operation ended with errors that nobody asked for. `query-error` is the fault that asks for some. In a plugin's test `env.Refused("Query.organization")` says that the last call is meant to fail; that goes for a 401 of a REST API too.

An emulator has resolvers, and the kit does the rest: fragments, aliases, variables, `@include`, and nulls that go up.

```go
s.Field("Query.organization", func(r *kit.Request, _ kit.Object, args map[string]any) (any, error) {
	org, ok := r.Store.Get("organization", args["login"].(string))
	if !ok {
		return nil, kit.FieldError("Could not resolve to an Organization", map[string]any{"type": "NOT_FOUND"})
	}
	return org, nil
})
s.Field("Organization.teams", func(r *kit.Request, org kit.Object, args map[string]any) (any, error) {
	return gql.Connection(r.Store.List("team", org["login"].(string)), args)
})
```

A plain field without a resolver is read from the object that it is on. When the object lacks it, or another field has no resolver, that is `not-implemented`, and the run fails and names the field. The schema of a resource in `harness.yaml` can be a type, such as `schema: Team`. `Query.node` finds the stored object with that `id`, unless the emulator has a resolver for it. `gql.Connection` makes the pages of a list, and `kit.FieldError` an error with the fields that the vendor has beside `message`. `s.Handle("Query.organization", ...)` answers a whole document instead.

In `cases.yaml` the arguments of the root field have their own names, and those of a field below it that the scope lists have its type and name before them:

```yaml
Query.organization:
  params: { login: example-org, Organization.teams.first: 50 }
  notFound: { login: no-such-org }
  expect: { resource: team, parent: example-org, at: /teams/nodes, as: { id: node_id } }
  paginate: { pageSize: 2, repeat: 5, resource: team }
```

`at` is needed only when more than one place of the answer can have the objects. `as` says which stored field a field of the answer is, for a store with the names of the REST API. Only the fields that the client asks for are compared. An operation with two lists gets a file in `conformance/cases/` for the second. A binding is the plugin's client library, whose types can have the tags of `githubv4`, or `conformance.Query[client]` with the document as text. The value that a binding gives has the root field around it, as the answer has: `conformance.Out(struct{ Organization Organization }{org}, next)` for a client whose method gives the organization alone. A document of a binding asks for one operation.

### A gRPC API

An operation is a method, such as `google.cloud.asset.v1.AssetService/ListAssets`, and the specification is the vendor's `.proto` file. The harness has single calls and streams of answers. A method that takes a stream of requests is refused by `spec pin` and by `scope check`.

A whole plan, for three methods of Cloud KMS:

```yaml
apiVersion: plugins.ccf.dev/v1alpha1
kind: PluginScope
metadata: { name: plugin-gcp-kms, category: identity, mode: new }
vendor:
  product: Google Cloud KMS
  docs: [{ title: RPC reference, url: "https://cloud.google.com/kms/docs/reference/rpc" }]
  specs:
    - id: kms
      format: protobuf
      url: https://raw.githubusercontent.com/googleapis/googleapis/172e6463a2dfae51c381cbeff940454b04f62bff/google/cloud/kms/v1/service.proto
      version: 172e6463a2dfae51c381cbeff940454b04f62bff
      sha256: 675217e1fbae33eaf3ccb2b5094e169b64d21976aff066acc97cec71e7abe6d4   # of the file with all that it imports
      licence: Apache-2.0
      vendored: true
  auth: [{ kind: jwt-bearer, configKeys: [credentials_file] }]   # [] for a server that wants no sign-in
  sdk: { language: go, modules: [cloud.google.com/go/kms] }
  guidance: []
repos:
  plugin: { name: plugin-gcp-kms, create: true }
  policies: [{ name: plugin-gcp-kms-policies, subject: location, create: true }]
config:
  - { key: endpoint, type: string, role: endpoint, required: true, default: "cloudkms.googleapis.com:443", description: The address of the API }
  - { key: credentials_file, type: string, role: auth, required: true, secret: true, description: The key file of a service account }
emulator:
  path: emulator
  operations:   # <package>.<Service>/<Method>
    - { id: google.cloud.kms.v1.KeyManagementService/ListKeyRings, spec: kms, use: read, docs: "https://cloud.google.com/kms/docs/reference/rpc/google.cloud.kms.v1", pagination: cursor-param, errors: [401, 403], errorDocs: "https://cloud.google.com/kms/docs/reference/rpc/google.rpc" }
    - { id: google.cloud.kms.v1.KeyManagementService/ListCryptoKeys, spec: kms, use: read, docs: "https://cloud.google.com/kms/docs/reference/rpc/google.cloud.kms.v1", pagination: cursor-param, errors: [401, 403, 404], errorDocs: "https://cloud.google.com/kms/docs/reference/rpc/google.rpc" }
    - { id: google.cloud.kms.v1.KeyManagementService/GetCryptoKey, spec: kms, use: read, docs: "https://cloud.google.com/kms/docs/reference/rpc/google.cloud.kms.v1", pagination: none, errors: [401, 403, 404], errorDocs: "https://cloud.google.com/kms/docs/reference/rpc/google.rpc" }
  faults: [rate-limit]
subjects:
  - type: location
    template:
      name: gcp-kms-location
      title: "Cloud KMS in {{ .location }}"
      description: "Cloud KMS in {{ .location }}"
      purpose: A location with key rings
      labels: [{ key: location, description: Such as projects/example/locations/global }]
    identityLabels: [location]
    input: { schema: schemas/input/location.schema.json, goldens: testdata/golden/location }
    fields:   # by their names in JSON
      - { path: "keys[].rotationPeriod", type: string, from: [google.cloud.kms.v1.KeyManagementService/ListCryptoKeys] }
      - { path: "key.purpose", type: string, from: [google.cloud.kms.v1.KeyManagementService/GetCryptoKey] }
checks:
  - id: gcp_kms_keys_rotate
    repo: plugin-gcp-kms-policies
    subject: location
    title: Every key gets new versions by itself
    practice: encryption
    why: A key that never changes is worth more to whoever finds it
    inputs: ["keys[].rotationPeriod"]
    violations: [{ id: key_without_rotation, when: A key has no rotation period }]
    cwe: [CWE-324]
    risk: { likelihood: moderate, impact: high }
    parameters: []
    scenarios: { pass: Every key has a period, fail: One key has none }
skipped: []
fidelityRisks: []
```

`harness scope check --manifest scope.yaml` compares it with the specification, and says the right hash when `sha256` is wrong. The hosts and what the emulator stores are in `harness.yaml`, here for Cloud Asset:

```yaml
routes:
  - { spec: asset, hosts: [cloudasset.googleapis.com] }   # no prefix and no path: the file has them
resources:
  - { name: asset, schema: google.cloud.asset.v1.Asset, key: [name] }
```

`harness init emulator` writes both, from `google.api.default_host` and from the messages that the methods answer with. When two specifications have one REST path, one route gets an `endpointPrefix` such as `/iam`: a REST client that uses the proxy's own address needs it before the path, and a gRPC client does not. No `errorEnvelope` and no `rateLimit` is needed, because gRPC has one form for them.

A plugin that uses Google's constructors needs nothing but its endpoint setting: `option.WithEndpoint(os.Getenv("EMU_GRPC_ENDPOINT"))`, over TLS and with credentials as in production. A constructor for REST, such as `NewRESTClient`, takes the same address, for methods that have `google.api.http`. A client that is made with grpc-go dials it with `credentials.NewTLS(nil)`, or with insecure transport credentials. In a plugin's test the address is `env.GRPC`, and in forward mode a client with its own host works too.

Every message is read by the specification. An unknown field, a number that an enum does not have, a missing field that `google.api.field_behavior` calls `REQUIRED`, a name that fits no pattern of its resource, and a call without `grpc-status` are violations. An error exercises no operation, as with REST: its code is judged by the status that Google gives it, such as 404 for `NOT_FOUND`, so `errors` in the plan has those numbers. A field without presence that an answer leaves out arrives as empty, 0 or false, and no client can tell. `coverage.json` therefore lists such fields that had their default in every answer, and the run names them in a note.

A handler reads and writes objects in protobuf's JSON form: names such as `assetType`, enums by name, and numbers of 64 bits as text.

```go
s.Handle("google.cloud.asset.v1.AssetService/ListAssets", func(r *kit.Request) (*kit.Response, error) {
	return kit.List(r, "assets", r.Store.List("asset", "")) // the page, and nextPageToken
})
```

Many answers also say how many items the whole list has, such as `total_size`. The kit writes that when the handler names the field: `kit.List(r, "keyRings", rings, kit.WithTotal("totalSize"))`. Without it the field is 0, and the suite says that `/totalSize is not the number of objects`.

`r.Body` is the request, over gRPC and over REST alike. `kit.JSON(200, object)` is an answer, `kit.Stream(objects...)` that of a method that streams, and `kit.Mask(r, object)` keeps what `read_mask` names. `kit.NotFound()` and the others give the code of their status, `kit.Code("FAILED_PRECONDITION", message)` any other. An answer that the message cannot hold is not sent: the run says which field is wrong, and is not judged. The faults `rate-limit` and `server-error` come as `RESOURCE_EXHAUSTED` with a `RetryInfo`, and as `UNAVAILABLE`.

The conformance suite makes the same cases as for REST. The parameters in `cases.yaml` are the fields of the request message by their names in JSON, with objects for messages. A binding with Google's library looks like this:

```go
func newClient(e conformance.Endpoint) (*asset.Client, error) {
	return asset.NewClient(e.Context(context.Background()), option.WithEndpoint(e.GRPC), option.WithAuthCredentialsFile(option.ServiceAccount, e.Auth.CredentialsFile))
}

"google.cloud.asset.v1.AssetService/ListAssets": func(ctx context.Context, c *asset.Client, in conformance.Input) (conformance.Output, error) {
	it := c.ListAssets(ctx, &assetpb.ListAssetsRequest{Parent: in.Query("parent"), PageSize: int32(in.Int("pageSize")), PageToken: in.Query("pageToken")})
	var page []*assetpb.Asset // one page: it.Next() until it.PageInfo().Remaining() is 0
	return conformance.Out(page, conformance.NextPage(it)), nil
},
```

- `e.GRPC` is `host:port`, over TLS or with insecure transport credentials.
- A client over REST has to send its calls through `e.Transport`, or its cases fail and say that the calls came past it. Google's constructors take it with `option.WithHTTPClient` and add no credential then, so the client signs in by itself. `token` below is an `oauth2.TokenSource`: `oauth2.StaticTokenSource(&oauth2.Token{AccessToken: e.Auth.Token})` for a fixed token, and for a service account that of `google.JWTConfigFromJSON` with the data of `e.Auth.CredentialsFile`, whose context has `oauth2.HTTPClient` with `e.Transport` too. With an API key, a `RoundTripper` around `e.Transport` adds `key` to the query.

```go
func newRESTClient(ctx context.Context, e conformance.Endpoint, token oauth2.TokenSource) (*asset.Client, error) {
	signedIn := &http.Client{Transport: &oauth2.Transport{Source: token, Base: e.Transport}}
	return asset.NewRESTClient(ctx, option.WithEndpoint(e.URL), option.WithHTTPClient(signedIn))
}
```

- The `ctx` that a binding gets names the case, so it goes into every call. `e.Context` gives such a context for a call outside of a binding. A client with a method `Close` is closed after each case, and a `Close` that panics or does not end fails that case.
- What a method streams is compared message by message, and each has to have an object of the `expect`. What a message has beside it stands under `fields`, by a path such as `*.time`, with a value for each object that has it, by its key: `fields: { "*.time": { depots/north/crates/open: "2026-01-10T08:00:00Z" } }`. An object whose key is left out does not have the field, and the case fails when it has. In protobuf a `null` says the same; an answer in JSON has to have the `null` itself.
- A stream can carry messages of other kinds, such as the `node_status` of Hubble beside its `flow`. When the object is a member of a `oneof` and a message has another member of it, that message is not compared, and a note of the case says which kinds there were and how many of each. The resource is then the member, such as `flow.Flow`, and not the message around it: of a resource that is the whole message every message is an object. A message that has no member at all fails the case.
- `notFound` shows that a handler looks whether a parent is there, and not that it lists what this one has. A case in `conformance/cases/` with a second parent shows that, with `empty: true` when it has nothing. Once the baseline has two parents, `harness init conformance` proposes one.
- A binding gives the messages of the client library as they are, alone, in a list, or in a map or a struct of its own.
- A case with a field mask is compared with what the mask leaves of the stored objects.
- When a field has its default value in every seeded object, no case can tell a handler that forgets it. Seed one object with another value, and look at `defaults` in `coverage.json`.

The fields of pages are `page_size`, `page_token` and `next_page_token`. Where the vendor has other names, `harness init emulator` writes them under `pages`, or says that a person has to: `{ cursor: startCursor, size: maxResults, next: /nextCursor }`.

### The scope

```
harness scope project --manifest scope.yaml --commit SHA --out emulator/scope.json [--operations ID,...]
harness scope check   --dir emulator                                               # no network
harness scope check   --manifest scope.yaml                                        # downloads the specifications
harness scope check   --dir emulator --manifest scope.yaml [--operations ID,...]   # no network
```

The keys of the plugin's configuration are in the plan as the plugin has them: lower-case words that are joined by `_` or `-`, such as `included-repositories`. That goes for `key` under `config`, for `configKeys` under `auth`, for `config` of a policy repo and for `config` in `e2e/plugin.yaml`. Two keys that differ only in `-` and `_` are refused as too alike. The parameters of a check keep `_`, because Rego reads them as `data.<key>`.

`scope project` copies into the plugin repo the part of the plan that the emulator needs. The plan's repo can be private and a plugin's CI has to read the scope, so `scope.json` holds operations, kinds of auth and faults, and nothing of the plan's checks or reasons.

When a plan has several emulator issues, each names its operations with `--operations`. They are written as the plan has them now, and the ones that are there already stay as they are. An operation that the plan no longer has goes. `--operations ""` names none, for an issue that only sets up the folder. A kind of auth whose token exchange is not in the scope yet is left out, because nothing could answer it. When no other kind is left, `scope.json` has it under `authPending`, and the emulator takes a token of its own until the exchange is there. An empty `auth` without it is a server that wants no sign-in, and is refused when `harness.yaml` says how clients sign in.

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
- `--coverage` says which operations of the scope have to be exercised with the verdict `ok` at least once: those with `use: read`, `all` of them, or `none`, the default. With `read` or `all`, a list of these operations with a next page that no call of the run asked for fails too, see [Running a client](#running-a-client). `harness run` takes the flag too.

A run with an exchange that nobody could judge, because the emulator did not answer for example, exits 3, whatever else is in it.

### Log levels

`run`, `proxy`, `dev` and `conformance run` take `--log-level debug|info|warn`. The verdicts, the exit code and the gate are the same at every level, and `report gate` judges the reports of each alike. A pipeline runs at `info` or `warn`.

- `info`, the default: no value of a request or an answer is written, neither to a file nor to the terminal. The transcript has a line for each exchange with the operation, the verdict, the findings, the method, the host, the status, the kind of sign-in, and the names of query parameters, headers and body fields. The path is the specification's, such as `/orgs/{org}`, and not the one that was sent. The fields are those that the specification declares; of others it says only how many there were, because an object can have data as its names, and `*` stands for such a name in the place of a finding.
- `warn`: the same files. The terminal has only failures and notes. The notes stay, because they say what was not checked. `proxy` and `dev` still print the address to use.
- `debug`: bodies, query values, paths and headers as they were sent, for use on your own machine. The run says that its reports are not for sharing, and so does `NOT-FOR-SHARING.txt` beside them. Hidden even here: `Authorization`, cookies, the headers and query parameters that the plan or the specification has for keys, `x-goog-api-key` whatever the plan says and the parameter `key` for a protobuf specification, what a token address is given and gives but for the grant, the scope, the audience and the life of the token (when such a body cannot be read, all of it), a body with a `client_secret` that went to an address nobody has, everything that the emulator made up as a credential, and every value with the shape of a JWT, of a private key, or of a credential of GitHub, GitLab, AWS, Google, Azure, Slack or Atlassian.

Two things are written at every level, because nobody could add the operation without them: the path of a call that matches no operation, and the name of a root field that a GraphQL schema does not have, such as `the schema has no Query.organisation`. The query of the path has names only, and in both what has the shape of a known token is taken out. A vendor whose paths hold a secret needs the operation in the plan before its reports are shared.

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
harness spec diff   --from emulator/spec.lock --to https://... --scope emulator/scope.json   # without --scope: every operation
```

`spec pin` downloads a specification over https and writes `spec.lock`, the subset and the index together. Only it writes them, and a file in `spec/` that the lock does not have is never replaced. The address must be one whose content does not change, such as a raw GitHub address with a commit or a tag. One that names a branch is refused. On GitHub `spec pin` asks what a name is, and when it cannot find out it refuses too; on GitLab, Bitbucket and in a gist only a commit is taken. The address stands in files that are committed, so it may hold no credential: no user, nothing behind `#`, and in its query only names that are known to be harmless, such as `ref` and `version`. That holds for every address that a command takes, on the command line, in `scope.yaml` or in `spec.lock`: any other ends with exit code 2 before anything is sent, and the message does not repeat what is wrong. With `--sha256`, the hash that the plan has, any other file is refused and nothing is written. `harness.yaml` has to be there first, because it names the schema of the vendor's errors, which goes into the subset too. A specification that has none needs `none: true` there.

A specification can also be a file: one that somebody wrote because the vendor has web pages only, or corrected. In the plan its `url` is a path from the root of the repo that the plan is in, which is at `plugins/<plugin>/scope.yaml` there, such as `plugins/plugin-x/contract/api.yaml`. `init emulator` and `scope check --manifest` find it from the plan. `spec pin`, `spec fetch` and `spec verify --upstream` need `--source-root`, the root of a checkout of that repo. The path may not leave the root, and no link is followed. `spec.lock` has the path and the hash. When the licence does not let the subset be committed, somebody who has the plugin's repo alone, such as its CI, cannot build it, and `spec pin` says so.

A specification is OpenAPI 3, as JSON or YAML, a GraphQL schema or a `.proto` file, and `spec pin` tells which from what is in it. A `.proto` file comes with all that it imports, from the same commit of the same repo, as one text with one hash. So its newest version, for `spec latest`, is the newest commit of the repo, and the subset has what the methods of the scope reach. Of a schema the subset has the root fields of the scope, the fields that an operation lists under `fields`, every leaf beside them, what leads through the pages of a connection, and what an interface or a union stands for. When that is more than 50 types, as with an interface for everything that has an id, the scope has to name what it reads of each. `@deprecated` is left out, because vendors put it where GraphQL forbids it.

A Smithy model, the form in which AWS publishes its APIs, can be compared with `spec diff` and not be pinned: `spec pin`, `init emulator` and `scope check --manifest` refuse one.

Whoever pins a specification states its licence. MIT, Apache-2.0, BSD, ISC, CC0-1.0, Unlicense and CC-BY-4.0 let the subset be committed. With any other one, and with `--no-vendor` for a plan that says `vendored: false`, git ignores it, and `spec fetch` builds it from the pinned address before the emulator is built.

The text of the licence goes with every subset that is committed, because the licences ask for that. `spec pin` looks for it at the root of the repo, at the commit of the address, for a specification on GitHub. For any other, or when it is not there, `--licence-text` gives its address, which may not name a branch either, or its path. For `init emulator` that is `--licence-text rest=https://...`, with the id of the specification. It has to be the whole text of that licence, without a condition that makes it another one, such as the Commons Clause. A subset that was committed before and may not be any more is taken away, because git goes on with a file that it knows. It goes on with it until `git rm --cached` took it out of the index too, so do that before `spec fetch` builds the subset again. Without the text nothing is pinned, and `spec verify` fails when it is gone or changed.

`spec verify` compares the files with each other and with their hashes. With `--upstream` it downloads the pinned specification and derives the files again, so a subset that was edited together with its hash fails too.

`spec latest` prints the address, the commit and the SHA-256 of the newest version. For a file on GitHub it asks which commit of the default branch touched the file last. The models of AWS are in `aws/api-models-aws`, with a folder for each version of a service, such as `models/sts/service/2011-06-15/`: there it looks for the newest folder first, so the address it prints can have another path than the one it was given.

`spec diff` compares two versions by their operations and shapes, and ignores descriptions and examples. It lists the operations that came and went, and what changed in the others: with `--scope` in the operations of the scope, under `scoped`, and without it in every operation that both versions have, under `unscoped`, since a plugin may use none of them. `compared` says which of the two it was, `scope` or `all`, and so does the first line of the text. It exits 0 when nothing changed in what was compared, 1 when something did, and 3 when a version cannot be read. So without a scope 0 means that whatever differs, if anything does, is named in `notes`. With one it says nothing of the other operations. A scope that has no operation of the specification, because none is built yet, compares every operation too, and a note says so.

An operation that cannot be compared, for example because a reference in it leads nowhere, is `undecided` and breaking when there is no scope, `notes` says why, and the others are compared all the same. When all operations together have more changes or more shapes than harness follows, there is no answer and the exit code is 3, in every format. With a scope that names it there is no answer, and the exit code is 3. `notes` also names each part that differs and is not compared, in at most 20 kinds: of an OpenAPI description the webhooks, callbacks, links, encodings, the scopes that a flow offers, extensions, and every key that harness does not know; of a GraphQL schema the directives for queries and for the schema itself, and the types that no operation leads to; of an AWS model the rules that find the host; of a protobuf specification every annotation that harness does not compare, by its name, such as `google.api.routing` or `google.longrunning.operation_info`, what `google.api.field_behavior` says beside `REQUIRED` in a request, `syntax` and `features`, extensions, and the services of imported files, the types and the resources that no operation leads to. Only what a reader needs, such as descriptions, examples, tags and `deprecated`, is never named.

Another address in `servers` is `body-changed` at `servers`. One more address harms nobody, and any other change breaks. The path of the first one is a part of the operation's own path. `query` and `additionalOperations` of OpenAPI 3.2 are compared like the other operations, and cannot be pinned yet.

`--json` prints the format of `contract/schemas/spec-diff.schema.json`. A change is `breaking` when a client or an emulator of the older version can be wrong now: something is gone, a request has to say more or may say less than before, or an answer differs in something that was there before. What is new in an answer is not breaking: a status, a media type, and a field or a header that may be missing. An operation that has another method or path now is listed as removed and as added. What the comparison does not understand counts as changed, and what it cannot judge as breaking. A change of a component is listed once for each body or answer, at the place nearest to its top.

Of a GraphQL schema it compares what the scope lets a query ask, and `at` is a coordinate: `Type.field`, `Type.field(argument:)`, `Input.field`, `Enum.VALUE`, `Union = Type` or `Type implements Interface`. Arguments and input types are parameters, and everything else is a field of the answer. A schema knows no HTTP, so the operations have no method and no path. `@deprecated` does not count. What any other directive means only the vendor knows, so a change of one is breaking, and one that is new, gone or defined otherwise is listed once by its name. Without a scope every field counts that a query or a mutation can reach, and a place is listed once, with the operation that leads to it in the fewest steps. Subscriptions are compared too.

Of a protobuf specification `at` is the full name of a field or of a value of an enum, such as `depot.v1.Crate.name`, or `rest` for the REST calls of a method. Everything in the request is a parameter, and everything in the answer a field. A field counts by all that its bytes and its JSON depend on: number, type, name, presence, default, and with which others it stands in a `oneof`. So does the message that it has, by its name. A method that has a stream now, or has none any more, is `operation-removed`. Of the annotations of googleapis these are compared: `google.api.http`, `default_host` (another one breaks), `oauth_scopes`, `REQUIRED` in a request, and which names of resources a field can have. One more REST call harms nobody, and neither does a new value of an enum, unless the enum is closed. Comments, numbers that are `reserved` and options for generated code or for a reader, such as `go_package`, `deprecated`, `method_signature` and `idempotency_level`, do not count, and neither does the declaration of an annotation, only what a specification says with it. A service in a file that is imported is not compared, and its operations are not listed.

Of a Smithy model (version 2, as JSON) an operation is called as in the model, such as `ListUsers`, and has a method and a path when the model says so. Every member of its input is a parameter, and every member of its output a field. `at` begins with `input`, `output` or an error with its status, and goes on with the names of the members: `input/filter/tagStatus`, `output/repositories/[]/repositoryArn`, `404 NoSuchEntityException/message`. `[]` is an item of a list, `{key}` and `{}` are a key and a value of a map. What a mixin or an `apply` statement adds counts as if it stood in the shape, and the name of a shape does not count, except where it is sent: for an error, and for the first element of an XML body.

- `body-changed` is what belongs to no member of the input: the protocol, the name or the version of the service where a request has it, its `endpointPrefix` and `arnNamespace`, which begin its host and its permissions, a prefix of the host, checksums and compression.
- `status-added` and `status-removed` are errors by status and name, those of the service included, and the status of a good answer. An error that has another status now is listed as both. Where the query protocol has another status for it than the others, both stand there, as in `400/409 QueueNameExists`.
- `security-changed` at `security` is about the ways to sign in, and at `permissions` about the actions that a policy has to allow.
- A limit, such as `length`, `range`, `pattern`, `enum` or `sensitive`, may become looser in what is sent. A pattern that is another one now counts as breaking, because nobody can tell which of two takes more. In an answer every change of a limit breaks, a new value of an enum included, and so does a new member of a union.
- `paginated` counts when an operation has another token for its pages, and when it gets or loses the trait. The last two do not count where both versions have the members for the tokens: then the pages are as they were, and only the word on them is new or gone.
- A trait in brackets behind the place, such as `input/Marker (httpQuery)`, says how a value is written. One that harness does not know stands there too, once for each operation, and always as breaking.
- These traits do not count: those for documentation and deprecation, for whoever writes a client (such as `idempotent`, `readonly` and `waitable`), for examples and tests, the rules that find the host (`smithy.rules` and `aws.endpoints`), of which a change is a note, what else `aws.api#service` says, and the descriptions of resources and condition keys. `specs/smithy_shapes.go` has the list.

A model that has no service or more than one, that refers to a shape it does not have, that has a type of shape nobody here knows, or in which something has another JSON form than the language gives it cannot be read, and `spec diff` exits 3. So it does when the shapes of a model refer to each other in more ways than it can follow, except that without a scope one operation that goes too far is only `undecided`. No model of AWS comes near that.

## Trying it

`internal/refemu` is a small emulator of a part of GitHub's API, written by hand on this repo's kit. The harness is tested against it. It has the organization `example-org` with three teams and three allowed addresses, in a REST and in a GraphQL API, and `--fault` plants one mistake in its answers, for the harness to find. An unknown name lists them.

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
| `spec/<id>.json`, `.graphql` or `.proto.txt` | The part of a specification that the scope needs | `harness` |
| `spec/<id>.index.json` | The names of every operation of the full specification | `harness` |
| `spec/<id>.licence.txt` | The licence of a specification of which a part is committed | `harness` |
| `harness.yaml` | What the vendor documents and its specifications leave out: hosts, the form of an error, rate limits, what the emulator stores, and what the parameters of pages hold, where their names do not tell | a person |

The emulator takes the kinds of auth that the plan lists, and only those: a token (`pat`, `bearer`), a GitHub App (`github-app`), a user with a password (`basic`), keys in headers of the vendor's own or in the query (`api-key`), an id with a secret for which a client gets a token (`oauth2-client-credentials`), and a private key with which a client signs a JWT (`jwt-bearer`). Which headers and parameters those are comes from the `securitySchemes` of the specification, where an operation can want several at once, or a key together with a token: then a request needs all of them. Where the specification does not say it, or says it wrong, `apiKeyHeaders: { X-Api-Key: "" }` in `harness.yaml` does, with what stands before the key, such as `{ Authorization: "SSWS " }`, and `apiKeyParams: [api_key]` for the query. When the plan says `api-key` and the operations name another way to sign in only, `harness init emulator` proposes the keys that the specification declares. The header of OAuth 1.0, whose parts are the keys and a signature, is not read. For a token the harness takes `Bearer`: a vendor that wants another word there, such as `Token`, has the kind `api-key` in the plan and `{ Authorization: "Token " }` here, and `harness init emulator` says so when the specification names such a word. In `Authorization` the letters of that word can be large or small. What a request needs beside the key stays as the specification has it. For a `protobuf` specification the key is in `x-goog-api-key` over gRPC and in `key` over REST, unless `harness.yaml` has other places. With an API of another format in the plan the places in `harness.yaml` are that one's, and where its specification names no way to sign in, `harness init emulator` asks for them. In such a parameter every value that the emulator did not make is a foreign credential, and it is hidden there at every [log level](#log-levels). A key in a cookie is not supported: a plan that needs one is refused, and where a request needs one beside something else, every run says that nobody looks for it. For a vendor that takes a key as the user of Basic there is `basicAuth: { keyAs: user, password: X }`. For one that has every request signed, with a key as the user and the signature as the password, there is `basicAuth: { user: key, password: signed }`. The client signs with `EMU_PASSWORD`, the user has to be the emulator's, and every run says that nobody checked the signature. A password with the shape of a real token still fails the run.

`{ Authorization: "" }` says that the key stands there alone. A client that sends `Bearer KEY` then breaks the form, `req.auth-shape`, because the vendor would refuse it. Where only the specification has the key in `Authorization`, and `harness.yaml` says nothing of it, any word before the key passes. `harness init emulator` says so.

**A server without sign-in (`auth: []`).** Many gRPC servers inside a cluster want no credential. The plan says so with an empty list. Then the emulator asks for none, `harness run` gives the client none (there is no `EMU_TOKEN`), and the suite has one case `valid` for each operation and none for a wrong credential. A client may send one all the same, and nothing looks at its form. The harness gave the client none, so whatever stands in `Authorization`, or in a header or a query parameter that the specification has for a key, came from outside: it is a foreign credential, unless the emulator made it. So is a real token wherever it stands. For a client that does not start without a token the plan has `bearer`. When the specification names a way to sign in, the run says that a client without a credential is not found.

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

**A signed JWT (`jwt-bearer`).** For clients that hold a private key and sign a JWT with it (RFC 7523), such as a Google service account. `harness.yaml` says what the vendor takes the JWT for:

```yaml
jwtBearer:
  uses: [bearer, grant]
  tokenUrl: https://oauth2.googleapis.com/token   # for grant and client
  credentialsFile: google-service-account         # the form of the file that a client gets; left out: the key alone
```

| `uses` | What the client sends | Who does it |
|---|---|---|
| `bearer` | The JWT itself, as the token of a call | Google's gRPC clients |
| `grant` | The JWT to the token address, and then the token that it got | Google's REST clients |
| `client` | The JWT in the place of its secret, when it asks for a token with client credentials | Okta's service apps |

The JWT has to be signed with RS256 and the emulator's key, name the client in `iss` and `sub`, and be good now and for at most an hour. It needs an `iat`, but for a client other than Google's that asks for a token, and an `nbf` counts when there is one. For the token address its `aud` is that address, the vendor's or the one of the run. For a call it has a `scope`, or an `aud` such as `https://cloudasset.googleapis.com/` with a host of a route; with `google-service-account` it has one of the two and not both. What is no such JWT is a violation. A JWT that the emulator's keys did not sign is a foreign credential wherever the proxy finds it, and such a request is not sent on. A JWT that an answer of this run had, such as the token of a page, is not foreign. The proxy looks into every header and cookie, binary metadata, the address and the body, also compressed with gzip, and there into text in base64. It does not look into other compression, such as br or zstd (the emulator does not read it either, so such a run fails for that), nor into base64 within base64 or a value that is escaped more than once. Google's REST clients leave `sub` out, and that is right for a grant with `google-service-account`. The harness has RS256 only, and no impersonation, no delegation to another user, no workload identity, no external accounts, no metadata server and no tokens bound to a certificate: a plan whose `configKeys` or `limits` ask for one is refused. An access token that an operator puts into the configuration is the kind `bearer`.

**A plugin with a Google service account.** Four settings are enough:

1. In the plan: `vendor.auth: [{ kind: jwt-bearer, configKeys: [credentials_file] }]`, with the plugin's own name for the setting.
2. In `emulator/harness.yaml`: the `jwtBearer` above, as it stands. A plugin that uses gRPC clients only can have `uses: [bearer]` and no `tokenUrl`.
3. In the plugin: the client is made by Google's constructor with its default credentials. A plugin that has a setting for the file gives it to `option.WithAuthCredentialsFile(option.ServiceAccount, path)`; without one the library reads `GOOGLE_APPLICATION_CREDENTIALS`, which `harness run` sets. The plugin adds the endpoint with `option.WithEndpoint` and nothing else: no `option.WithoutAuthentication`, no token of its own.
4. In a test with `kittest`:

```go
env := kittest.Start(t, emulator.Contract, emulator.Register)
t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", env.CredentialsFile) // or into the plugin's own setting
client, err := asset.NewClient(t.Context(), option.WithEndpoint(env.GRPC))
```

`token_uri` in that file is the address of the run, so the token call comes to the emulator by itself. In forward mode it is the vendor's, and the proxy stands before that. `harness dev` and `harness proxy` make such a file too, say where it is, and take it away when they end; for a client in another container set `TMPDIR` to a folder that both have, and `--public-url` to the address of the proxy there. The `token_uri` of the file beside `creds.json` leads nowhere. An emulator replaces only a file that an emulator wrote: when your own `service-account.json` is there it does not start. Never point a test to a service account of your own: the run fails with `req.foreign-credential`, or with an escape to the token address in the file, and nothing of the file is written.

A JWT ends an hour after it was signed; `POST /_emu/clock` with `{"advance": "1h"}` ends those that a call had before, and a new one is good. The hour of a JWT counts from its first use, so one that was signed before and is used for the first time after the clock moved is still good.

The harness has no authorization code, no refresh tokens and no password grant. A client that signs an assertion has the kind `jwt-bearer`. A plan that says `oauth2-client-credentials` and means one of them is refused by `harness scope check` and by `harness init emulator`: its `configKeys` tell, such as `refresh_token`, `redirect_uri` or `private_key`, or the operation that it names as `exchange`, when that wants a `code` or has another `grant_type`. When the specification declares another flow only, both say so in a note, since many specifications leave client credentials out.

`routes` says which specification answers for which address. The paths are those of the specification, with what its `servers` has before them. When the vendor's addresses begin with something that the specification does not say, such as `/v2`, a route has it as `basePath: /v2`. `harness init emulator` writes it when the plan's endpoint has such a path. GraphQL has one `path` instead of a prefix, which no schema says: `harness init emulator` guesses it from the endpoint, and says so. A call without it, or with it twice, is an `unknown-operation`, and the gate and `gap-report.json` name the operation that it is likely to be. The addresses that the harness gives out, `EMU_URL` and `Endpoint.URL`, stand for the vendor's host: the client puts the base path behind them, as its own configuration has it. A slash at the end of a path makes another path: a call that has one where the specification has none, or the other way round, is that operation with a violation that names the declared path.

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

A handler cuts a page with `kit.Page` where the answer is the list itself, and with `kit.List` where the list is inside an object. `kit.List` writes what leads to the next page to the place of `next`. A total has to be asked for, in every format, because the kit does not know which fields count the whole list:

```go
s.Handle("listUsers", func(r *kit.Request) (*kit.Response, error) {
	return kit.List(r, "/data/users", r.Store.List("user", ""), kit.WithTotal("/data/total_count"))
})
```

A place is a name, such as `users`, or a JSON pointer. For an answer that has the address of the next page inside the object, `kit.Cut` gives the items, the total and the cursor, and the handler writes the object. For GraphQL `gql.Connection` writes `totalCount` by itself.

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

AGPL-3.0, see `LICENSE`. `internal/refemu/spec/` holds a part of GitHub's REST API description, which is under the MIT licence in `internal/refemu/spec/rest.licence.txt`, and a part of its GraphQL schema, which is under CC-BY-4.0 in `internal/refemu/spec/graphql.licence.txt`. `internal/refemu/spec/NOTICE` says where that part is from.
