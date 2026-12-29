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

`harness run` starts a proxy of its own on free ports, runs one command behind it, and judges what the command called. The emulator has to be running: `harness run` waits 30 seconds for it. It takes the flags of `harness proxy`. `--out` must be a folder without the reports of another run.

The command gets its environment with these changes:

| Variable | Value |
|---|---|
| `EMU_URL` | The address to use as the vendor's, with a `/` at its end |
| `EMU_GRAPHQL_URL` | The same for GraphQL |
| `EMU_TOKEN`, `EMU_APP_ID`, `EMU_INSTALLATION_ID`, `EMU_APP_KEY_FILE` | The emulator's credentials, when `--creds` names them |
| `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY` | The second listener: a trap, or the way in with `--mode forward` |
| `NO_PROXY` | This machine |
| `SSL_CERT_FILE`, `GODEBUG` | What a client has to trust in forward mode |
| `GOPROXY` | `off`. For a `go` command the modules are downloaded first |
| `GH_TOKEN`, `GITHUB_TOKEN`, `AWS_*`, `GOOGLE_APPLICATION_CREDENTIALS`, and every name that ends in `_TOKEN`, `_SECRET` or `_API_KEY` | Removed, unless `--keep-env` names them |

A command must read these and use no fixed port. The trap works for clients that honour the proxy variables, as Go's default transport does.

When the gate passes and the command fails, `harness run` exits 4, and `run.json` has the command's own code. The line before says how many exchanges there were: a run without one passes too, unless `report gate --coverage` asks for more. A command that never started, that a signal ended, or that was running when somebody stopped the harness made only a part of its calls: that run is not judged, with exit code 3, also when `report gate` reads its folder later. What the command started and left behind is ended with it.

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

The emulator makes throwaway credentials when it starts, and `--creds` names the file that it wrote them to. What counts is whose a credential is, and not which header carries it. A value that the emulator made, or a JWT that its App's key signed, is accepted anywhere. `req.foreign-credential` is raised in two cases:

- In the header that the scope's kind of auth uses, today `Authorization`, for every value that the emulator did not make, with any scheme or none.
- In any other header, in a cookie, in the query, in the path or in the body, for a value with the shape of a token of GitHub, GitLab, AWS, Slack or Atlassian, or of a private key. Another unknown value there does not fail the run.

It fails the run under every gate, the request is not sent on, the client gets a 401, and the value is written nowhere.

Only the harness's own addresses are answered by the proxy itself: `GET /_harness/ready` is 200 when the emulator answers and has the same contract files, and 503 with the reason otherwise. The emulator's admin API, `/_emu/`, cannot be reached through the proxy.

The proxy has a second listener, `--forward`, for a client that has it as its `HTTPS_PROXY`. `--mode` says what it is for:

- `endpoint`, the default: a trap. A client that has the proxy's address as the vendor's never comes there, so every connection to it is an escape, also to one of the vendor's own hosts. That is how a plugin that redirects one of its clients and forgets another is found.
- `forward`: a way in, for a client whose hosts are fixed. A connection to a host of the host map is answered, over HTTP/1.1 or HTTP/2. Any other host is an escape.

An escape gets a 403, dials nothing, and fails the run under every gate.

For `forward` the client has to trust `ca.pem` in `--out`: the certificates that this machine trusts, and one that was made for this run. Its key is never written, it is valid for a day, and it can sign for the hosts of the host map only.

A run in which somebody opened a connection and nobody could read what came is not judged, with exit code 3: a path that is not escaped, a client that refuses `ca.pem` (`tls-failed`), or one that connects to a host and asks it nothing (`tunnel-without-request`). A call that a client takes back while it waits for the answer is none of these. One that it takes back earlier can be: when no other call went to that host (`tunnel-without-request`), and when the client left in the middle of a request body (`request-incomplete`).

When the proxy is stopped, with an interrupt or SIGTERM, it judges the run as `harness report gate` does and exits with that code. A client that still waits for an answer then gets it, for up to 100 seconds; when the emulator takes longer, the run is not judged. A call whose client gave up has two seconds more. When there is no answer by then, it is recorded as `client-gone`: it exercises nothing and does not fail the run, and what was wrong with its request counts as ever.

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
- With `--manifest`, the plan is checked before anything is built from it: the hash of every specification, that every operation is in it, that an error status it does not list has an `errorDocs`, and that every field that comes from one REST operation is in that operation's answer.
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

`run` and `proxy` take `--log-level debug|info|warn`. The verdicts, the exit code and the gate are the same at every level, and `report gate` judges the reports of each alike. A pipeline runs at `info` or `warn`.

- `info`, the default: no value of a request or an answer is written, neither to a file nor to the terminal. The transcript has a line for each exchange with the operation, the verdict, the findings, the method, the host, the status, the kind of sign-in, and the names of query parameters, headers and body fields. The path is the specification's, such as `/orgs/{org}`, and not the one that was sent. The fields are those that the specification declares; of others it says only how many there were, because an object can have data as its names, and `*` stands for such a name in the place of a finding.
- `warn`: the same files. The terminal has only failures and notes. The notes stay, because they say what was not checked. `proxy` still prints the address to use.
- `debug`: bodies, query values, paths and headers as they were sent, for use on your own machine. The run says that its reports are not for sharing, and so does `NOT-FOR-SHARING.txt` beside them. Hidden even here: `Authorization`, cookies, what a token address is given and gives but for the grant, the scope, the audience and the life of the token (when such a body cannot be read, all of it), a body with a `client_secret` that went to an address nobody has, everything that the emulator made up as a credential, and every value with the shape of a JWT, of a private key, or of a token of GitHub, GitLab, AWS, Slack or Atlassian.

One thing is written at every level: the path of a call that matches no operation, because nobody could add the operation without it. Its query has names only, and what has the shape of a known token is taken out. A vendor whose paths hold a secret needs the operation in the plan before its reports are shared.

The levels are about what the harness writes. What your own command prints under `harness run` goes to the terminal as it is.

### Specifications

```
harness spec pin    --dir emulator --spec rest --url https://... --version V --licence MIT --licence-source https://...
harness spec pin    --dir emulator              # again, after scope.json changed
harness spec fetch  --dir emulator              # build the subsets whose licence does not let them be committed
harness spec verify --dir emulator [--upstream] # scope, lock, subset and index agree
harness spec latest --url https://...           # the newest version behind an address
harness spec diff   --from emulator/spec.lock --to https://... --scope emulator/scope.json
```

`spec pin` downloads a specification over https and writes `spec.lock`, the subset and the index together. Only it writes them. The address must be one whose content does not change, such as a raw GitHub address with a commit or a tag. One that names a branch is refused. On GitHub `spec pin` asks what a name is, and when it cannot find out it refuses too; on GitLab, Bitbucket and in a gist only a commit is taken. The address stands in files that are committed, so it may hold no credential: no user, nothing behind `#`, and in its query only names that are known to be harmless, such as `ref` and `version`. With `--sha256`, the hash that the plan has, any other file is refused and nothing is written. `harness.yaml` has to be there first, because it names the schema of the vendor's errors, which goes into the subset too. A specification that has none needs `none: true` there.

Whoever pins a specification states its licence. MIT, Apache-2.0, BSD, ISC, CC0-1.0, Unlicense and CC-BY-4.0 let the subset be committed. With any other one, and with `--no-vendor` for a plan that says `vendored: false`, git ignores it, and `spec fetch` builds it from the pinned address before the emulator is built.

The text of the licence goes with every subset that is committed, because the licences ask for that. `spec pin` looks for it at the root of the repo, at the commit of the address, for a specification on GitHub. For any other, or when it is not there, `--licence-text` gives its address, which may not name a branch either. It has to be the whole text of that licence, without a condition that makes it another one, such as the Commons Clause. A subset that was committed before and may not be any more is taken away, because git goes on with a file that it knows. It goes on with it until `git rm --cached` took it out of the index too, so do that before `spec fetch` builds the subset again. Without the text nothing is pinned, and `spec verify` fails when it is gone or changed.

`spec verify` compares the files with each other and with their hashes. With `--upstream` it downloads the pinned specification and derives the files again, so a subset that was edited together with its hash fails too.

`spec latest` prints the address, the commit and the SHA-256 of the newest version. For a file on GitHub it asks which commit of the default branch touched the file last.

`spec diff` compares two versions by their operations and shapes, and ignores descriptions and examples. It lists the operations that came and went, and with `--scope` every change of the scoped ones. It exits 0 when nothing changed, 1 when something did, and 3 when a version cannot be read. `--json` prints the format of `contract/schemas/spec-diff.schema.json`. A change is `breaking` when a client or an emulator of the older version can be wrong now: something is gone, a request has to say more or may say less than before, or an answer differs in something that was there before. What is new in an answer is not breaking: a status, a media type, and a field or a header that may be missing. An operation that has another method or path now is listed as removed and as added. What the comparison does not understand counts as changed, and what it cannot judge as breaking. A change of a component is listed once for each body or answer, at the place nearest to its top.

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
| `harness.yaml` | What the vendor documents and its specifications leave out: hosts, the form of an error, rate limits | a person |

The plan itself is a plugin's `scope.yaml`, which lives in another repo. `contract.ParseManifest` reads it.

The contract also has the formats of what comes next in this repo, and of the files that plugin and policy repos keep for it: scenarios, conformance cases, `e2e/plugin.yaml`, and the results of a conformance run and of an end-to-end run.

A run writes these to its `--out` folder. How much stands in them is a matter of the [log level](#log-levels):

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
