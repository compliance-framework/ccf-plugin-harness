# harness run

Runs one command, such as the tests of a plugin, and judges every call that it made to the emulator. Every flag is in [commands.md](commands.md#harness-run).

```
harness run --contract emulator --upstream http://127.0.0.1:18090 --creds creds.json --out DIR -- go test ./...
```

Start the emulator before or beside it: `harness run` waits 30 seconds for it. `--creds` names the file that this emulator wrote. When another one answers, such as an older one that still has the port, the run ends with exit code 3 before the command starts. `--out` must be a folder without the reports of another run. The proxy is started on free ports, and the flags of `harness proxy` go for it.

The command runs on this machine, with its network. A client that takes neither the address in `EMU_URL` nor the proxy in `HTTPS_PROXY` gets out, and no report has its calls. [`harness e2e run`](e2e.md#what-the-plugin-can-reach) runs the plugin in a network without a way out.

## For a real plugin: --coverage read

A run of a real plugin should have `--coverage read`. It means what it means for [`harness report gate`](report-gate.md): the run fails when an operation that the plan reads was never exercised, or when an answer said that there is a next page and no call asked for it. Without it both are at most a note, and the exit code is 0 for a plugin that reads the first 100 of 150 objects and passes them all. The default is `none`, because a client that is tried with a failure rightly stops in the middle of a list, and one test seldom calls everything. `run.json` says what the run was held to.

## What the command finds in its environment

The command gets its environment with these changes:

| Variable | Value |
|---|---|
| `EMU_URL` | The address to use as the vendor's, with a `/` at its end |
| `EMU_GRAPHQL_URL` | The same for GraphQL |
| `EMU_GRPC_ENDPOINT` | The same address as `host:port`, for a client of gRPC and for `option.WithEndpoint` of a Google client, gRPC or REST. Only when the folder has a `protobuf` specification |
| `EMU_TOKEN` | The emulator's token, when `--creds` names its credentials and the plan's auth has a kind that takes one: `pat`, `bearer` or `github-app` |
| `EMU_APP_ID`, `EMU_INSTALLATION_ID`, `EMU_APP_KEY_FILE` | The same for the auth `github-app` |
| `EMU_USER`, `EMU_PASSWORD` | The same for the auth `basic` |
| `EMU_CLIENT_ID`, `EMU_CLIENT_SECRET`, `EMU_TOKEN_URL` | The same for the auth `oauth2-client-credentials`, and the address to use as the vendor's token address |
| `GOOGLE_APPLICATION_CREDENTIALS`, `EMU_CREDENTIALS_FILE` | The same for the auth `jwt-bearer` with `credentialsFile: google-service-account`: the path of a service account file for this run, which is gone when the command has ended |
| `EMU_CLIENT_ID`, `EMU_CLIENT_KEY_FILE`, `EMU_CLIENT_KEY_ID`, `EMU_TOKEN_URL` | The same for the auth `jwt-bearer` without `credentialsFile`: the client, its private key as PEM, the id of the key, and the address to use as the vendor's token address, when there is one |
| `EMU_KEY_<NAME>`, `EMU_API_KEY` | The same for the auth `api-key`: the key of each header, such as `EMU_KEY_X_API_KEY`, or of each parameter in the query, such as `EMU_KEY_API_KEY` for `api_key`, and the one key when there is only one. Google's API key has two places, `EMU_KEY_X_GOOG_API_KEY` over gRPC and `EMU_KEY_KEY` over REST, and is one key |
| `AWS_ENDPOINT_URL`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_REGION`, `AWS_DEFAULT_REGION` | The same for the auth `sigv4`: the address, the key, and `us-east-1` for a client that names no region |
| `AWS_CONFIG_FILE`, `AWS_SHARED_CREDENTIALS_FILE`, `AWS_EC2_METADATA_DISABLED` | For the auth `sigv4`: `/dev/null`, `/dev/null` and `true`, so that no profile and no machine in AWS gives the client a real key |
| `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY` | The second listener: a trap, or the way in with `--mode forward` |
| `NO_PROXY` | This machine |
| `SSL_CERT_FILE`, `GODEBUG` | What a client has to trust in forward mode, and for TLS to the endpoint |
| `GCE_METADATA_HOST` | The second listener: a Google client without credentials asks the metadata server past the proxy variables |
| `GOOGLE_API_USE_CLIENT_CERTIFICATE`, `GOOGLE_API_USE_MTLS_ENDPOINT`, `GOOGLE_CLOUD_DISABLE_DIRECT_PATH` | `false`, `never`, `true`: they close other ways to Google |
| `*_EMULATOR_HOST` | Removed: an emulator of somebody else would answer |
| `GOPROXY` | `off`. For a `go` command the modules are downloaded first |
| Every other `AWS_*`, and every name that speaks of a credential: with a word such as `TOKEN`, `KEY`, `SECRET`, `PASSWORD`, `PASS`, `PAT`, `AUTH`, `SESSION`, `BEARER`, `COOKIE`, `OTP` or `CREDENTIALS`, as in `GH_TOKEN` and `DD_APP_KEY` | Removed, unless `--keep-env` names them |

The command must read these, because the port is another one in every run. The trap works for clients that honour the proxy variables, as Go's default transport does.

## How a run ends

When the gate passes and the command fails, `harness run` exits 4, and `run.json` has the command's own code. The line before says how many exchanges there were: a run without one passes too, unless `--coverage` asks for more.

A command that never started, that a signal ended, or that was running when somebody stopped the harness made only a part of its calls: that run is not judged, with exit code 3, also when `report gate` reads its folder later. What the command started and left behind is ended with it.

## The note about fields that no answer had

A run judges what the specification says, and many say little: a field that is not `required` can be missing, and a filter can be ignored, without a finding. So the last lines name, for each operation that was exercised, the fields that the specification declares and that no answer had, up to 20 of them; `coverage.json` has all as `unanswered`. `/errors/*` stands for everything in a list or an object that was always empty.

This is a note and changes no exit code, because a vendor can leave out such a field.

protobuf does not send a number that is 0 or a `false`: `defaults` in `coverage.json` has the fields that always had such a value in the answers, and `unsure` those that a request has to have and that one can have been sent without.

With `--manifest` the fields that the plan's policies read come first and are all named, and a path of the plan that fits no declared field is told.

An answer of GraphQL has only what the query asks for, so there the lines name nothing but what the plan reads: a field that no query asked for, or that was null in every answer, and a path to which the fields of the scope do not lead.

The conformance suite is what checks this, because it compares each answer with what the emulator holds. A green run without a green suite shows that the client and the emulator keep to the specification, and not that the emulator answers right.

## The note about pages that nobody asked for

A client that never asks for the next page breaks no specification either, and reads a part. So one note names each operation with a list that no call read to its end: a right answer said that there is a next page, and no call of the run asked for it, and for GraphQL the connection too: `a next page that no call asked for: teams/list, Query.organization (Team.members)`.

An answer says it with a `Link`, and beside the list with a cursor, an address such as `next` or `links.next`, a field such as `has_more`, or a total that is larger than what the pages had so far. Of GraphQL it is `hasNextPage`, when the query asks for it. What stands in another object does not count, because it can belong to something else: `next: /response_metadata/next_cursor` under `pages` in `harness.yaml` names such a place.

When no answer says it where the harness looks, and no call asks for a later page, another note says that nobody looked, `nobody looked for a next page: users/list`, and `coverage.json` has `nextUntold`. That one never fails a gate.

`coverage.json` has the ones that nobody asked for as `nextUnasked`. A call counts for its own list, however it ends. Which list that is tells what an answer gave to go on with: a call that has the address of the next page, or the cursor, goes on with the list of that answer, whatever else it says. So a client may follow an address that says more than its first call did, send a cursor without its filter, or count a filter such as `since` anew for each page. When two lists have the same cursor and the call does not say of which it is, it counts for one of them, and a call that is sent again after a refused one counts for the same list.

Where no answer gave it, as with the number of a page or an offset, a list is what a request asks for beside the page and its size: `/members?role=admin` and `/members?role=member` are two, and so are those of two organizations. Two times in a filter that are less than two minutes apart are the same there. A later page can also say more than the first, such as the id of a snapshot, when the answers of its list had that value beside the items. Any other parameter that is new makes another list: a snapshot that comes in a header of an answer is not known, and the list counts as unread.

Of GraphQL a list is the connection with its own arguments. Inside of several objects, such as the members of each team, the cursors tell whose list it is: a client that goes on with the one of a team by its cursor has to do so for each team that the same query found to have a next page, whether the teams came in one answer, on several pages or with a query for each. Two queries are the same when their texts are, apart from values, cursors and aliases. When nobody goes on with a cursor of the first query, and each team is read again with another one, the second is the one that has to be followed. That a team was left out there as a whole is not found.

A plugin that stops early on purpose is named too, unless the plan has [`stopsEarly`](scope.md#stop-before-the-end-of-a-list). An operation with `pagination: none` in the plan is left out.

## Judge by the whole plan

With `--manifest scope.yaml` the run is judged by the whole plan and not by the operations that the emulator has so far. The emulator's scope is not compared with anything then, only its `spec.lock`.
