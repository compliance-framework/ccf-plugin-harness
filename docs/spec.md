# harness spec

Pins the vendor's specification, checks what is pinned, and compares versions. Every flag is in [commands.md](commands.md#harness-spec-pin). The fields of `spec.lock` are in [formats/spec-lock.md](formats/spec-lock.md).

```
harness spec pin    --dir emulator --spec rest --url https://... --version V --licence MIT --licence-source https://...
harness spec pin    --dir emulator              # again, after scope.json changed
harness spec pin    --dir emulator --manifest scope.yaml   # as the plan has it: address, hash, version and licence
harness spec fetch  --dir emulator              # build the subsets whose licence does not let them be committed
harness spec verify --dir emulator [--upstream] # scope, lock, subset and index agree
harness spec latest --url https://...           # the newest version behind an address
harness spec diff   --from emulator/spec.lock --to https://... --scope emulator/scope.json   # without --scope: every operation
```

## spec pin: pin a version

`spec pin` downloads a specification over https and writes `spec.lock`, the subset and the index together. Only it writes them, and a file in `spec/` that the lock does not have is never replaced.

The address must be one whose content does not change, such as a raw GitHub address with a commit or a tag. One that names a branch is refused. On GitHub `spec pin` asks what a name is, and when it cannot find out it refuses too; on GitLab, Bitbucket and in a gist only a commit is taken.

The address stands in files that are committed, so it may hold no credential: no user, nothing behind `#`, and in its query only names that are known to be harmless, such as `ref` and `version`. That holds for every address that a command takes, on the command line, in `scope.yaml` or in `spec.lock`: any other ends with exit code 2 before anything is sent, and the message does not repeat what is wrong.

With `--sha256`, the hash that the plan has, any other file is refused and nothing is written. `harness.yaml` has to be there first, because it names the schema of the vendor's errors, which goes into the subset too. A specification that has none needs `none: true` there.

## A specification of your own

A specification can also be a file: one that somebody wrote because the vendor has web pages only, or corrected. In the plan its `url` is a path from the root of the repo that the plan is in, which is at `plugins/<plugin>/scope.yaml` there, such as `plugins/plugin-x/contract/api.yaml`. `init emulator` and `scope check --manifest` find it from the plan. `spec pin`, `spec fetch` and `spec verify --upstream` need `--source-root`, the root of a checkout of that repo. The path may not leave the root, and no link is followed. `spec.lock` has the path and the hash. When the licence does not let the subset be committed, somebody who has the plugin's repo alone, such as its CI, cannot build it, and `spec pin` says so.

## Which formats there are, and what a subset has

A specification is OpenAPI 3, as JSON or YAML, a GraphQL schema, a `.proto` file or a Smithy model, and `spec pin` tells which from what is in it.

OpenAPI 3.0 wants every list to say what is in it, and some vendors leave that out. Such a list is one of anything, and in a parameter one of any texts. The subset stays as the vendor wrote it, and `spec pin` and `scope check` tell how many there are, because nothing checks what is in them.

A `.proto` file comes with all that it imports, from the same commit of the same repo, as one text with one hash. So its newest version, for `spec latest`, is the newest commit of the repo, and the subset has what the methods of the scope reach.

Of a schema the subset has the root fields of the scope, the fields that an operation lists under `fields`, every leaf beside them, what leads through the pages of a connection, and what an interface or a union stands for. When that is more than 50 types, as with an interface for everything that has an id, the scope has to name what it reads of each. `@deprecated` is left out, because vendors put it where GraphQL forbids it.

A Smithy model (version 2, as JSON) is the form in which AWS publishes the API of each service, in `aws/api-models-aws`. The id of an operation is its name in the model, such as `ListCertificates`. The subset is a model again: the service, the operations of the scope and the shapes that they lead to, without documentation, tests and the rules that find the host. The auth of such a plan is `sigv4`, and `harness.yaml` has no error envelope and no `rateLimit` for it, because the protocol says how errors look.

- So far a service can be pinned that speaks `awsJson1_0` or `awsJson1_1`, and any other is refused with the name of its protocol. Of several protocols the one counts that AWS's client for Go takes. An operation that streams is refused too.
- Nothing serves or judges such a specification yet, so an emulator that has one does not start.
- `scope check --manifest` finds a field of the plan by its name in the model or as a plugin writes it: `key_algorithm` is `KeyAlgorithm`. It may leave out what the answer is wrapped in, such as `Certificate`. When the plugin's input is flat, the path has one step, and a note names each that the answer does not have.

## Licences

Whoever pins a specification states its licence, by its name in the [list of SPDX](https://spdx.org/licenses/). With one of these the subset is committed:

| Licence | What goes with the subset |
|---|---|
| `Apache-2.0` | The licence's text, and in `spec/NOTICE` what the file `NOTICE` at the root of the vendor's repo on GitHub says, when there is one |
| `0BSD`, `BSD-2-Clause`, `BSD-3-Clause`, `BSL-1.0`, `CC0-1.0`, `ISC`, `MIT`, `MIT-0`, `PDDL-1.0`, `PostgreSQL`, `Unlicense` | The licence's text, in `spec/<id>.licence.txt` |
| `CC-BY-3.0`, `CC-BY-4.0`, `ODC-By-1.0`, `OGL-UK-3.0`, `Zlib` | The text, and a notice in `spec/NOTICE`: where it is from, its licence, and that it was cut |
| `CC-BY-SA-3.0`, `CC-BY-SA-4.0`, `EPL-2.0`, `LGPL-3.0-only`, `LGPL-3.0-or-later`, `MPL-2.0` | The same. The subset stays under this licence, and the rest of the repo under its own |
| `AGPL-3.0-only`, `AGPL-3.0-or-later`, `GPL-3.0-only`, `GPL-3.0-or-later` | The same. The emulator has the subset inside, so the repo has to be under a licence that goes with it. AGPL-3.0, that of CCF's own repos, does |

With any other licence, and with `--no-vendor` for a plan that says `vendored: false`, git ignores the subset, and `spec fetch` builds it from the pinned address before the emulator is built. That goes for a vendor that states no licence, for terms of the vendor's own, and for a licence that forbids changes or commercial use, such as CC-BY-ND and CC-BY-NC, or that does not go with AGPL-3.0, such as GPL-2.0-only.

A licence that is missing here can be added when its terms allow a changed copy for any use: with what it asks for in `contract/licences.go`, with phrases of its text in `specs/licence_text.go`, and in this table.

The text of the licence goes with every subset that is committed, because most licences ask for that. `spec pin` looks for it at the root of the repo, at the commit of the address, for a specification on GitHub.

For any other, or when it is not there, `--licence-text` gives its address, which may not name a branch either, or its path. For `init emulator` that is `--licence-text rest=https://...`, with the id of the specification. It has to be the whole text of that licence, without a condition that makes it another one, such as the Commons Clause. The [texts of SPDX](https://github.com/spdx/license-list-data/tree/main/text), at a commit, are such addresses, for a vendor whose own file only names the licence. The text of the LGPL there has that of the GPL behind it, which it is made of.

A subset that was committed before and may not be any more is taken away, because git goes on with a file that it knows. It goes on with it until `git rm --cached` took it out of the index too, so do that before `spec fetch` builds the subset again. Without the text nothing is pinned, and `spec verify` fails when it is gone or changed.

## spec verify: is it still what was pinned

`spec verify` compares the files with each other and with their hashes. With `--upstream` it downloads the pinned specification and derives the files again, so a subset that was edited together with its hash fails too.

In a clone of this repo you can try it on `internal/refemu`. No output means that all of it agrees:

```sh test
go run ./cmd/harness spec verify --dir internal/refemu
```

## spec latest: is there a newer version

`spec latest` prints the address, the commit and the SHA-256 of the newest version. For a file on GitHub it asks which commit of the default branch touched the file last. The models of AWS are in `aws/api-models-aws`, with a folder for each version of a service, such as `models/sts/service/2011-06-15/`: there it looks for the newest folder first, so the address it prints can have another path than the one it was given.

## spec diff: what changed between two versions

`spec diff` compares two versions by their operations and shapes, and ignores descriptions and examples. It lists the operations that came and went, and what changed in the others: with `--scope` in the operations of the scope, under `scoped`, and without it in every operation that both versions have, under `unscoped`, since a plugin may use none of them. `compared` says which of the two it was, `scope` or `all`, and so does the first line of the text.

It exits 0 when nothing changed in what was compared, 1 when something did, and 3 when a version cannot be read. So without a scope 0 means that whatever differs, if anything does, is named in `notes`. With one it says nothing of the other operations. A scope that has no operation of the specification, because none is built yet, compares every operation too, and a note says so.

An operation that cannot be compared, for example because a reference in it leads nowhere, is `undecided` and breaking when there is no scope, `notes` says why, and the others are compared all the same.

When all operations together have more changes or more shapes than harness follows, there is no answer and the exit code is 3, in every format. With a scope that names it there is no answer, and the exit code is 3.

`notes` also names each part that differs and is not compared, in at most 20 kinds: of an OpenAPI description the webhooks, callbacks, links, encodings, the scopes that a flow offers, extensions, and every key that harness does not know; of a GraphQL schema the directives for queries and for the schema itself, and the types that no operation leads to; of an AWS model the rules that find the host; of a protobuf specification every annotation that harness does not compare, by its name, such as `google.api.routing` or `google.longrunning.operation_info`, what `google.api.field_behavior` says beside `REQUIRED` in a request, `syntax` and `features`, extensions, and the services of imported files, the types and the resources that no operation leads to. Only what a reader needs, such as descriptions, examples, tags and `deprecated`, is never named.

### OpenAPI

Another address in `servers` is `body-changed` at `servers`. One more address harms nobody, and any other change breaks. The path of the first one is a part of the operation's own path. `query` and `additionalOperations` of OpenAPI 3.2 are compared like the other operations, and cannot be pinned yet.

### What breaking means

`--json` prints the format of `contract/schemas/spec-diff.schema.json`. A change is `breaking` when a client or an emulator of the older version can be wrong now: something is gone, a request has to say more or may say less than before, or an answer differs in something that was there before. What is new in an answer is not breaking: a status, a media type, and a field or a header that may be missing. An operation that has another method or path now is listed as removed and as added. What the comparison does not understand counts as changed, and what it cannot judge as breaking. A change of a component is listed once for each body or answer, at the place nearest to its top.

### GraphQL

Of a GraphQL schema it compares what the scope lets a query ask, and `at` is a coordinate: `Type.field`, `Type.field(argument:)`, `Input.field`, `Enum.VALUE`, `Union = Type` or `Type implements Interface`. Arguments and input types are parameters, and everything else is a field of the answer. A schema knows no HTTP, so the operations have no method and no path.

`@deprecated` does not count. What any other directive means only the vendor knows, so a change of one is breaking, and one that is new, gone or defined otherwise is listed once by its name.

Without a scope every field counts that a query or a mutation can reach, and a place is listed once, with the operation that leads to it in the fewest steps. Subscriptions are compared too.

### protobuf

Of a protobuf specification `at` is the full name of a field or of a value of an enum, such as `depot.v1.Crate.name`, or `rest` for the REST calls of a method. Everything in the request is a parameter, and everything in the answer a field. A field counts by all that its bytes and its JSON depend on: number, type, name, presence, default, and with which others it stands in a `oneof`. So does the message that it has, by its name. A method that has a stream now, or has none any more, is `operation-removed`.

Of the annotations of googleapis these are compared: `google.api.http`, `default_host` (another one breaks), `oauth_scopes`, `REQUIRED` in a request, and which names of resources a field can have. One more REST call harms nobody, and neither does a new value of an enum, unless the enum is closed.

Comments, numbers that are `reserved` and options for generated code or for a reader, such as `go_package`, `deprecated`, `method_signature` and `idempotency_level`, do not count, and neither does the declaration of an annotation, only what a specification says with it. A service in a file that is imported is not compared, and its operations are not listed.

### The models of AWS

Of a Smithy model (version 2, as JSON) an operation is called as in the model, such as `ListUsers`, and has a method and a path when the model says so. Every member of its input is a parameter, and every member of its output a field. `at` begins with `input`, `output` or an error with its status, and goes on with the names of the members: `input/filter/tagStatus`, `output/repositories/[]/repositoryArn`, `404 NoSuchEntityException/message`. `[]` is an item of a list, `{key}` and `{}` are a key and a value of a map. What a mixin or an `apply` statement adds counts as if it stood in the shape, and the name of a shape does not count, except where it is sent: for an error, and for the first element of an XML body.

- `body-changed` is what belongs to no member of the input: the protocol, the name or the version of the service where a request has it, its `endpointPrefix` and `arnNamespace`, which begin its host and its permissions, a prefix of the host, checksums and compression.
- `status-added` and `status-removed` are errors by status and name, those of the service included, and the status of a good answer. An error that has another status now is listed as both. Where the query protocol has another status for it than the others, both stand there, as in `400/409 QueueNameExists`.
- `security-changed` at `security` is about the ways to sign in, and at `permissions` about the actions that a policy has to allow.
- A limit, such as `length`, `range`, `pattern`, `enum` or `sensitive`, may become looser in what is sent. A pattern that is another one now counts as breaking, because nobody can tell which of two takes more. In an answer every change of a limit breaks, a new value of an enum included, and so does a new member of a union.
- `paginated` counts when an operation has another token for its pages, and when it gets or loses the trait. The last two do not count where both versions have the members for the tokens: then the pages are as they were, and only the word on them is new or gone.
- A trait in brackets behind the place, such as `input/Marker (httpQuery)`, says how a value is written. One that harness does not know stands there too, once for each operation, and always as breaking.
- These traits do not count: those for documentation and deprecation, for whoever writes a client (such as `idempotent`, `readonly` and `waitable`), for examples and tests, the rules that find the host (`smithy.rules` and `aws.endpoints`), of which a change is a note, what else `aws.api#service` says, and the descriptions of resources and condition keys.

A model that has no service or more than one, that refers to a shape it does not have, that has a type of shape nobody here knows, or in which something has another JSON form than the language gives it cannot be read, and `spec diff` exits 3. So it does when the shapes of a model refer to each other in more ways than it can follow, except that without a scope one operation that goes too far is only `undecided`.
