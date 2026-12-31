# harness conformance run, harness init conformance

Shows that an emulator answers as the vendor would. Every flag is in [commands.md](commands.md#harness-conformance-run).

```
harness conformance run --dir emulator [--suite DIR] [--out DIR] [--json]
```

## What it checks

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
| `<op>/effect/signedRegion` | For a service of AWS: a request that is signed for another region gets something else. See [An API of AWS](aws.md#conformance) |
| `<op>/fault/<kind>` | The library gets over a rate limit or a failure of the server, or says so, within 30 seconds |
| `<op>/error/not-found`, `<op>/error/errors` | For GraphQL: what is not there gives an error or a null, and an answer with `errors` and the status 200 gives an error of the library |
| `<token op>/error/401`, `<op>/error/401/expired`, `<op>/error/401/unsigned` | For client credentials: a wrong secret gives no token, and a token that has run out, or none at all, gives no answer |
| `<token op>/renewed` | For client credentials: the library gets another token when the first has run out, by `expires_in` or after a 401 |

In a clone of this repo you can try it on `internal/refemu`:

```sh test
go run ./cmd/harness conformance run --dir internal/refemu
```

```text output
131 of 131 cases passed
8 of 8 operations were exercised
```

## Begin a suite

```
harness init conformance --dir emulator > proposal.yaml
harness init conformance --from-emulator emulator --out DIR
```

The first proposes an object for every operation from the vendor's own examples, for `scenarios/baseline.yaml`. What does not fit the schema is repaired, and each repair is named. A GraphQL schema has no examples, so for its operations there is none. A `.proto` file has none either: there every field whose absence a client could not see gets a value that is made up, and the proposal says so and names the others. For a service of AWS the values are made up too.

The second writes an empty suite that is a module of its own, for somebody who checks an emulator without a look at its suite. When the bindings use a client library, run `go get` for it and then `go mod tidy` in the module: without the second the suite does not build and says `missing go.sum entry`. `conformance run --suite DIR` runs it.

## More cases, and how a run ends

More files in `conformance/cases/` have the form of `cases.yaml`. Each adds `valid` and `error/404` cases, and `paginated` when it says so, with the name of the file at the end, and it counts for `optional` and `effect`.

The exit code is 1 when a case fails, when the bar does, or when an operation was never exercised. The suite has to be built with the emulator in `--dir`; one that is built with another copy is refused with exit code 2.

A client of which nothing comes to the emulator is given up after 10 seconds, or after 3 when it tried another address: the case says which, and the other cases of that operation with the same credential are not tried. When `go test` would stop the suite at its time limit, the cases that are left fail with that reason, and the results of the others are written.

A run that passes ends with notes, each once and with its operations: first what can be a mistake of the emulator or of the client and has to be looked at, then what no case looked at. `go test` shows the notes of each case with `-v` only.

## Show that every parameter has an effect

An emulator that takes a filter and ignores it breaks no specification. So every optional parameter that a binding reads, but for those of pages, needs a written case with an `expect` that shows its effect, or a line under `unchecked` in `cases.yaml` with the reason why there is none. So does every required parameter of the path and the query, because an emulator that answers with one organization whoever is asked for breaks no specification either.

Its effect is shown by a `notFound` that changes this parameter alone, or by a case in `cases/` that has another value of it, everything else as it was, the optional ones too, and another `expect`. `notFound` is one set of parameters, or a list of them for an operation with several required ones. Without any of these the run fails and names the parameter and the ways out, with the line for `cases.yaml`.

What counts are the objects that `expect` points at, and their order. What stands beside them, such as the filter repeated, a total or an id of the request, shows nothing. A parameter that changes only that goes under `unchecked`. One that is unchecked can still have a value in a case, which then only has to be taken.

`conformance.HTTP`, the binding without a library, counts as one that reads every parameter; the parameters that another binding never reads are named, and fail nothing.

An optional parameter without which the vendor answers with an error, such as one of two that can name the same thing, is treated like a required one: the error shows that it has to be there, and not that its value is looked at. Either a `notFound` changes it alone, or another case has a second value and another `expect`.

## Say where the objects are: expect

An operation that is read needs an `expect` too. `where` and `fields` take the name of a field, or a path such as `attributes.status` for one inside an object. The objects are looked for in the answer itself, in its only list, or, for one with a `key`, in the field that has the schema of the resource. `at: /data` says where they are when none of that fits. It can say `empty: true`, for a filter that nothing fits, when another case of the operation has objects.

Each item of a list can have the stored object inside, with something of its own beside it, as in `[{ "since": "2026-01-10", "user": { "name": "u1" } }]`. Then `at` is the place in an item, and `fields` has what stands beside each object, by a path that begins with `*.`, with a value for each object by its key. The key is written as in a scenario: that of an object with a parent has the parent's before it, as in `example-org/team-1`, and not `team-1` alone.

```yaml
    expect: { resource: user, at: /user, fields: { "*.since": { u1: "2026-01-10", u2: "2026-01-12" } } }
```

Every item is compared then, with its own value. An object whose key is left out does not have the field. Without `fields` a note names what was not compared. With a `key`, and a place such as `/0/user`, only that one item is looked at.

What a case that passed did not look at, what is unchecked and what is not used is in `conformance.json` and in the last lines of the output.

## Operations whose status is the answer

Some operations have no body to compare, because their status is the answer: whether somebody is a member, whether a repository has a star, whether alerts are turned on. They have `answers` in the place of `expect`, with the parameters that lead to each status, put over `params`:

```yaml
  repos/check-vulnerability-alerts:
    params: { owner: example-org }
    answers: { 204: { repo: app }, 404: { repo: quiet } }
    notFound: { owner: no-such-org }
```

A status can have a list of such sets. It is one that the specification or the plan has for the operation, or else the suite does not start and names those that there are.

A listed 404 is an answer, so a library that makes a `false` of it is right, in the case for `notFound` too. For any other request, such as one with another value of an optional parameter, it is an error as before.

Two statuses whose parameters differ in one of them show that the emulator looks at that one, and two with the same parameters are refused, also in two files, or with those of an `expect`. So is a 401, which is about the credential. Each of these requests is asked twice, and with one credential it has to get the same status in the whole run.

An operation that needs no parameters, such as whether something is turned on for the account, has only one answer in the baseline. It lists the others with the same parameters, `answers: { 204: {}, 404: {} }`: one of them has to come, and for each other one the case passes with a note that nothing was asked for it. Where the operation can give an object too, the `404: {}` stands beside `expect`.

The vendor's answer can depend on the credential: a request that gets 204 with one kind of `auth` and 404 with another is asked again with both, in turns, and when each kind keeps its status the case passes with a note that names them. For an operation with a required parameter, or with `expect` beside `answers`, the suite cannot tell this apart, and such an emulator fails. The library still meets the 404, which is played.

The baseline should have the good answer, because without one the operation was never exercised. The suite uses the baseline only. A scenario in which the thing is off has the other answer for a run of the plugin.

The cases that need any valid request take the first set of the lowest status, and `notFound` is put over that one. An operation that gives an object with 200 and nothing with 204 has both: `params` and `expect` for the 200, and `answers` for the 204. A status below 400 for which the specification declares a body is refused under `answers`.

What the client makes of a status is not compared, and a note says so. `init conformance` proposes the form for each operation whose good answers all have no body.

## What the client library makes of an answer

The value that a binding gives is compared with the answer. The fields of the answer that its type lacks are told, up to 20 for each operation, and all are in `conformance.json` as `unmapped`.

A field that the type has, and neither the answer nor the specification, is a note of the case, beside the fields of the same object that the type lacks: a name that is written wrong in the type is one of each, and the plugin reads an empty value there. It fails nothing, because a library can have fields that a specification forgets. A field with `omitempty` is not seen, and then only what the type lacks is told.

A list often has fewer fields than the item, so a binding can list, read each item by itself, and give what it has of both. A field that the answer of the list does not have is then looked for in the other answers of the same case, for the same object: the one with the same key, or the one that was asked for with that key. The `expect` of the cases says which resource an operation answers with, and the key is that of `harness.yaml`; over GraphQL it is the `id`.

When none of them has the field, and an answer that nothing ties to the object has it with the same value, such as the team of a person, the case passes with a note that names the field and the operation. What the list has is always compared with the list.

A client that signs in as soon as it is made has the error for a wrong credential in `NewClient`. That is right in the cases that are for such an error, and a note says that the binding was not asked then.

## What a green suite does not show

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
