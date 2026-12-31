# coverage

<!-- Written by go generate ./internal/docs from the types in contract/. Do not edit. -->

What a run exercised of the scope, coverage.json. The schema is [contract/schemas/coverage.schema.json](../../contract/schemas/coverage.schema.json).

`[]` stands for an item of a list, and `<name>` for a key that the writer chooses.

| Field | Value | Needed | Meaning |
|---|---|---|---|
| `read` | object | yes | The operations that the plugin calls to collect |
| `read.scoped` | integer, at least 0 | yes | How many operations the scope has for this use |
| `read.exercised` | integer, at least 0 | yes | Operations with at least one exchange that ended ok and below 400, and with every scoped field in an answer |
| `read.missing` | list: text | yes | The others |
| `auth` | object | yes | Those that turn a credential into a token |
| `auth.scoped` | integer, at least 0 | yes | How many operations the scope has for this use |
| `auth.exercised` | integer, at least 0 | yes | Operations with at least one exchange that ended ok and below 400, and with every scoped field in an answer |
| `auth.missing` | list: text | yes | The others |
| `seed` | object | yes | Those that write, which the plugin never calls |
| `seed.scoped` | integer, at least 0 | yes | How many operations the scope has for this use |
| `seed.exercised` | integer, at least 0 | yes | Operations with at least one exchange that ended ok and below 400, and with every scoped field in an answer |
| `seed.missing` | list: text | yes | The others |
| `operations` | list: object | yes | Every operation of the scope, with what the run did with it |
| `operations[].op` | text | yes | The operation |
| `operations[].use` | `read`, `auth`, `seed` | yes | What it is for, as in the scope |
| `operations[].ok` | integer, at least 0 | yes | Exchanges with the verdict ok and a status below 400, and for GraphQL with an answer that is neither null nor beside errors; only these exercise the operation |
| `operations[].other` | integer, at least 0 | yes | All others that were judged, so also a declared error |
| `operations[].pagesFollowed` | integer, at least 0 | yes | Requests that ended ok and asked for a page after the first |
| `operations[].nextUnasked` | list: text |  | The lists of which a right answer said that there is a next page, while no call of the run asked for it: of GraphQL the connections, as Type.field, and otherwise the operation itself. Never of one with pagination: none, nor in the run of a conformance suite |
| `operations[].stopsEarly` | text |  | Why the plugin does not read each list of it to the end, as the plan says. Then a next page that nobody asked for is no failure |
| `operations[].lists` | list: object |  | The lists of which a right answer had the first page and said whether there is a next one. Those that differ only in the path are one |
| `operations[].lists[].list` | text | yes | Of GraphQL the connection, as Type.field, and otherwise the operation itself |
| `operations[].lists[].with` | text |  | The names of the parameters that a request had beside the page and its size. Never a value |
| `operations[].lists[].read` | integer, at least 1 | yes | How many there were with different values |
| `operations[].lists[].paged` | integer, at least 0 | yes | Of how many of them an answer said that there is a next page |
| `operations[].nextUntold` | boolean |  | The operation has pages, no right answer said whether there is a next one where the harness looks, and no call of the run asked for one |
| `operations[].statuses` | list: integer | yes | Every status that an answer had, each once |
| `operations[].fieldsMissing` | list: text | yes | GraphQL: scoped fields that no right answer had. A null is none |
| `operations[].unanswered` | list: text |  | Fields that the specification declares and that no answer had; with a * at its end, a list or an object that nothing was ever in |
| `operations[].untold` | boolean |  | The specification declares no field of its answers, so nothing tells what was missing in them |
| `operations[].read` | list: text |  | Those of them, and of defaults, that the plan's policies read, when the run had the plan |
| `operations[].defaults` | list: text |  | protobuf: fields that had their default value in every answer, where the wire does not tell a value from a field that the emulator forgot |
| `operations[].unsure` | list: text |  | protobuf: fields that a request has to have, and that one was sent without or with a value that is 0 or false, which look the same on the wire |
| `neverHit` | list: object |  | The faults of the scenario that hit no call, when the emulator could be asked at the end of the run |
| `neverHit[].kind` | `rate-limit`, `secondary-rate-limit`, `server-error`, `status`, `latency`, `disconnect`, `query-error` | yes | query-error is for GraphQL: the status 200, errors, and no data |
| `neverHit[].op` | text | yes | An operation's id, or * for all |
| `neverHit[].where` | by name: text, number or boolean |  | Only calls whose parameters have all of these values, such as { repo: app }. For REST a parameter is one of the path or the query, for GraphQL an argument, and for protobuf a field of the request. Without it every call of the operation is meant |
| `neverHit[].times` | integer, at least 0 |  | How many calls it hits; 0 is all. With where only the calls that fit count, here and for after |
| `neverHit[].after` | integer, at least 0 |  | How many calls of its operation it leaves alone first. Every call counts, also one that another fault answers |
| `neverHit[].status` | integer, 400 to 599 |  | For server-error and status |
| `neverHit[].code` | text |  | For server-error and status: the vendor's own code of the error, such as access_denied, where one status has several. It stands for {{.Code}} in the errorEnvelope. For protobuf it is the name of a gRPC code that has this status, such as FAILED_PRECONDITION |
| `neverHit[].resetIn` | text |  | For rate-limit |
| `neverHit[].retryAfter` | text |  | For secondary-rate-limit |
| `neverHit[].delay` | text |  | For latency. A little longer than the client's timeout is enough: the proxy goes on with a call whose client has gone, until the run ends |
