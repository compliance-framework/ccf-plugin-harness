# harness.yaml

What the vendor documents and its specifications leave out. A person writes it, and `harness init emulator` proposes what it can. The fields are in [formats/harness.md](formats/harness.md), and how clients sign in is in [auth.md](auth.md).

## Addresses: routes

`routes` says which specification answers for which address. The paths are those of the specification, with what its `servers` has before them. When the vendor's addresses begin with something that the specification does not say, such as `/v2`, a route has it as `basePath: /v2`. `harness init emulator` writes it when the plan's endpoint has such a path.

A vendor can publish several files for one address, such as one for each group of its API. Each route then has as `prefix` what all paths of its file begin with, and a call goes to the longest prefix that fits. `harness init emulator` writes that, and stops when it does not tell the files apart.

GraphQL has one `path` instead of a prefix, which no schema says: `harness init emulator` guesses it from the endpoint, and says so. A call without it, or with it twice, is an `unknown-operation`, and the gate and `gap-report.json` name the operation that it is likely to be.

The addresses that the harness gives out, `EMU_URL` and `Endpoint.URL`, stand for the vendor's host: the client puts the base path behind them, as its own configuration has it.

A slash at the end of a path makes another path: a call that has one where the specification has none, or the other way round, is that operation with a violation that names the declared path.

Some vendors answer both, and their own client library sends what the specification does not have. `optionalSlashes` names such operations, each with a link that shows it. The calls of all others are judged as before:

```yaml
optionalSlashes:
  - { op: getCoreV1APIResources, docs: "https://vendor.example.com/docs/discovery" }
```

## Errors: errorEnvelope

The form of an error is there under `errorEnvelope`: a schema of the specification, and a `template` for the errors that the kit writes and for what every error has to have. The template is any JSON, such as `{ errors: ["{{.Message}}"] }` or `{ error: { code: "{{.Status}}", message: "{{.Message}}" } }`. In its texts `{{.Message}}`, `{{.Code}}`, `{{.DocsURL}}` and `{{.Status}}` are filled in, and a text that is `{{.Status}}` or `{{.Code}}` alone becomes a number where the schema wants one. `errorEnvelopes` has one for each specification that differs, or `none: true`. `harness init emulator` proposes a template that fits the schema, and says what to check.

Many vendors have a code of their own beside the status, and their clients decide by it: a 403 with `quota_exceeded` is no refusal. `{{.Code}}` in the template is its place, and `codes` has the usual one of each status:

```yaml
errorEnvelope:
  schema: "#/components/schemas/error"
  template: { code: "{{.Code}}", message: "{{.Message}}" }
  codes: { 401: not_authenticated, 403: access_denied, 404: not_found }
```

A handler gives another one with `kit.Coded(403, "quota_exceeded", "The quota is used up")`, and a scenario with [`code` in a fault](scenarios.md#faults). A status that `codes` does not have gets its usual name without spaces, such as `NotFound`.

## Answers that the specification leaves out or has wrong: answers

Some specifications have a good answer with its status and say nothing of its body. An answer with a body is then wrong, because nobody could tell a field with a wrong name from a right one. When the vendor documents the body elsewhere, describe it:

```yaml
answers:
  - op: files/get
    status: 200
    name: File
    docs: "https://vendor.example.com/docs/files"
    schema:
      type: object
      required: [file_name, content]
      properties:
        file_name: { type: string }
        content: { type: string }
```

From there on the answer is judged like any other, and a field that the schema does not have is wrong. Write all that the vendor documents, and not only what the plugin reads. The schema is one of OpenAPI, can refer to those that the subset has, and is `#/components/schemas/File` for `resources`. Where the specification has a body and it is wrong, such as one object where the vendor sends a list, `instead: "has one rule, and the vendor sends a list"` says so, and the schema stands in its place. Without it the emulator does not start. `scope check --manifest` names the operations of a plan whose specification says nothing of the body. One that is wrong it cannot know.

When a specification has a single field wrong, name the place of its schema under `corrections`, and all else stays as it is there:

```yaml
corrections:
  - spec: rest
    at: "#/components/schemas/Member/properties/access_level"
    schema: { type: integer }
    instead: "is a text, and the vendor sends a number"
    docs: "https://vendor.example.com/docs/members"
```

It goes for every answer and every resource that uses the schema. `/items` at the end of `at` is for the items of a list, and `/allOf/1/properties/access_level` for a field in the second part of an `allOf`. The place has to be in the subset, and a wrong one is refused. The pinned specification and its hash stay as they are.

## Pages: pages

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

## Pages in a handler

A handler cuts a page with `kit.Page` where the answer is the list itself, and with `kit.List` where the list is inside an object. `kit.List` writes what leads to the next page to the place of `next`. A total has to be asked for, in every format, because the kit does not know which fields count the whole list:

```go
s.Handle("listUsers", func(r *kit.Request) (*kit.Response, error) {
	return kit.List(r, "/data/users", r.Store.List("user", ""), kit.WithTotal("/data/total_count"))
})
```

A place is a name, such as `users`, or a JSON pointer. For an answer that has the address of the next page inside the object, `kit.Cut` gives the items, the total and the cursor, and the handler writes the object. For GraphQL `gql.Connection` writes `totalCount` by itself.
