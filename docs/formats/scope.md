# scope

<!-- Written by go generate ./internal/docs from the types in contract/. Do not edit. -->

The operations an emulator has, emulator/scope.json. The schema is [contract/schemas/scope.schema.json](../../contract/schemas/scope.schema.json).

`[]` stands for an item of a list, and `<name>` for a key that the writer chooses.

| Field | Value | Needed | Meaning |
|---|---|---|---|
| `apiVersion` | `harness.ccf.dev/v1alpha1` | yes | The version of the format |
| `kind` | `EmulatorScope` | yes | What the file is |
| `plugin` | text | yes | The plugin that the emulator is for |
| `manifest` | object | yes | The plan this was projected from |
| `manifest.commit` | text | yes | Of the repo with the plan |
| `manifest.sha256` | text | yes | Of the scope.yaml |
| `operations` | list: object | yes | What the emulator has to answer, as far as it is built |
| `operations[].id` | text | yes | The operationId; for GraphQL, Query.&lt;field> or Mutation.&lt;field>; for protobuf, &lt;package>.&lt;Service>/&lt;Method>; for smithy, the name of the operation |
| `operations[].spec` | text | yes | The id of its specification in spec.lock |
| `operations[].use` | `read`, `auth`, `seed` | yes | read: the plugin calls it to collect. auth: it gives a token for a credential. seed: a write of the vendor's own API, which the plugin never calls |
| `operations[].docs` | text | yes | The vendor's page about it |
| `operations[].pagination` | `none`, `link-header`, `cursor-param`, `page-param`, `graphql-connection` | yes | How a client gets the next page: by the Link header, by a cursor or an id from the answer, by a number that it counts itself, or by the connections of GraphQL. none: nobody looks for one |
| `operations[].stopsEarly` | text |  | Why the plugin does not read every list of this operation to its end, such as: newest first, until older than 90 days. Then a next page that nobody asked for is a note with this reason, and no failure. Only with pages |
| `operations[].fields` | list: text |  | GraphQL only: each selected Type.field whose type is an object, an interface or a union |
| `operations[].errors` | list: integer, 400 to 599 | yes | Every error status the vendor documents, in the specification or in prose |
| `requests` | object | yes | Operations whose requests are judged in a way of their own |
| `requests.tokenExchange` | by name: text |  | By kind of auth, the operation that turns its credential into a token |
| `auth` | list: text | yes | The kinds of credential the emulator accepts: pat, bearer, github-app, basic, api-key, oauth2-client-credentials, jwt-bearer or sigv4. Empty: the vendor's server wants none, unless authPending has a kind |
| `authPending` | list: text |  | Only while auth is empty: the kinds of the plan that wait for the operation that gives their token. Until then the emulator takes a token of its own |
| `faults` | list: `rate-limit`, `server-error` | yes | The faults whose status counts as documented for every operation |
