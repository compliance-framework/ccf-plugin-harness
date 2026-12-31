# harness

<!-- Written by go generate ./internal/docs from the types in contract/. Do not edit. -->

What the specifications leave out, emulator/harness.yaml. The schema is [contract/schemas/harness.schema.json](../../contract/schemas/harness.schema.json).

`[]` stands for an item of a list, and `<name>` for a key that the writer chooses.

| Field | Value | Needed | Meaning |
|---|---|---|---|
| `apiVersion` | `harness.ccf.dev/v1alpha1` | yes | The version of the format |
| `kind` | `HarnessConfig` | yes | What the file is |
| `routes` | list: object | yes | The host map: which specification answers for which address. Empty while the scope has no operation |
| `routes[].spec` | text | yes | The id of a specification in spec.lock |
| `routes[].hosts` | list: text | yes | The vendor's hosts that the specification describes. Forward mode answers for them |
| `routes[].prefix` | text |  | Every path below it |
| `routes[].path` | text |  | This path only |
| `routes[].basePath` | text |  | What the vendor's address has before the paths of the specification, such as /v2, when its servers do not say it |
| `routes[].endpointPrefix` | text |  | What the proxy's address has before the path, when two hosts share one |
| `errorEnvelope` | object |  | The form of the errors, for each specification that errorEnvelopes does not name |
| `errorEnvelope.schema` | text | yes | A schema of the specification, as #/components/schemas/&lt;name> |
| `errorEnvelope.template` | any | yes | The body of every error, such as { errors: ["{{.Message}}"] }. {{.Message}}, {{.Code}}, {{.DocsURL}} and {{.Status}} are filled in, in every text of it; it is no Go template. A text that is {{.Status}} or {{.Code}} alone becomes a number where the schema wants one |
| `errorEnvelope.codes` | by name: text |  | By status, what the vendor writes for {{.Code}} when a handler or a fault names no code, such as { 403: access_denied }. A status that is not here has its usual name without spaces, such as NotFound |
| `errorEnvelopes` | by name: object |  | By specification, for a vendor whose products have errors of different forms |
| `errorEnvelopes.<name>.schema` | text |  | As for errorEnvelope. A GraphQL specification has none: there the body has to be as the template has it |
| `errorEnvelopes.<name>.template` | any |  | As for errorEnvelope |
| `errorEnvelopes.<name>.codes` | by name: text |  | As for errorEnvelope |
| `errorEnvelopes.<name>.none` | boolean |  | The vendor gives its errors no form, so nothing judges their bodies beside the operation's own schema |
| `rateLimit` | object |  | Needed when the scope lists the fault rate-limit |
| `rateLimit.headers` | object | yes | The names of the headers with the budget of a client. The kit writes them |
| `rateLimit.headers.limit` | text | yes | The name of the header with how many calls a client has for each window |
| `rateLimit.headers.remaining` | text | yes | The header with how many of them are left |
| `rateLimit.headers.reset` | text | yes | The header with when the window ends, in seconds since 1970 |
| `rateLimit.headers.used` | text |  | The header with how many calls were made, when the vendor has one |
| `rateLimit.headers.resource` | text |  | The header with the name of the budget, when the vendor has several. The kit says core |
| `rateLimit.status` | integer, 400 to 599 | yes | The status of an answer to a client that has used up its budget |
| `rateLimit.secondary` | object |  | A second limit without a budget, for a vendor that has one. The fault secondary-rate-limit needs it |
| `rateLimit.secondary.status` | integer, 400 to 599 | yes | The status of such an answer, which comes with Retry-After |
| `rateLimit.secondary.documentationUrlSuffix` | text | yes | The part behind # in the documentation address of such an error, by which a client can tell it from the other limit |
| `requiredResponseHeaders` | list: text | yes | Headers that every answer of the vendor has |
| `undeclaredParams` | list: object | yes | Query parameters that the vendor documents outside its specification |
| `undeclaredParams[].op` | text | yes | The operation that takes it |
| `undeclaredParams[].name` | text | yes | The name of the parameter |
| `undeclaredParams[].docs` | text | yes | Where the vendor documents it |
| `answers` | list: object |  | Good answers whose body an OpenAPI specification leaves out, or has wrong |
| `answers[].op` | text | yes | The operation that answers so |
| `answers[].status` | integer, 200 to 299 | yes | The status of the answer. The specification has it |
| `answers[].name` | text | yes | The name of the schema, which none of the specification has: letters, digits, . - and _. A resource can have it as #/components/schemas/&lt;name> |
| `answers[].schema` | any | yes | What the body is, as a schema of OpenAPI. It can refer to those of the specification that the subset has |
| `answers[].docs` | text | yes | Where the vendor documents the answer |
| `answers[].instead` | text |  | Only where the specification has a body for it: what is wrong there, such as: has one rule, and the vendor sends a list of them. The schema then stands in its place |
| `corrections` | list: object |  | Single schemas that an OpenAPI specification has wrong, such as that of one field |
| `corrections[].spec` | text | yes | The id of the specification in spec.lock |
| `corrections[].at` | text | yes | Where the wrong schema is, as a JSON pointer below the schemas of the specification, such as #/components/schemas/&lt;name>/properties/&lt;field>, and with /items at its end for the items of a list. It goes for all that uses the schema |
| `corrections[].schema` | any | yes | What is right, as a schema of OpenAPI. It can refer to those of the specification that the subset has |
| `corrections[].instead` | text | yes | What is wrong, such as: is a text, and the vendor sends a number |
| `corrections[].docs` | text | yes | Where the vendor documents it |
| `apiKeyHeaders` | by name: text |  | For the auth api-key, where the specification does not say it: each header that carries a key, with what stands before the key, which is mostly nothing |
| `apiKeyParams` | list: text |  | The same for a key in the query: the names of its parameters |
| `basicAuth` | object |  | For the auth basic, where the vendor takes a key in the place of the user, or a signature in the place of the password |
| `basicAuth.keyAs` | `user` |  | The key is the user |
| `basicAuth.user` | `key` |  | With password: signed, the user is the key that a client signs its requests with |
| `basicAuth.password` | text |  | With keyAs, what the vendor wants beside the key, such as X; empty when it wants nothing. With user: key it is signed: a signature, which the harness does not check |
| `oauth2` | object |  | For the auth oauth2-client-credentials: where a client gets its token, and what the vendor wants for it |
| `oauth2.tokenUrl` | text |  | The vendor's token address, such as https://auth.vendor.example/oauth/token. It is left out where the specification says it, and where the plan names the operation as exchange |
| `oauth2.clientAuth` | list: `header`, `body` |  | How the vendor takes the client's id and secret: header is Basic, and body is client_id and client_secret (default: both) |
| `oauth2.bodies` | list: `form`, `json` |  | How the vendor takes the body (default: form). With exchange the specification says it |
| `oauth2.scopes` | list: text |  | For a vendor that wants a scope: those that a client can ask for. Each request has to have one or more of them, and no other |
| `oauth2.audience` | text |  | For a vendor that wants an audience: the one that each request has to have |
| `oauth2.expiresIn` | integer, 1 to 31536000 |  | How many seconds a token is good for (default: 3600) |
| `jwtBearer` | object |  | For the auth jwt-bearer: what the vendor takes a signed JWT for, and what a client gets |
| `jwtBearer.uses` | list: `bearer`, `grant`, `client` | yes | What the vendor takes the signed JWT for: bearer, as the token of a call; grant, in exchange for a token; client, in the place of the client's secret when it asks for a token |
| `jwtBearer.tokenUrl` | text |  | For grant and client: the vendor's token address, such as https://oauth2.googleapis.com/token |
| `jwtBearer.credentialsFile` | `google-service-account` |  | The form of the file that a client reads its credentials from; left out, it gets the key alone, as PEM |
| `resources` | list: object |  | What the emulator stores |
| `resources[].name` | text | yes | How scenarios, cases and handlers call it, such as team |
| `resources[].schema` | text |  | The schema of its objects, as #/components/schemas/&lt;name>, or a GraphQL type, or the full name of a protobuf message, or the id of a shape of a Smithy model, such as com.amazonaws.acm#CertificateDetail. A resource that is only the parent of others, and that no operation of the scope answers with, needs none |
| `resources[].key` | list: text | yes | The fields that name an object; they are joined with / |
| `resources[].parent` | text |  | The resource that its objects belong to. An object's key is then its parent's, a / and its own. The name of a protobuf message can begin with its parent's already, such as depots/north/crates/c-1, and is the key then |
| `resources[].own` | list: text |  | Fields that the schema does not have. Only handlers read them, and no answer may hold them |
| `pages` | by name: object |  | By operation, the parameters of its pages, where their names do not tell what they hold |
| `pages.<name>.page` | text |  | Holds the number of the page |
| `pages.<name>.offset` | text |  | Holds how many items come before the page |
| `pages.<name>.cursor` | text |  | Holds a text that the page before gave, and that means nothing to a client |
| `pages.<name>.lastId` | text |  | Holds the id of the last item that the client has. With numbers the next items are those with a larger id: a vendor that lists the newest first is not served by this, and its handler cuts the list itself |
| `pages.<name>.idField` | text |  | The field of an item that has the id for lastId (default: id) |
| `pages.<name>.size` | text |  | Holds how many items a page has |
| `pages.<name>.first` | integer, 0 to 1 |  | The number of the first page, where the specification does not show it: 0 or 1 (default: 1) |
| `pages.<name>.next` | text |  | Where an answer has what leads to the next page, as a JSON pointer such as /meta/page/after: the value for the parameter, or an address with it. The conformance suite follows it when it has no client library |
| `optionalSlashes` | list: object |  | Operations that the vendor answers with and without a slash at the end of the path, whichever of the two its specification has |
| `optionalSlashes[].op` | text | yes | The operation, of an OpenAPI specification |
| `optionalSlashes[].docs` | text | yes | Where the vendor documents it, or where its client library calls it so |
