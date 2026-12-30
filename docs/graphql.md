# A GraphQL API

What is different for a vendor with GraphQL: the plan, what is judged, the resolvers and the suite.

An operation is a field of the root, such as `Query.organization`, and a request that asks for two is both. `EMU_GRAPHQL_URL`, `Endpoint.GraphQLURL` and `env.GraphQLURL` are the address. A vendor can have GraphQL alone or beside a REST API, with one emulator and one store for both.

## The plan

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

## What is judged

Every request is checked by the schema before the emulator gets it: the rules of GraphQL, and the variables.

That a vendor wants `first` or `last` of every connection no schema says, so a resolver has to want them, as `bounded` in `internal/refemu/handlers` does. A field that the vendor has and the scope lacks is `unscoped-operation`. In an answer every field is judged that the query asked for, and one that nobody asked for is wrong. So are a null that the schema forbids, and pages that do not fit together.

GraphQL tells of an error in the body, with the status 200, and a client that does not look there goes on with nothing. So an answer with `errors`, or with a null for the root field, exercises no operation, and a run does not pass when the last call of an operation ended with errors that nobody asked for.

`query-error` is the fault that asks for some. In a plugin's test `env.Refused("Query.organization")` says that the last call is meant to fail; that goes for a 401 of a REST API too.

## Resolvers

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

A plain field without a resolver is read from the object that it is on. When the object lacks it, or another field has no resolver, that is `not-implemented`, and the run fails and names the field.

The schema of a resource in `harness.yaml` can be a type, such as `schema: Team`. `Query.node` finds the stored object with that `id`, unless the emulator has a resolver for it.

`gql.Connection` makes the pages of a list, and `kit.FieldError` an error with the fields that the vendor has beside `message`. `s.Handle("Query.organization", ...)` answers a whole document instead.

## The conformance suite

In `cases.yaml` the arguments of the root field have their own names, and those of a field below it that the scope lists have its type and name before them:

```yaml
Query.organization:
  params: { login: example-org, Organization.teams.first: 50 }
  notFound: { login: no-such-org }
  expect: { resource: team, parent: example-org, at: /teams/nodes, as: { id: node_id } }
  paginate: { pageSize: 2, repeat: 5, resource: team }
```

`at` is needed only when more than one place of the answer can have the objects. `as` says which stored field a field of the answer is, for a store with the names of the REST API. Only the fields that the client asks for are compared. An operation with two lists gets a file in `conformance/cases/` for the second.

A binding is the plugin's client library, whose types can have the tags of `githubv4`, or `conformance.Query[client]` with the document as text. The value that a binding gives has the root field around it, as the answer has: `conformance.Out(struct{ Organization Organization }{org}, next)` for a client whose method gives the organization alone. A document of a binding asks for one operation.
