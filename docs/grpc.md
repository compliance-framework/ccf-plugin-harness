# A gRPC API

What is different for a vendor with gRPC, such as Google: the plan, the plugin, the handlers and the suite.

An operation is a method, such as `google.cloud.asset.v1.AssetService/ListAssets`, and the specification is the vendor's `.proto` file. The harness has single calls and streams of answers. A method that takes a stream of requests is refused by `spec pin` and by `scope check`.

## The plan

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

## The plugin

A plugin that uses Google's constructors needs nothing but its endpoint setting: `option.WithEndpoint(os.Getenv("EMU_GRPC_ENDPOINT"))`, over TLS and with credentials as in production. A constructor for REST, such as `NewRESTClient`, takes the same address, for methods that have `google.api.http`. A client that is made with grpc-go dials it with `credentials.NewTLS(nil)`, or with insecure transport credentials. In a plugin's test the address is `env.GRPC`, and in forward mode a client with its own host works too.

## What is judged

Every message is read by the specification. An unknown field, a number that an enum does not have, a missing field that `google.api.field_behavior` calls `REQUIRED`, a name that fits no pattern of its resource, and a call without `grpc-status` are violations.

An error exercises no operation, as with REST: its code is judged by the status that Google gives it, such as 404 for `NOT_FOUND`, so `errors` in the plan has those numbers.

A field without presence that an answer leaves out arrives as empty, 0 or false, and no client can tell. `coverage.json` therefore lists such fields that had their default in every answer, and the run names them in a note.

## Handlers

A handler reads and writes objects in protobuf's JSON form: names such as `assetType`, enums by name, and numbers of 64 bits as text.

```go
s.Handle("google.cloud.asset.v1.AssetService/ListAssets", func(r *kit.Request) (*kit.Response, error) {
	return kit.List(r, "assets", r.Store.List("asset", "")) // the page, and nextPageToken
})
```

Many answers also say how many items the whole list has, such as `total_size`. The kit writes that when the handler names the field: `kit.List(r, "keyRings", rings, kit.WithTotal("totalSize"))`. Without it the field is 0, and the suite says that `/totalSize is not the number of objects`.

`r.Body` is the request, over gRPC and over REST alike. `kit.JSON(200, object)` is an answer, `kit.Stream(objects...)` that of a method that streams, and `kit.Mask(r, object)` keeps what `read_mask` names. `kit.NotFound()` and the others give the code of their status, `kit.Code("FAILED_PRECONDITION", message)` any other.

An answer that the message cannot hold is not sent: the run says which field is wrong, and is not judged. The faults `rate-limit` and `server-error` come as `RESOURCE_EXHAUSTED` with a `RetryInfo`, and as `UNAVAILABLE`.

## The conformance suite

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

## Pages

The fields of pages are `page_size`, `page_token` and `next_page_token`. Where the vendor has other names, `harness init emulator` writes them under `pages`, or says that a person has to: `{ cursor: startCursor, size: maxResults, next: /nextCursor }`.
