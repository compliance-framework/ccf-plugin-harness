# How a client signs in

Which ways to sign in the emulator takes, and what a person writes into `harness.yaml` for them.

The emulator takes the kinds of auth that the plan lists, and only those: a token (`pat`, `bearer`), a GitHub App (`github-app`), a user with a password (`basic`), keys in headers of the vendor's own or in the query (`api-key`), an id with a secret for which a client gets a token (`oauth2-client-credentials`), a private key with which a client signs a JWT (`jwt-bearer`), and a key with which a client of AWS [signs every request](aws.md#signatures-and-regions) (`sigv4`).

## API keys, and other words than Bearer

Which headers and parameters carry the keys comes from the `securitySchemes` of the specification, where an operation can want several at once, or a key together with a token: then a request needs all of them.

Where the specification does not say it, or says it wrong, `apiKeyHeaders: { X-Api-Key: "" }` in `harness.yaml` does, with what stands before the key, such as `{ Authorization: "SSWS " }`, and `apiKeyParams: [api_key]` for the query. When the plan says `api-key` and the operations name another way to sign in only, `harness init emulator` proposes the keys that the specification declares. The header of OAuth 1.0, whose parts are the keys and a signature, is not read.

For a token the harness takes `Bearer`: a vendor that wants another word there, such as `Token`, has the kind `api-key` in the plan and `{ Authorization: "Token " }` here, and `harness init emulator` says so when the specification names such a word. In `Authorization` the letters of that word can be large or small. What a request needs beside the key stays as the specification has it.

For a `protobuf` specification the key is in `x-goog-api-key` over gRPC and in `key` over REST, unless `harness.yaml` has other places. With an API of another format in the plan the places in `harness.yaml` are that one's, and where its specification names no way to sign in, `harness init emulator` asks for them. In such a parameter every value that the emulator did not make is a foreign credential, and it is hidden there at every [log level](log-levels.md).

A key in a cookie is not supported: a plan that needs one is refused, and where a request needs one beside something else, every run says that nobody looks for it.

## A key in Basic, and signed requests

For a vendor that takes a key as the user of Basic there is `basicAuth: { keyAs: user, password: X }`. For one that has every request signed, with a key as the user and the signature as the password, there is `basicAuth: { user: key, password: signed }`. The client signs with `EMU_PASSWORD`, the user has to be the emulator's, and every run says that nobody checked the signature. A password with the shape of a real token still fails the run.

## A key that stands alone in Authorization

`{ Authorization: "" }` says that the key stands there alone. A client that sends `Bearer KEY` then breaks the form, `req.auth-shape`, because the vendor would refuse it. Where only the specification has the key in `Authorization`, and `harness.yaml` says nothing of it, any word before the key passes. `harness init emulator` says so.

## A server without sign-in (`auth: []`)

Many gRPC servers inside a cluster want no credential. The plan says so with an empty list. Then the emulator asks for none, `harness run` gives the client none (there is no `EMU_TOKEN`), and the suite has one case `valid` for each operation and none for a wrong credential. A client may send one all the same, and nothing looks at its form.

The harness gave the client none, so whatever stands in `Authorization`, or in a header or a query parameter that the specification has for a key, came from outside: it is a foreign credential, unless the emulator made it. So is a real token wherever it stands.

For a client that does not start without a token the plan has `bearer`. When the specification names a way to sign in, the run says that a client without a credential is not found.

## OAuth 2.0 client credentials

Most vendors serve their token address on a host of its own and leave it out of their specifications. `harness.yaml` names it, and the rest has a default:

```yaml
oauth2:
  tokenUrl: https://auth.vendor.example/oauth/token
  clientAuth: [body]          # how the vendor takes the id and the secret: header (Basic), body (client_id, client_secret); default: both
  bodies: [form, json]        # default: form
  scopes: [read:things]       # only for a vendor that wants a scope: those that a client may ask for
  audience: api.vendor.example  # only for a vendor that wants one
  expiresIn: 3600             # seconds
```

`tokenUrl` can be left out when the specification has it in its `securitySchemes`. When it has a token address for another flow only, `harness init emulator` proposes that one and says so. When nothing says the address, it has to be written: until then `scope check --dir`, the suite, `harness run` and the emulator refuse the folder.

When the plan names an operation of the specification as `exchange`, that one gives the tokens. The kit answers in both cases, and an emulator registers no handler for it. In the reports the call is `oauth2/token`, or the operation of the plan, with `use: auth`.

A client gets its id, its secret and the token address from `EMU_CLIENT_ID`, `EMU_CLIENT_SECRET` and `EMU_TOKEN_URL`. In forward mode one with the vendor's token address fixed in its code gets there too. Its request is judged as RFC 6749 has it (4.4), and wrong ones get the errors of the RFC, such as `invalid_client`.

The API takes a token only that the token address gave, and only as long as it lasts. The secret in a call of the API is a violation, and an id, a secret or a token from elsewhere is a foreign credential, in a header and in a body.

To find a client that never gets a second token, start the emulator with a scenario that has `tokenLife`, such as `scenarios/short.yaml`, and `--scenario short`: `{ apiVersion: harness.ccf.dev/v1alpha1, kind: Scenario, metadata: { name: short, description: Tokens that run out }, extends: baseline, state: {}, tokenLife: 5s }`. `POST /_emu/clock` with `{"advance": "2h"}` ends the tokens from before at once. The token of a scenario's actor can stand in the place of the secret, and what the client gets for it may do what the actor may.

A client that gets no token, goes on with one that has run out, or has its two keys the wrong way round can end without an error. So with every kind of auth a run does not pass when the last call for a token failed, or when the last call of an operation got a 401 that no fault asked for. A client that gets a new token and calls again passes. How many tokens a client got, for how many calls, and how long they were good for is a note at the end of the run: one that asks for a token before every call works here, and a vendor can refuse it. `--fail-on none` leaves this out, and the conformance suite judges such calls case by case.

`harness init emulator` writes `oauth2` into `harness.yaml`. Where nobody says the address, look it up in the vendor's documentation.

## A signed JWT (`jwt-bearer`)

For clients that hold a private key and sign a JWT with it (RFC 7523), such as a Google service account. `harness.yaml` says what the vendor takes the JWT for:

```yaml
jwtBearer:
  uses: [bearer, grant]
  tokenUrl: https://oauth2.googleapis.com/token   # for grant and client
  credentialsFile: google-service-account         # the form of the file that a client gets; left out: the key alone
```

| `uses` | What the client sends | Who does it |
|---|---|---|
| `bearer` | The JWT itself, as the token of a call | Google's gRPC clients |
| `grant` | The JWT to the token address, and then the token that it got | Google's REST clients |
| `client` | The JWT in the place of its secret, when it asks for a token with client credentials | Okta's service apps |

The JWT has to be signed with RS256 and the emulator's key, name the client in `iss` and `sub`, and be good now and for at most an hour. It needs an `iat`, but for a client other than Google's that asks for a token, and an `nbf` counts when there is one. For the token address its `aud` is that address, the vendor's or the one of the run. For a call it has a `scope`, or an `aud` such as `https://cloudasset.googleapis.com/` with a host of a route; with `google-service-account` it has one of the two and not both.

What is no such JWT is a violation. A JWT that the emulator's keys did not sign is a foreign credential wherever the proxy finds it, and such a request is not sent on.

A JWT that an answer of this run had, such as the token of a page, is not foreign. The proxy looks into every header and cookie, binary metadata, the address and the body, also compressed with gzip, and there into text in base64. It does not look into other compression, such as br or zstd (the emulator does not read it either, so such a run fails for that), nor into base64 within base64 or a value that is escaped more than once. Google's REST clients leave `sub` out, and that is right for a grant with `google-service-account`.

The harness has RS256 only, and no impersonation, no delegation to another user, no workload identity, no external accounts, no metadata server and no tokens bound to a certificate: a plan whose `configKeys` or `limits` ask for one is refused. An access token that an operator puts into the configuration is the kind `bearer`.

## A plugin with a Google service account

Four settings are enough:

1. In the plan: `vendor.auth: [{ kind: jwt-bearer, configKeys: [credentials_file] }]`, with the plugin's own name for the setting.
2. In `emulator/harness.yaml`: the `jwtBearer` above, as it stands. A plugin that uses gRPC clients only can have `uses: [bearer]` and no `tokenUrl`.
3. In the plugin: the client is made by Google's constructor with its default credentials. A plugin that has a setting for the file gives it to `option.WithAuthCredentialsFile(option.ServiceAccount, path)`; without one the library reads `GOOGLE_APPLICATION_CREDENTIALS`, which `harness run` sets. The plugin adds the endpoint with `option.WithEndpoint` and nothing else: no `option.WithoutAuthentication`, no token of its own.
4. In a test with `kittest`:

```go
env := kittest.Start(t, emulator.Contract, emulator.Register)
t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", env.CredentialsFile) // or into the plugin's own setting
client, err := asset.NewClient(t.Context(), option.WithEndpoint(env.GRPC))
```

`token_uri` in that file is the address of the run, so the token call comes to the emulator by itself. In forward mode it is the vendor's, and the proxy stands before that. `harness dev` and `harness proxy` make such a file too, say where it is, and take it away when they end; for a client in another container set `TMPDIR` to a folder that both have, and `--public-url` to the address of the proxy there. The `token_uri` of the file beside `creds.json` leads nowhere.

An emulator replaces only a file that an emulator wrote: when your own `service-account.json` is there it does not start. Never point a test to a service account of your own: the run fails with `req.foreign-credential`, or with an escape to the token address in the file, and nothing of the file is written.

A JWT ends an hour after it was signed; `POST /_emu/clock` with `{"advance": "1h"}` ends those that a call had before, and a new one is good. The hour of a JWT counts from its first use, so one that was signed before and is used for the first time after the clock moved is still good.

## What the harness does not have

The harness has no authorization code, no refresh tokens and no password grant. A client that signs an assertion has the kind `jwt-bearer`. A plan that says `oauth2-client-credentials` and means one of them is refused by `harness scope check` and by `harness init emulator`: its `configKeys` tell, such as `refresh_token`, `redirect_uri` or `private_key`, or the operation that it names as `exchange`, when that wants a `code` or has another `grant_type`. When the specification declares another flow only, both say so in a note, since many specifications leave client credentials out.
