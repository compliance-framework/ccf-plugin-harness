# creds

<!-- Written by go generate ./internal/docs from the types in contract/. Do not edit. -->

The credentials of one start of an emulator, creds.json. The schema is [contract/schemas/creds.schema.json](../../contract/schemas/creds.schema.json).

`[]` stands for an item of a list, and `<name>` for a key that the writer chooses.

| Field | Value | Needed | Meaning |
|---|---|---|---|
| `token` | text | yes | May do everything. EMU_TOKEN has it |
| `bearer` | text | yes | A second one that may do everything |
| `app` | object | yes | For the auth github-app |
| `app.id` | integer, at least 1 | yes | The App's id, which its JWT names |
| `app.installationId` | integer, at least 1 | yes | The installation that a token is asked for |
| `app.keyFile` | text | yes | The private key, beside creds.json |
| `basic` | object |  | For the auth basic |
| `basic.user` | text | yes | The user, or the key of a vendor that wants it there |
| `basic.password` | text | yes | The password, or what the vendor wants beside a key; empty when that is nothing |
| `oauth2` | object |  | For the auth oauth2-client-credentials |
| `oauth2.clientId` | text | yes | What the client is called at the token address |
| `oauth2.clientSecret` | text | yes | Its secret, which is good at the token address only |
| `jwtBearer` | object |  | For the auth jwt-bearer |
| `jwtBearer.clientId` | text | yes | What a JWT has to name in iss and sub |
| `jwtBearer.keyId` | text | yes | The id of the client's key, for the kid of a JWT |
| `jwtBearer.keyFile` | text |  | The private key alone, as PEM |
| `jwtBearer.credentialsFile` | text |  | A file with all of them, in the form that the vendor's client libraries read |
| `aws` | object |  | For the auth sigv4 |
| `aws.accessKeyId` | text | yes | The id of the key, which every request has |
| `aws.secretAccessKey` | text | yes | The key itself, which no request has |
| `keys` | by name: text |  | For the auth api-key: the key of each header |
| `params` | by name: text |  | For the auth api-key: the key of each parameter in the query |
| `actors` | by name: text |  | The tokens of a scenario's actors, by name. One can stand in the place of the password or of a key |
| `instance` | text |  | The start of the emulator that made these: /_emu/info has the same |
