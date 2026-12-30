# Log levels

What of a request and of an answer is written down, and what never is.

`run`, `proxy`, `dev` and `conformance run` take `--log-level debug|info|warn`. The verdicts, the exit code and the gate are the same at every level, and `report gate` judges the reports of each alike. A pipeline runs at `info` or `warn`.

- `info`, the default: no value of a request or an answer is written, neither to a file nor to the terminal. The transcript has a line for each exchange with the operation, the verdict, the findings, the method, the host, the status, the kind of sign-in, and the names of query parameters, headers and body fields. The path is the specification's, such as `/orgs/{org}`, and not the one that was sent. The fields are those that the specification declares; of others it says only how many there were, because an object can have data as its names, and `*` stands for such a name in the place of a finding.
- `warn`: the same files. The terminal has only failures and notes. The notes stay, because they say what was not checked. `proxy` and `dev` still print the address to use.
- `debug`: bodies, query values, paths and headers as they were sent, for use on your own machine. The run says that its reports are not for sharing, and so does `NOT-FOR-SHARING.txt` beside them. Hidden even here: `Authorization`, cookies, the headers and query parameters that the plan or the specification has for keys, `x-goog-api-key` whatever the plan says and the parameter `key` for a protobuf specification, what a token address is given and gives but for the grant, the scope, the audience and the life of the token (when such a body cannot be read, all of it), a body with a `client_secret` that went to an address nobody has, everything that the emulator made up as a credential, and every value with the shape of a JWT, of a private key, or of a credential of GitHub, GitLab, AWS, Google, Azure, Slack or Atlassian.

## What is written at every level

Two things are written at every level, because nobody could add the operation without them: the path of a call that matches no operation, and the name of a root field that a GraphQL schema does not have, such as `the schema has no Query.organisation`. The query of the path has names only, and in both what has the shape of a known token is taken out. A vendor whose paths hold a secret needs the operation in the plan before its reports are shared.

The levels are about what the harness writes. What your own command prints under `harness run` goes to the terminal as it is.

## In tests, and in an emulator

A conformance suite and `kittest` compare with all values, in memory. Under `go test` the variable `HARNESS_LOG_LEVEL` sets the level of their reports and of their reasons, where `[value]` stands for something that was sent or that came back. What the specification wants is said at every level, such as `minimum: 1` or `enum: one of all, admin, member`.

An emulator that is built with the kit has `--log-level` too: below `debug` its log does not say what the error of a handler says.
