# harness proxy

Stands between a client that you start yourself and the emulator, and gives each call a verdict. `harness run` and `harness dev` have the same proxy inside, so what this page says goes for them too. Every flag is in [commands.md](commands.md#harness-proxy).

```
harness proxy --contract emulator --upstream http://127.0.0.1:18090 --creds creds.json --out DIR [--listen 127.0.0.1:18080]
```

A client uses the proxy's address as the vendor's. The proxy sends every request to the emulator, and gives the emulator's answer back as it is. It opens no connection to any other address: `--upstream` has to be on this machine, or on a private network with `--allow-private-upstream`, and it is resolved once.

## The verdicts

Every exchange gets the first verdict of these that holds:

| Verdict | Meaning |
|---|---|
| `unknown-operation` | The call is in no pinned specification |
| `unscoped-operation` | It is in the specification and not in the scope |
| `not-implemented` | The emulator has no handler for it, and says so with the header `X-Emulator-Gap` |
| `request-violation` | The client sent what the specification forbids |
| `response-violation` | The emulator answered what the specification forbids |
| `ok` | |

## Credentials

The emulator makes throwaway credentials when it starts, and `--creds` names the file that it wrote them to: `creds.json` in the folder it was started in, or where its `--creds-out` says, with `app-key.pem` beside it.

The files of an emulator that ran before go first thing when one starts, so a `creds.json` that comes after that is the new one. `harness run` waits for the emulator to answer before it reads the file; `harness proxy` reads it at once, so start it when the emulator is up. When one of the files is somebody else's, such as the real key of an App, it stays: the emulator writes none, names the file and ends with exit code 2.

What counts is whose a credential is, and not which header carries it. A value that the emulator made, or a JWT that its App's key signed, is accepted anywhere. `req.foreign-credential` is raised in two cases:

- In `Authorization` and in every header that carries a key of the scope's auth, for every value that the emulator did not make, with any scheme or none. Of `basic` that is the user as well as the password.
- In any other header, in a cookie, in the query, in the path or in the body, for a value with the shape of a credential of GitHub, GitLab, AWS, Google, Azure, Slack or Atlassian, or of a private key, as it is or in base64, and also in a body that is compressed with gzip, of which the first 10 MiB are unpacked. Another unknown value there does not fail the run.

It fails the run under every gate, the request is not sent on, the client gets a 401, and the value is written nowhere.

## What the proxy answers itself

Only the harness's own addresses are answered by the proxy itself: `GET /_harness/ready` is 200 when the emulator answers, has the same contract files and is the one that wrote `--creds`, and 503 with the reason otherwise. The emulator's admin API, `/_emu/`, cannot be reached through the proxy.

## The second listener: a trap, or a way in

The proxy has a second listener, `--forward`, for a client that has it as its `HTTPS_PROXY`. `--mode` says what it is for:

- `endpoint`, the default: a trap. A client that has the proxy's address as the vendor's never comes there, so every connection to it is an escape, also to one of the vendor's own hosts. That is how a plugin that redirects one of its clients and forgets another is found.
- `forward`: a way in, for a client whose hosts are fixed. A connection to a host of the host map is answered, over HTTP/1.1 or HTTP/2. Any other host is an escape.

An escape gets a 403, dials nothing, and fails the run under every gate. The first one of each host is told on standard error at once, because a client of gRPC tries again until its deadline and can seem to hang.

## TLS and certificates

The port of the endpoint speaks HTTP/1.1 and HTTP/2, with TLS and without. Its certificate is for `127.0.0.1`, `::1` and `localhost`. A client in another container reaches the proxy by another name, such as `proxy`, its service in compose: give that with `--name proxy`, once for each name, and the certificate has it too. A name is one word without a dot, so that it cannot be a vendor's host. Without `--name` such a client uses no TLS.

With `--own-addresses` the certificate also has the private addresses that the machine of the proxy has when it starts, and the authority can sign for these too. A public address is left out. `harness env up --engine container` gives it, since containers have no names for each other there. Leave it out elsewhere: on a laptop these are its addresses in your network.

For `forward` the client has to trust `ca.pem` in `--out`: the certificates that this machine trusts, and one that was made for this run. A file of that name that the harness did not write is not replaced. The authority's key is never written, it is valid for a day, and it can sign for the hosts of the host map and for this machine only.

`harness run` names this file in `SSL_CERT_FILE`. On macOS a Go client takes its roots from there only when it is built with Go 1.27 or later. One that is built with Go 1.26 refuses the certificate, so on macOS it cannot be tried in forward mode: the run says so and ends with exit code 3, and never passes. Build the client with a newer Go, run it on Linux, or use endpoint mode, where `EMU_URL` needs no certificate and a client of gRPC needs none with insecure transport credentials.

## When a run is not judged

A run in which somebody opened a connection and nobody could read what came is not judged, with exit code 3: a path that is not escaped, a client that refuses `ca.pem` (`tls-failed`), one that connects to a host and asks it nothing (`tunnel-without-request`), or one that sets up TLS to the endpoint and asks nothing, when no other client came through by TLS (`connection-without-request`).

A client that is ready to speak HTTP/2 and then calls nothing trusts `ca.pem`, so beside other calls it is none of these, whatever its host is: Google's libraries connect when a client is made.

A call that a client takes back while it waits for the answer is none of these. One that it takes back earlier can be: when no other call went to that host (`tunnel-without-request`), and when the client left in the middle of a request body (`request-incomplete`). A call of gRPC that a client takes back before its request is whole is `client-gone`, and no reason not to judge the run.

When a request breaks the specification and the operation has no status for that, the refusal of the kit (401, or 422) is no finding of its own beside that of the request.

An answer in which the emulator says that it is broken, such as one whose handler panicked (`emulator-failed`), keeps the run from being judged too, whatever its status is. The run names the operation and the line of the handler, such as `panic at handlers/teams.go:42`. The text of the panic is in the emulator's own log, at `--log-level debug`; a suite and `kittest` show that log when a test fails.

## What happens when it is stopped

When the proxy is stopped, with an interrupt or SIGTERM, it judges the run as `harness report gate` does and exits with that code. A client that still waits for an answer then gets it, for up to 100 seconds; when the emulator takes longer, the run is not judged.

A client that has not ended its own request by then, or does not read its answer, has five seconds, and one that goes on reading has five from the last piece that it took, and thirty for all of it; after them the run is not judged either, and the error names the call. A call whose client gave up has two seconds more. When there is no answer by then, it is recorded as `client-gone`: it exercises nothing and does not fail the run, and what was wrong with its request counts as ever.
