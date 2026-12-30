# In a plugin's tests

For Go tests that want an emulator without a second process.

`kit/kittest` starts an emulator with the proxy before it, on free ports of the test's own process. `emulator` is the package at the root of the plugin's folder `emulator/`:

```go
env := kittest.Start(t, emulator.Contract, emulator.Register)
client := newClient(env.URL, env.Creds.Token) // the plugin's own
```

`env.Seed`, `env.Reset` and `env.Faults` change what the emulator holds and how it fails, and `env.State` and `env.Transcript` show what came of it. The test fails at its end when an exchange breaks the specification or the plan.

A client that uses another address than `env.URL` reaches nobody and fails the test too. That goes by the proxy variables, which Go reads once, so `Start` has to come before the first request of the process: when it comes later the test fails and says so. A package whose other tests make requests calls `kittest.Trap()` in its `TestMain`; requests to this machine go on as before. It also makes the process trust its emulators over TLS, and has to come before the first TLS connection for that.

With `HARNESS_REPORT_DIR` the reports of every test are kept there. `env.Transcript` has all values at every [log level](log-levels.md); the files have them only with `HARNESS_LOG_LEVEL=debug`.
