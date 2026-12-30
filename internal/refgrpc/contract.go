// Package refgrpc is the reference emulator for gRPC: a small service that keeps crates in depots. No vendor has it. The
// folder has the layout of an emulator/ folder in a plugin repo, so it is itself a contract folder.
//
// The specification is made up, in proto/depot/v1/depot.proto. The files in proto/google/api are from
// https://github.com/googleapis/googleapis, at the commit that spec.lock has for the licence. All of them are under the
// Apache License 2.0, which is in spec/depot.licence.txt.
package refgrpc

import "embed"

// Contract has the contract files.
//
//go:embed scope.json spec.lock harness.yaml spec scenarios
var Contract embed.FS
