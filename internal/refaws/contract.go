// Package refaws is the reference emulator for AWS: a small service that keeps lockers. AWS has no such service, and its model
// is made up, in model/locker.json. The folder has the layout of an emulator/ folder in a plugin repo.
package refaws

import "embed"

// Contract has the contract files.
//
//go:embed scope.json spec.lock harness.yaml spec scenarios
var Contract embed.FS
