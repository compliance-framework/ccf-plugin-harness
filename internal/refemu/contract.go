// Package refemu is the reference emulator: a small, hand-written emulator of a part of GitHub's API.
// The harness is tested against it. The folder has the layout of an emulator/ folder in a plugin repo,
// so it is itself a contract folder.
//
// The files in spec/ and spec.lock are written by harness spec pin. GitHub publishes the specification
// at https://github.com/github/rest-api-description under the MIT licence, which is in spec/rest.licence.txt,
// and its GraphQL schema at https://github.com/github/docs under CC-BY-4.0, which is in spec/graphql.licence.txt.
package refemu

import "embed"

// Contract has the contract files.
//
//go:embed scope.json spec.lock harness.yaml spec scenarios
var Contract embed.FS
