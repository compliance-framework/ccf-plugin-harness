// Package googletest tests the harness with Google's own libraries. It is a module of its own, because whoever imports the
// harness would get their versions, and those of all that they need, for nothing. So go test ./... in the root of the repo
// leaves it out: run it here too.
package googletest
