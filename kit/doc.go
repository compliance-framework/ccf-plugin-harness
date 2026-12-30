// Package kit is what an emulator is built with: a server that knows the vendor's specification, a store
// of the vendor's objects, scenarios, credentials, pages, rate limits and faults. An emulator adds its
// handlers.
//
// A handler answers with JSON, or with Raw for a file, a log or any other bytes. The numbers that it reads
// from the store and from a request are json.Number, so that no id loses a digit.
//
// An emulator makes no outbound call. Everything in it is invented, and nothing it hands out is valid
// anywhere else.
package kit
