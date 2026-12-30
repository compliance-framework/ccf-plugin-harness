// Package broken lets a reference emulator send what the kit would not let through, to show that the harness finds it.
package broken

import "github.com/compliance-framework/ccf-plugin-harness/codec"

// Answer is the body of an answer of a protobuf specification that is broken after a message was made of it.
type Answer struct {
	Body  any
	Break func(*codec.Response)
}
