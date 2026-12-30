package kit

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/internal/grpcwire"
)

// What a handler of a protobuf specification needs beside JSON and the errors. Its requests and its answers are objects as
// protobuf's JSON mapping has them: the names of the fields in JSON, enums by name, and numbers of 64 bits as text.

// stream is the body of an answer that has any number of messages.
type stream []Object

// Stream is the answer of a method that gives a stream of messages. The client gets all of them, and then the end.
func Stream(objects ...Object) *Response {
	return &Response{Status: http.StatusOK, Header: http.Header{}, Body: stream(objects)}
}

// Mask gives the fields of an object that the request's read_mask names, and all of them when it names none. A path goes
// into every item of a list.
func Mask(r *Request, object Object) Object {
	mask, _ := r.Body["readMask"].(string)
	if mask == "" || mask == "*" {
		return object
	}
	out := Object{}
	for path := range strings.SplitSeq(mask, ",") {
		take(out, object, strings.Split(path, "."))
	}
	return out
}

// take copies what a path leads to. What to has already is a part of from, so nothing in from changes.
func take(to, from Object, path []string) {
	name := path[0]
	value, ok := from[name]
	if !ok {
		return
	}
	if len(path) == 1 {
		to[name] = value
		return
	}
	switch value := value.(type) {
	case Object:
		part, _ := to[name].(Object)
		if part == nil {
			part = Object{}
		}
		take(part, value, path[1:])
		to[name] = part
	case []any:
		parts, _ := to[name].([]any)
		out := make([]any, len(value))
		for i, one := range value {
			object, isObject := one.(Object)
			if !isObject {
				out[i] = one
				continue
			}
			part := Object{}
			if i < len(parts) {
				if before, ok := parts[i].(Object); ok {
					part = before
				}
			}
			take(part, object, path[1:])
			out[i] = part
		}
		to[name] = out
	}
}

// Code is an error by the name of its code, such as FAILED_PRECONDITION, for a status that several codes have. details are
// messages of google/rpc/error_details.proto as objects, each with its "@type", such as
// type.googleapis.com/google.rpc.ErrorInfo.
func Code(name, message string, details ...Object) error {
	code, ok := grpcwire.CodeNamed(name)
	if !ok || code == grpcwire.OK {
		return fmt.Errorf("kit: %q is no code of an error", name)
	}
	return &statusError{status: code.HTTP(), message: message, code: name, details: details}
}
