package kit

import (
	"errors"
	"maps"
	"net/http"
	"net/url"

	"github.com/compliance-framework/ccf-plugin-harness/codec/openapi"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/kit/auth"
)

// Handler answers one operation. An error drops what it changed in the store. One of this package gives
// the vendor's error; any other is a fault of the emulator and gives a 500.
type Handler func(*Request) (*Response, error)

// Request is a call of an operation. Its parameters fit the specification. In a call of a protobuf specification the
// request message is Body, without the fields that have their default value, whatever carried it, and Path and Query are
// empty. In a call to AWS the whole input is Body, with the names of the model, whatever protocol the service speaks.
type Request struct {
	Op     string
	Path   map[string]string
	Query  url.Values
	Header http.Header
	Body   map[string]any // nil when there is none or it is no JSON object; a number is a json.Number
	Actor  auth.Actor
	Region string // of a call to AWS: the one that it was signed for. One address stands for all regions, so nothing else says it
	Store  *Tx
	Clock  Clock

	operation contract.ScopeOperation
	paging    openapi.Paging
	server    *Server
	base      string // what the client's address has before the path
	path      string // escaped, without the query
	split     bool   // Cut gave a page with a Link header that is shorter than was asked for
	message   *call  // of a specification whose codec makes a message of an answer
}

// Address is where the client sent the request, as it knows the vendor, without the query. A link in an
// answer has to begin with it.
func (r *Request) Address() string { return r.base + r.path }

// Response is an answer. The kit writes Body as JSON; nil is no body. Text and bytes are not JSON: Raw is for
// them, and in Body they are a mistake that fails the run.
type Response struct {
	Status int
	Header http.Header
	Body   any

	data    []byte      // Body as it is sent
	trailer http.Header // what comes after it
}

// JSON answers with a value.
func JSON(status int, v any) *Response {
	return &Response{Status: status, Header: http.Header{}, Body: v}
}

// raw is a body that is sent as it is.
type raw []byte

// Raw answers with bytes of any media type, such as a file or a log.
func Raw(status int, contentType string, data []byte) *Response {
	return &Response{Status: status, Header: http.Header{"Content-Type": {contentType}}, Body: raw(data)}
}

// NoContent answers without a body.
func NoContent() *Response { return &Response{Status: http.StatusNoContent, Header: http.Header{}} }

// statusError is an error of the vendor. The server writes it as the vendor does.
type statusError struct {
	status     int
	message    string
	docsURL    string // empty: the operation's page
	more       map[string]any
	wrong      bool     // the request itself cannot be used, which some vendors answer with 400 and some with 422
	field, why string   // with wrong
	code       string   // the vendor's own, or that of gRPC; empty: the usual one of the status
	details    []Object // of gRPC
	members    Object   // of an error of AWS
}

func (e *statusError) Error() string { return e.message }

// Status is any error of the vendor.
func Status(status int, message string) error { return &statusError{status: status, message: message} }

// Coded is an error by the vendor's own code, such as access_denied, for a status that several codes have. The template of
// errorEnvelope has {{.Code}} for it, and AWS has a code for every error, such as RepositoryNotFoundException. Its status is
// the one that HTTP has for the error, such as 404, or the one that AWS sends. members are for AWS only: what the model has in
// the error beside its message, such as Object{"ResourceType": "SERVER"}. One that has to be there and is not given is made up.
func Coded(status int, code, message string, members ...Object) error {
	e := &statusError{status: status, code: code, message: message}
	for _, one := range members {
		if e.members == nil {
			e.members = Object{}
		}
		maps.Copy(e.members, one)
	}
	return e
}

// NotFound says that there is no such thing.
func NotFound() error { return Status(http.StatusNotFound, "Not Found") }

// Forbidden says that the credential may not do this.
func Forbidden() error { return Status(http.StatusForbidden, "Forbidden") }

// Unprocessable says that a parameter or a field cannot be used. Its status is 422, or 400 where the operation has
// that one and not the other. In gRPC it is INVALID_ARGUMENT with a BadRequest.
func Unprocessable(field, code string) error {
	return &statusError{status: http.StatusUnprocessableEntity, message: "Validation Failed", wrong: true, field: field, why: code,
		more: map[string]any{"errors": []any{map[string]any{"field": field, "code": code}}}}
}

func asStatus(err error) *statusError {
	e, _ := errors.AsType[*statusError](err)
	return e
}
