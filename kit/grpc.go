package kit

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/compliance-framework/ccf-plugin-harness/codec"
	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/broken"
	"github.com/compliance-framework/ccf-plugin-harness/internal/grpcwire"
	"github.com/compliance-framework/ccf-plugin-harness/internal/hostmap"
	"github.com/compliance-framework/ccf-plugin-harness/internal/said"
)

// messenger is the codec of a protobuf specification or of a service of AWS: handlers read and write objects, and it makes
// messages of them, for gRPC and for the REST calls of the same methods, or for the protocol of the service.
type messenger interface {
	codec.Codec
	codec.Sealer
}

// unread tells of a gRPC call that no handler answers. Its body stays where it is: the client of a stream can wait for
// the answer before it ends its side, and then the body has no end.
func (c *call) unread(route *hostmap.Route) bool {
	if !grpcwire.IsCall(c.Header.Get("Content-Type")) {
		return false
	}
	if route != nil {
		c.match = route.Codec.Identify(c.raw)
		c.messages, _ = route.Codec.(messenger)
		c.Op = c.match.Op
	}
	return c.match.Status != codec.Scoped
}

// open gives a request the message that the client sent, in the place of what carried it.
func (c *call) open() []byte {
	c.Path, c.Query = nil, url.Values{}
	if c.match.Status != codec.Scoped {
		return nil
	}
	c.message = c
	return c.messages.Unseal(c.Op, c.raw)
}

// isMessage tells whether the codec writes the answers, or they have the form of gRPC.
func (c *call) isMessage() bool {
	return c.messages != nil || grpcwire.IsCall(c.Header.Get("Content-Type"))
}

// badMessage refuses a request that breaks the specification, so that a handler never sees one. A field that the
// message does not have goes through, as it does at the vendor's, and so does a missing te: a proxy takes it away.
func (c *call) badMessage() error {
	for _, f := range c.messages.CheckRequest(c.raw, c.match) {
		switch f.Kind {
		case contract.ReqContentType, contract.ReqParamInvalid, contract.ReqBodyInvalid:
			return Unprocessable(strings.ReplaceAll(strings.Trim(f.At, "/"), "/", "."), f.Rule)
		}
	}
	return nil
}

// notSealed is an answer that cannot be sent. Its text has the place in the message, and no value.
type notSealed struct {
	errBroken
	why string
}

// field is the place and the rule for an answer that the message cannot hold, as the header has them.
func (e *notSealed) field() errBroken {
	if e.errBroken != "message" {
		return ""
	}
	return errBroken(": " + said.Show(e.why, false))
}

func (e *notSealed) Error() string { return string(e.errBroken) + ": " + e.why }

func (e *notSealed) Unwrap() error { return e.errBroken }

func misfit(word, why string) error { return &notSealed{errBroken(word), why} }

// sealed is the answer of a handler as it is sent.
func (c *call) sealed(resp *Response) (*Response, error) {
	if fault, ok := resp.Body.(broken.Answer); ok {
		out, err := c.sealed(&Response{Status: resp.Status, Header: resp.Header, Body: fault.Body})
		if err != nil {
			return nil, err
		}
		sent := &codec.Response{Status: out.Status, Header: out.Header, Trailer: out.trailer, Body: out.data}
		fault.Break(sent)
		return &Response{Status: sent.Status, Header: sent.Header, trailer: sent.Trailer, data: sent.Body}, nil
	}
	if resp.Status != http.StatusOK {
		return nil, misfit("status", "an answer has the status 200, and an error is made with Status, Code or one of the others")
	}
	var objects []any
	switch body := resp.Body.(type) {
	case raw:
		return nil, misfit("raw-body", "Raw does not go with a specification whose answers are messages")
	case stream:
		if c.match.Stream != contract.StreamServer {
			return nil, misfit("stream", "the method gives one message, and Stream is for one that gives any number")
		}
		for _, one := range body {
			objects = append(objects, one)
		}
	default:
		if c.match.Stream == contract.StreamServer {
			return nil, misfit("stream", "the method gives a stream of messages: answer with Stream")
		}
		objects = []any{body}
	}
	for i, one := range objects {
		object, ok := asJSON(one).(map[string]any)
		if !ok {
			return nil, misfit("no-json", "a message is made of a JSON object")
		}
		objects[i] = object
	}
	out, err := c.messages.Seal(c.Op, c.raw, http.StatusOK, objects, nil)
	if err != nil {
		return nil, misfit("message", err.Error())
	}
	return carried(out, resp.Header), nil
}

// asJSON is a value as JSON has it, with its numbers as they were written; nil when it has no such form.
func asJSON(v any) any {
	data, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return readJSON(data)
}

// carried is what a codec made, with the headers of a handler. Those of gRPC and of the kit are not the handler's to say.
func carried(from *codec.Response, own http.Header) *Response {
	out := &Response{Status: from.Status, Header: http.Header{}, trailer: from.Trailer, data: from.Body}
	for name, values := range own {
		switch name = http.CanonicalHeaderKey(name); {
		case slices.Contains(contract.EmulatorHeaders(), name), name == "Content-Type", name == "Trailer", strings.HasPrefix(name, "Grpc-"):
		default:
			out.Header[name] = append(out.Header[name], values...)
		}
	}
	maps.Copy(out.Header, from.Header)
	return out
}

// grpc is what an error is in gRPC.
func (e *statusError) grpc() grpcwire.Code {
	if code, ok := grpcwire.CodeNamed(e.code); ok {
		return code
	}
	if e.status == http.StatusRequestEntityTooLarge { // which no code stands for, and gRPC has a usual one
		return grpcwire.ResourceExhausted
	}
	return grpcwire.CodeOf(e.status)
}

// told is what the codec has to know of an error.
func (e *statusError) told() map[string]any {
	details := make([]any, 0, len(e.details)+1)
	for _, d := range e.details {
		details = append(details, asJSON(d))
	}
	if e.wrong {
		details = append(details, map[string]any{"@type": detailType + "BadRequest", "fieldViolations": []any{map[string]any{"field": e.field, "description": e.why}}})
	}
	return map[string]any{"message": e.message, "code": e.grpc().String(), "details": details}
}

// detailType is what the names of the messages in google/rpc/error_details.proto begin with.
const detailType = "type.googleapis.com/google.rpc."

// sealError is an error as it is sent.
func (c *call) sealError(e *statusError) (*Response, error) {
	if aws := c.aws(); aws != nil {
		return c.sealAWS(aws, e)
	}
	out, err := c.messages.Seal(c.Op, c.raw, e.grpc().HTTP(), nil, e.told())
	if err != nil {
		return nil, misfit("details", err.Error())
	}
	return carried(out, nil), nil
}

// messageError writes an error in the form of a specification whose codec makes the messages.
func (s *Server) messageError(c *call, err error) *Response {
	e, why := asStatus(err), ""
	if word, ok := errors.AsType[errBroken](err); ok || e == nil {
		why, e = string(word), &statusError{status: http.StatusInternalServerError, message: "Server Error"}
	}
	if aws := c.aws(); aws != nil {
		return s.errorOfAWS(c, aws, e, why)
	}
	if c.match.Status == codec.Unknown && e.status == http.StatusNotFound { // gRPC has a code of its own for it
		e = &statusError{status: http.StatusNotImplemented, message: "unknown method"}
	}
	var resp *Response
	if c.match.Status == codec.Scoped {
		if resp, err = c.sealError(e); err != nil {
			s.log(fmt.Sprintf("an error of %s cannot be sent: %v", c.Op, err))
			why, e = "details", &statusError{status: http.StatusInternalServerError, message: "Server Error"}
		}
	}
	if resp == nil {
		resp = plainError(c, e)
	}
	// Without a message the status goes into the headers, as a gRPC server does it: a client that tries a call again by
	// itself does so only while nothing else has come.
	maps.Copy(resp.Header, resp.trailer)
	resp.trailer = nil
	if why != "" {
		resp.Header.Set(contract.ErrorHeader, why)
	}
	return resp
}

// plainError writes an error without the specification: of a call that is none of its scoped methods.
func plainError(c *call, e *statusError) *Response {
	code := e.grpc()
	if grpcwire.IsCall(c.Header.Get("Content-Type")) {
		return &Response{Status: http.StatusOK, Header: http.Header{"Content-Type": {grpcwire.MediaType}},
			trailer: http.Header{grpcwire.StatusTrailer: {strconv.Itoa(int(code))}, grpcwire.MessageTrailer: {grpcwire.EncodeText(e.message)}}}
	}
	data, _ := json.Marshal(map[string]any{"error": map[string]any{"code": code.HTTP(), "message": e.message, "status": code.String()}}) // of texts only
	return &Response{Status: code.HTTP(), Header: http.Header{"Content-Type": {"application/json; charset=UTF-8"}}, data: data}
}
